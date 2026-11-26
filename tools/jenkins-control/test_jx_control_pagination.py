import copy
import json
import os
import pathlib
import stat
import tempfile
import unittest
from unittest import mock

from jx_control import pagination as pages
from jx_control.errors import ControlError


PROFILE = {
    "name": "alpha-beta", "version": "1", "sourceSha": "a" * 40,
    "implementationSha256": "b" * 64, "dirty": False,
    "redactionKeys": ["privateField"], "selection": "automatic", "reasons": [],
}
QUERY = {"command": "status", "job": "ALPHA/test", "builds": [12]}


def envelope(count=7, **extra):
    value = {
        "command": "status", "profile": copy.deepcopy(PROFILE), "requestId": "req_original",
        "data": {"items": [{"number": index, "text": "row"} for index in range(count)],
                 "summary": {"buildCount": count}, "complete": True},
        "warnings": [], "limits": {"omittedItems": 0, "omittedBytes": 0, "nextCursor": None},
    }
    value.update(extra)
    return value


class PaginationTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name)
        self.environ = {"JX_STATE_DIR": str(self.root)}

    def first(self, value=None, limit=2, query=None, profile=None):
        return pages.paginate(envelope() if value is None else value,
                              QUERY if query is None else query,
                              PROFILE if profile is None else profile, self.environ, limit)

    def next(self, value, limit=2, query=None, profile=None):
        return pages.resume(value["limits"]["nextCursor"],
                            QUERY if query is None else query,
                            PROFILE if profile is None else profile, self.environ, limit)

    def assert_code(self, code, function, *args, **kwargs):
        with self.assertRaises(ControlError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(caught.exception.details, {})
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_pages_exhaust_original_order_without_duplicates_and_preserve_counts(self):
        original = envelope()
        value = self.first(original)
        collected = []
        while True:
            collected.extend(value["data"]["items"])
            self.assertEqual(value["data"]["summary"], {"buildCount": 7})
            self.assertEqual(value["limits"]["omittedItems"], 7 - len(value["data"]["items"]))
            expected = len(pages._bytes(original["data"]["items"])) - len(pages._bytes(value["data"]["items"]))
            self.assertEqual(value["limits"]["omittedBytes"], expected)
            self.assertFalse(value["data"]["complete"])
            if value["limits"]["nextCursor"] is None:
                break
            value = self.next(value)
        self.assertEqual(collected, original["data"]["items"])
        self.assertEqual(original, envelope())

    def test_continuation_ignores_changed_input_and_does_not_capture_source(self):
        value = self.first()
        with mock.patch.object(pages, "_write", side_effect=AssertionError("recapture")):
            result = pages.paginate(object(), QUERY, PROFILE, self.environ, 3,
                                    cursor=value["limits"]["nextCursor"])
        self.assertEqual([row["number"] for row in result["data"]["items"]], [2, 3, 4])
        self.assertEqual(result["requestId"], "req_original")
        self.assertEqual(self.next(value), self.next(value))

    def test_byte_cap_does_not_skip_rows_in_next_cursor(self):
        original = envelope(40)
        for row in original["data"]["items"]:
            row["text"] = "\u2603" * 1000
        value = self.first(original, limit=40)
        self.assertLess(len(value["data"]["items"]), 40)
        collected = []
        while True:
            self.assertLessEqual(len(pages._bytes(value)) + 1, 64 * 1024)
            collected.extend(row["number"] for row in value["data"]["items"])
            if value["limits"]["nextCursor"] is None:
                break
            value = self.next(value, limit=40)
        self.assertEqual(collected, list(range(40)))

    def test_single_page_needs_no_state_and_preserves_completeness(self):
        value = self.first(envelope(2), limit=2)
        self.assertTrue(value["data"]["complete"])
        self.assertEqual(value["limits"], {"omittedItems": 0, "omittedBytes": 0, "nextCursor": None})
        self.assertEqual(list(self.root.iterdir()), [])

    def test_empty_result_and_genuine_partial_results_stay_partial(self):
        self.assertTrue(self.first(envelope(0))["data"]["complete"])
        for kind in ("warning", "partial", "omitted"):
            original = envelope(2)
            if kind == "warning":
                original["warnings"] = ["Backend metadata unavailable"]
            elif kind == "partial":
                original["data"]["complete"] = False
            else:
                original["limits"].update(omittedItems=5, omittedBytes=19)
            value = self.first(original)
            self.assertFalse(value["data"]["complete"])
            self.assertEqual(value["warnings"], original["warnings"])
            self.assertEqual(value["limits"], original["limits"])

    def test_original_field_omissions_and_warnings_survive_every_page(self):
        original = envelope()
        original["data"]["complete"] = False
        original["warnings"] = ["Descriptive text shortened"]
        original["limits"].update(omittedItems=2, omittedBytes=23)
        value = self.first(original)
        while value["limits"]["nextCursor"]:
            value = self.next(value)
            self.assertFalse(value["data"]["complete"])
            self.assertEqual(value["warnings"], original["warnings"])
            self.assertEqual(value["limits"]["omittedItems"], 9 - len(value["data"]["items"]))
            self.assertGreaterEqual(value["limits"]["omittedBytes"], 23)

    def test_snapshot_is_private_redacted_and_contains_no_query_secrets(self):
        original = envelope()
        original["data"]["items"][0].update(password="hidden", privateField="private")
        self.first(original, query=dict(QUERY, secret="query-secret"))
        directory = self.root / pages.DIRECTORY
        self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        files = list(directory.iterdir())
        self.assertEqual(len(files), 1)
        self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o600)
        payload = files[0].read_text()
        for secret in ("hidden", "private\"", "query-secret"):
            self.assertNotIn(secret, payload)
        stored = json.loads(payload)["value"]["data"]["items"][0]
        self.assertEqual(stored["password"], "[REDACTED]")
        self.assertEqual(stored["privateField"], "[REDACTED]")

    def test_malformed_and_traversal_cursors_are_rejected_before_file_access(self):
        for cursor in (None, "", "../journal.sqlite3", "pg1." + "a" * 1000, 7,
                       "pg1." + "a" * 64 + ".0." + "b" * 64):
            with mock.patch.object(pages, "_read", side_effect=AssertionError("unsafe cursor read")):
                self.assert_code("invalid_cursor", pages.resume, cursor, QUERY, PROFILE, self.environ, 2)

    def test_tampered_offset_and_signature_are_rejected(self):
        value = self.first()
        cursor = value["limits"]["nextCursor"]
        offset = cursor.split(".")
        offset[2] = "3"
        for altered in (".".join(offset), cursor[:-1] + ("a" if cursor[-1] != "a" else "b")):
            self.assert_code("invalid_cursor", pages.resume, altered, QUERY, PROFILE, self.environ, 2)

    def test_query_and_profile_provenance_are_bound_but_selection_is_not(self):
        value = self.first()
        self.assert_code("invalid_cursor", self.next, value, query=dict(QUERY, builds=[13]))
        for key, replacement in (("name", "other"), ("version", "2"), ("sourceSha", "c" * 40),
                                 ("implementationSha256", "d" * 64), ("dirty", True),
                                 ("redactionKeys", [])):
            self.assert_code("invalid_cursor", self.next, value, profile=dict(PROFILE, **{key: replacement}))
        result = self.next(value, profile=dict(PROFILE, selection="explicit", reasons=["selected"]))
        self.assertEqual(result["data"]["items"][0]["number"], 2)

    def test_expiry_is_checked_without_restarting_source(self):
        with mock.patch.object(pages.time, "time", return_value=100):
            value = self.first()
        with mock.patch.object(pages.time, "time", return_value=100 + pages.SNAPSHOT_TTL):
            self.assert_code("cursor_expired", self.next, value)

    def test_changed_snapshot_bytes_are_rejected(self):
        value = self.first()
        path = next((self.root / pages.DIRECTORY).iterdir())
        path.write_bytes(path.read_bytes().replace(b'"row"', b'"bad"'))
        self.assert_code("invalid_cursor", self.next, value)

    def test_symlink_and_public_snapshot_and_directory_are_rejected(self):
        value = self.first()
        path = next((self.root / pages.DIRECTORY).iterdir())
        os.chmod(str(path), 0o644)
        self.assert_code("unsafe_permissions", self.next, value)
        os.chmod(str(path), 0o600)
        saved = self.root / "saved"
        path.rename(saved)
        path.symlink_to(saved)
        self.assert_code("unsafe_path", self.next, value)
        path.unlink()
        saved.rename(path)
        os.chmod(str(path.parent), 0o755)
        self.assert_code("unsafe_permissions", self.next, value)

    def test_hardlinks_and_symlink_state_roots_are_rejected(self):
        value = self.first()
        path = next((self.root / pages.DIRECTORY).iterdir())
        os.link(str(path), str(self.root / "alias"))
        self.assert_code("invalid_cursor", self.next, value)
        linked = self.root / "linked"
        linked.symlink_to(self.root / pages.DIRECTORY, target_is_directory=True)
        with mock.patch.dict(self.environ, JX_STATE_DIR=str(linked)):
            self.assert_code("unsafe_path", self.first)

    def test_row_snapshot_and_page_limits_are_explicit(self):
        for limit in (0, 1001, True, 1.5):
            self.assert_code("invalid_read_limits", self.first, limit=limit)
        self.assert_code("pagination_snapshot_limit", self.first,
                         envelope(pages.MAX_SNAPSHOT_ROWS + 1))
        with mock.patch.object(pages, "MAX_SNAPSHOT_BYTES", 100):
            self.assert_code("pagination_snapshot_limit", self.first)
        original = envelope(3)
        original["data"]["items"][0]["text"] = "x" * (64 * 1024)
        self.assert_code("backend_output_limit", self.first, original)


if __name__ == "__main__":
    unittest.main()
