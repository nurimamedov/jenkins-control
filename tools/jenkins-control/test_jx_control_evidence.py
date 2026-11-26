import errno
import inspect
import json
import math
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock

from jx_control import evidence
from jx_control.errors import ControlError


def manifest(**extra):
    value = {
        "tier": 1,
        "outcome": "succeeded",
        "protocolVersion": "1.0",
        "profile": {
            "name": "alpha-beta", "version": "1", "sourceSha": "a" * 40,
        },
        "timestamps": {"createdAt": "2026-08-25T00:00:00Z"},
        "redaction": {"applied": True, "fields": 0},
        "omissions": {"items": 0, "bytes": 0},
        "artifacts": [],
    }
    value.update(extra)
    return value


class EvidenceTest(unittest.TestCase):
    def assert_error_code(self, caught, code):
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(caught.exception.details, {})

    def test_recursive_redaction_reuses_core_and_selected_profile_keys(self):
        value = {
            "PASSWORD": "core-secret",
            "nested": [{
                "jenkins-api_token": "profile-secret",
                "safe": "visible",
                "url": "https://user:pass@jenkins.example.com/job/ALPHA/",
            }],
        }
        redacted = evidence.redact(value, ("JenkinsApiToken",))
        rendered = json.dumps(redacted)
        self.assertNotIn("core-secret", rendered)
        self.assertNotIn("profile-secret", rendered)
        self.assertNotIn("user:pass", rendered)
        self.assertEqual(redacted["nested"][0]["safe"], "visible")

    def test_forbidden_structural_classes_reject_normalized_nested_variants(self):
        forbidden = (
            "rawCredentialXml", "RAW-CREDENTIAL_XML", "unmasked_environment",
            "approvalToken", "Approval-Artifact", "delegation lease",
            "lease_file",
        )
        for key in forbidden:
            with self.subTest(key=key):
                with self.assertRaises(ControlError) as caught:
                    evidence.assert_allowed({"outer": [{key: "value"}]})
                self.assert_error_code(caught, "forbidden_payload")

    def test_forbidden_structure_is_validated_before_secret_key_redaction(self):
        for value in (
                {"password": {"approval_token": "artifact"}},
                {"token": [{"delegation-lease-file": "lease"}]},
                {"secret": {"rawCredentialXML": "xml"}}):
            with self.subTest(value=value):
                with self.assertRaises(ControlError) as caught:
                    evidence.redact(value, ())
                self.assert_error_code(caught, "forbidden_payload")

    def test_forbidden_near_prefix_nonsecrets_are_preserved(self):
        value = {
            "approvalTokenized": "safe-a",
            "delegationLeaseDuration": 60,
            "rawCredentialXmlDigest": "safe-b",
            "unmaskedEnvironmentCount": 2,
        }
        self.assertEqual(evidence.redact(value, ()), value)

    def test_canonical_bytes_are_strict_sorted_json(self):
        payload = evidence.canonical_bytes({
            "z": [1, True, None, 1.5],
            "a": "\u0432\u0438\u0434\u043d\u043e",
            "password": "secret",
        })
        self.assertIs(type(payload), bytes)
        self.assertTrue(payload.endswith(b"\n"))
        parsed = json.loads(
            payload.decode("utf-8"),
            parse_constant=lambda item: self.fail("non-finite " + item),
        )
        self.assertEqual(parsed["password"], "[REDACTED]")
        self.assertEqual(parsed["z"], [1, True, None, 1.5])
        self.assertLess(payload.index(b'"a"'), payload.index(b'"z"'))

    def test_canonical_bytes_reject_non_json_native_values(self):
        invalid = (
            math.nan, math.inf, -math.inf, b"bytes", ("tuple",),
            {"set"}, object(), {1: "non-string"},
        )
        for item in invalid:
            with self.subTest(item=type(item).__name__):
                value = item if isinstance(item, dict) else {"value": item}
                with self.assertRaises(ControlError) as caught:
                    evidence.canonical_bytes(value)
                self.assert_error_code(caught, "forbidden_payload")

    def test_write_requires_selected_profile_redaction_keys(self):
        parameters = inspect.signature(evidence.write_manifest).parameters
        self.assertEqual(
            list(parameters),
            ["state_dir", "bundle_id", "manifest", "additional_keys"],
        )
        self.assertIs(
            parameters["additional_keys"].default, inspect.Parameter.empty
        )
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(TypeError):
                evidence.write_manifest(directory, "ev_test", manifest())

    def test_declared_selected_profile_keys_cannot_be_omitted(self):
        value = manifest(
            profile={
                "name": "alpha-beta",
                "version": "1",
                "sourceSha": "a" * 40,
                "redactionKeys": ["jenkinsApiToken"],
            },
            jenkinsApiToken="must-not-escape",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            with self.assertRaises(ControlError) as caught:
                evidence.write_manifest(root, "ev_missing_key", value, ())
            self.assert_error_code(caught, "forbidden_payload")
            self.assertFalse((root / "evidence").exists())

    def test_manifest_write_is_private_checksummed_and_fully_redacted(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = pathlib.Path(directory) / "private" / "state"
            result = evidence.write_manifest(
                state_dir,
                "ev_test",
                manifest(
                    password="core-secret",
                    nested={"jenkinsApiToken": "profile-secret"},
                    url="https://user:pass@jenkins.example.com/job/ALPHA/",
                    approvalTokenized="near-prefix-safe",
                    delegationLeaseDuration=30,
                ),
                ("jenkinsApiToken",),
            )
            path = pathlib.Path(result["path"])
            payload = path.read_bytes()
            self.assertEqual(stat.S_IMODE(state_dir.stat().st_mode), 0o700)
            self.assertEqual(
                stat.S_IMODE((state_dir / "evidence").stat().st_mode), 0o700
            )
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.stat().st_uid, os.geteuid())
            retained = [
                item for item in (state_dir / "evidence").iterdir()
                if item.name.startswith(".jx-evidence-")
            ]
            self.assertEqual(len(retained), 1)
            self.assertEqual(path.stat().st_ino, retained[0].stat().st_ino)
            self.assertEqual(result["size"], len(payload))
            self.assertEqual(len(result["sha256"]), 64)
            self.assertNotIn(b"core-secret", payload)
            self.assertNotIn(b"profile-secret", payload)
            self.assertNotIn(b"user:pass", payload)
            self.assertNotIn(b"approval-token", payload.lower())
            self.assertNotIn(b"delegation-lease", payload.lower())
            self.assertIn(b"near-prefix-safe", payload)

    def test_home_and_xdg_like_private_roots_are_supported(self):
        home = pathlib.Path.home()
        with tempfile.TemporaryDirectory(
                prefix=".jx-evidence-test-", dir=str(home)) as directory:
            state_dir = pathlib.Path(directory) / ".local" / "state" / "jx"
            result = evidence.write_manifest(
                state_dir, "ev_home", manifest(), ()
            )
            self.assertTrue(pathlib.Path(result["path"]).is_file())
            self.assertEqual(stat.S_IMODE(state_dir.stat().st_mode), 0o700)

    def test_tmp_root_is_supported(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            state_dir = pathlib.Path(directory) / "state"
            result = evidence.write_manifest(
                state_dir, "ev_tmp", manifest(), ()
            )
            self.assertTrue(pathlib.Path(result["path"]).is_file())

    @unittest.skipUnless(sys.platform == "darwin", "Darwin fixed alias contract")
    def test_darwin_var_folders_root_is_supported(self):
        temporary_root = pathlib.Path(tempfile.gettempdir())
        if not str(temporary_root).startswith("/var/folders/"):
            self.skipTest("TMPDIR is not under /var/folders")
        with tempfile.TemporaryDirectory() as directory:
            state_dir = pathlib.Path(directory) / "state"
            result = evidence.write_manifest(
                state_dir, "ev_var_folders", manifest(), ()
            )
            self.assertTrue(pathlib.Path(result["path"]).is_file())

    def test_user_symlink_ancestor_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            outside = root / "outside"
            outside.mkdir(mode=0o700)
            link = root / "linked"
            link.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ControlError) as caught:
                evidence.write_manifest(
                    link / "state", "ev_symlink", manifest(), ()
                )
            self.assert_error_code(caught, "unsafe_path")

    def test_broad_final_directory_permissions_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = pathlib.Path(directory) / "state"
            state_dir.mkdir(mode=0o700)
            state_dir.chmod(0o750)
            with self.assertRaises(ControlError) as caught:
                evidence.write_manifest(
                    state_dir, "ev_permissions", manifest(), ()
                )
            self.assert_error_code(caught, "unsafe_permissions")

    def test_broad_nonsticky_ancestor_permissions_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            ancestor = pathlib.Path(directory) / "shared"
            ancestor.mkdir(mode=0o700)
            ancestor.chmod(0o777)
            with self.assertRaises(ControlError) as caught:
                evidence.write_manifest(
                    ancestor / "state", "ev_ancestor", manifest(), ()
                )
            self.assert_error_code(caught, "unsafe_permissions")

    def test_unavailable_descriptor_guarantee_is_a_stable_local_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            with mock.patch.object(evidence.os, "supports_dir_fd", frozenset()):
                with self.assertRaises(ControlError) as caught:
                    evidence.write_manifest(
                        root, "ev_unsupported", manifest(), ()
                    )
            self.assert_error_code(caught, "durability_unavailable")
            self.assertFalse((root / "evidence").exists())

    @unittest.skipUnless(
        hasattr(os, "chown") and os.geteuid() == 0,
        "wrong-owner setup requires root",
    )
    def test_wrong_final_directory_owner_is_rejected_when_testable(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = pathlib.Path(directory) / "state"
            state_dir.mkdir(mode=0o700)
            os.chown(str(state_dir), 65534, -1)
            with self.assertRaises(ControlError) as caught:
                evidence.write_manifest(
                    state_dir, "ev_owner", manifest(), ()
                )
            self.assert_error_code(caught, "unsafe_permissions")

    def test_existing_and_substituted_final_components_are_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            first = evidence.write_manifest(root, "ev_duplicate", manifest(), ())
            original = pathlib.Path(first["path"]).read_bytes()
            with self.assertRaises(ControlError) as duplicate:
                evidence.write_manifest(root, "ev_duplicate", manifest(), ())
            self.assert_error_code(duplicate, "unsafe_path")
            self.assertEqual(pathlib.Path(first["path"]).read_bytes(), original)

            target = root / "outside"
            target.write_text("keep", encoding="utf-8")
            output = root / "evidence" / "ev_symlink.json"
            output.symlink_to(target)
            with self.assertRaises(ControlError) as symlink:
                evidence.write_manifest(root, "ev_symlink", manifest(), ())
            self.assert_error_code(symlink, "unsafe_path")
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_final_component_race_is_rejected_without_removing_substitute(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            target = root / "outside"
            target.write_text("keep", encoding="utf-8")
            output = root / "evidence" / "ev_race.json"
            real_link = os.link

            def substitute_then_link(source, destination, **kwargs):
                output.symlink_to(target)
                return real_link(source, destination, **kwargs)

            with mock.patch.object(
                    evidence.os, "link", side_effect=substitute_then_link):
                with self.assertRaises(ControlError) as caught:
                    evidence.write_manifest(root, "ev_race", manifest(), ())
            self.assert_error_code(caught, "unsafe_path")
            self.assertTrue(output.is_symlink())
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")
            retained = [
                item for item in (root / "evidence").iterdir()
                if item.name.startswith(".jx-evidence-")
            ]
            self.assertEqual(len(retained), 1)
            self.assertEqual(stat.S_IMODE(retained[0].stat().st_mode), 0o600)

    def test_containing_directory_is_fsynced(self):
        with tempfile.TemporaryDirectory() as directory:
            real_fsync = os.fsync
            fsynced_modes = []

            def record_fsync(descriptor):
                fsynced_modes.append(os.fstat(descriptor).st_mode)
                return real_fsync(descriptor)

            with mock.patch.object(
                    evidence.os, "fsync", side_effect=record_fsync):
                evidence.write_manifest(
                    pathlib.Path(directory), "ev_fsync", manifest(), ()
                )
            self.assertTrue(any(stat.S_ISDIR(mode) for mode in fsynced_modes))
            self.assertTrue(any(stat.S_ISREG(mode) for mode in fsynced_modes))

    def test_new_evidence_entry_fsyncs_state_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            real_fsync = os.fsync
            directory_identities = []

            def record_fsync(descriptor):
                info = os.fstat(descriptor)
                if stat.S_ISDIR(info.st_mode):
                    directory_identities.append((info.st_dev, info.st_ino))
                return real_fsync(descriptor)

            with mock.patch.object(
                    evidence.os, "fsync", side_effect=record_fsync):
                evidence.write_manifest(
                    root, "ev_parent_fsync", manifest(), ()
                )
            root_info = root.stat()
            self.assertIn(
                (root_info.st_dev, root_info.st_ino), directory_identities
            )

    def test_each_nested_new_root_entry_fsyncs_its_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            state_dir = root / "one" / "two" / "state"
            real_fsync = os.fsync
            directory_identities = []

            def record_fsync(descriptor):
                info = os.fstat(descriptor)
                if stat.S_ISDIR(info.st_mode):
                    directory_identities.append((info.st_dev, info.st_ino))
                return real_fsync(descriptor)

            with mock.patch.object(
                    evidence.os, "fsync", side_effect=record_fsync):
                evidence.write_manifest(
                    state_dir, "ev_nested_fsync", manifest(), ()
                )
            expected = []
            for path in (
                    root, root / "one", root / "one" / "two", state_dir,
                    state_dir / "evidence"):
                info = path.stat()
                expected.append((info.st_dev, info.st_ino))
            self.assertTrue(set(expected).issubset(set(directory_identities)))

    def test_nested_parent_is_fsynced_before_post_mkdir_open_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            root_info = root.stat()
            root_identity = (root_info.st_dev, root_info.st_ino)
            real_open = os.open
            real_fsync = os.fsync
            fsynced_directories = []

            def fail_created_child_open(path, flags, mode=0o777, dir_fd=None):
                if path == "new-root":
                    raise OSError(errno.EIO, "post-mkdir child open failure")
                return real_open(path, flags, mode, dir_fd=dir_fd)

            def record_fsync(descriptor):
                info = os.fstat(descriptor)
                if stat.S_ISDIR(info.st_mode):
                    fsynced_directories.append((info.st_dev, info.st_ino))
                return real_fsync(descriptor)

            with mock.patch.object(
                    evidence.os, "open", side_effect=fail_created_child_open):
                with mock.patch.object(
                        evidence.os, "fsync", side_effect=record_fsync):
                    with self.assertRaises(ControlError) as caught:
                        evidence.write_manifest(
                            root / "new-root" / "state",
                            "ev_nested_post_mkdir",
                            manifest(),
                            (),
                        )
            self.assert_error_code(caught, "unsafe_path")
            self.assertIn(root_identity, fsynced_directories)

    def test_state_parent_is_fsynced_before_evidence_open_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            root_info = root.stat()
            root_identity = (root_info.st_dev, root_info.st_ino)
            real_open = os.open
            real_fsync = os.fsync
            fsynced_directories = []

            def fail_evidence_open(path, flags, mode=0o777, dir_fd=None):
                if path == "evidence":
                    raise OSError(errno.EIO, "post-mkdir evidence open failure")
                return real_open(path, flags, mode, dir_fd=dir_fd)

            def record_fsync(descriptor):
                info = os.fstat(descriptor)
                if stat.S_ISDIR(info.st_mode):
                    fsynced_directories.append((info.st_dev, info.st_ino))
                return real_fsync(descriptor)

            with mock.patch.object(
                    evidence.os, "open", side_effect=fail_evidence_open):
                with mock.patch.object(
                        evidence.os, "fsync", side_effect=record_fsync):
                    with self.assertRaises(ControlError) as caught:
                        evidence.write_manifest(
                            root, "ev_evidence_post_mkdir", manifest(), ()
                        )
            self.assert_error_code(caught, "unsafe_path")
            self.assertIn(root_identity, fsynced_directories)

    def test_directory_fsync_failure_retains_inode_bound_recovery_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            evidence_dir = root / "evidence"
            evidence_dir.mkdir(mode=0o700)
            real_fsync = os.fsync

            def fail_directory_fsync(descriptor):
                if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                    raise OSError(errno.EIO, "sensitive /private/state")
                return real_fsync(descriptor)

            with mock.patch.object(
                    evidence.os, "fsync", side_effect=fail_directory_fsync):
                with self.assertRaises(ControlError) as caught:
                    evidence.write_manifest(
                        root, "ev_fsync_failure", manifest(), ()
                    )
            self.assert_error_code(caught, "durability_unavailable")
            self.assertEqual(str(caught.exception), "Required durability is unavailable")
            output = evidence_dir / "ev_fsync_failure.json"
            retained = [
                item for item in evidence_dir.iterdir()
                if item.name.startswith(".jx-evidence-")
            ]
            self.assertTrue(output.is_file())
            self.assertEqual(len(retained), 1)
            self.assertEqual(output.stat().st_ino, retained[0].stat().st_ino)

    def test_failed_cleanup_never_unlinks_a_substitute_after_identity_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            evidence_dir = root / "evidence"
            evidence_dir.mkdir(mode=0o700)
            output = evidence_dir / "ev_cleanup_race.json"
            target = root / "substitute-target"
            target.write_text("keep", encoding="utf-8")
            real_stat_at = evidence._stat_at
            real_fsync = os.fsync
            output_stats = [0]
            substituted = [False]

            def substitute_after_cleanup_identity_read(
                    parent_fd, name, follow_symlinks=False):
                info = real_stat_at(parent_fd, name, follow_symlinks)
                if name == output.name:
                    output_stats[0] += 1
                    if output_stats[0] == 3:
                        output.unlink()
                        output.symlink_to(target)
                        substituted[0] = True
                return info

            evidence_info = evidence_dir.stat()
            evidence_identity = (evidence_info.st_dev, evidence_info.st_ino)

            def fail_evidence_fsync(descriptor):
                info = os.fstat(descriptor)
                if ((info.st_dev, info.st_ino) == evidence_identity and
                        stat.S_ISDIR(info.st_mode)):
                    raise OSError(errno.EIO, "force failed cleanup")
                return real_fsync(descriptor)

            with mock.patch.object(
                    evidence, "_stat_at",
                    side_effect=substitute_after_cleanup_identity_read):
                with mock.patch.object(
                        evidence.os, "fsync", side_effect=fail_evidence_fsync):
                    with self.assertRaises(ControlError) as caught:
                        evidence.write_manifest(
                            root, "ev_cleanup_race", manifest(), ()
                        )
            self.assert_error_code(caught, "durability_unavailable")
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")
            self.assertTrue(
                output.exists() or output.is_symlink(),
                "cleanup removed the substituted directory entry",
            )
            if substituted[0]:
                self.assertTrue(output.is_symlink())

    def test_controlled_inode_swap_retains_old_directory_recovery_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            evidence_dir = root / "evidence"
            moved = root / "moved-evidence"
            real_link = os.link

            def swap_then_link(source, destination, **kwargs):
                evidence_dir.rename(moved)
                evidence_dir.mkdir(mode=0o700)
                return real_link(source, destination, **kwargs)

            with mock.patch.object(
                    evidence.os, "link", side_effect=swap_then_link):
                with self.assertRaises(ControlError) as caught:
                    evidence.write_manifest(root, "ev_swap", manifest(), ())
            self.assert_error_code(caught, "journal_identity_changed")
            self.assertEqual(list(evidence_dir.iterdir()), [])
            retained = list(moved.iterdir())
            self.assertEqual(len(retained), 2)
            self.assertEqual(
                {item.stat().st_ino for item in retained},
                {retained[0].stat().st_ino},
            )

    def test_state_identity_read_failure_is_stable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            expected = root.stat()
            expected_identity = (expected.st_dev, expected.st_ino)
            real_fstat = os.fstat
            matching_reads = [0]

            def fail_direct_state_identity_read(descriptor):
                info = real_fstat(descriptor)
                if (info.st_dev, info.st_ino) == expected_identity:
                    matching_reads[0] += 1
                    if matching_reads[0] == 2:
                        raise OSError(errno.EIO, "raw state identity failure")
                return info

            with mock.patch.object(
                    evidence.os, "fstat",
                    side_effect=fail_direct_state_identity_read):
                with self.assertRaises(ControlError) as caught:
                    evidence.write_manifest(
                        root, "ev_state_fstat", manifest(), ()
                    )
            self.assert_error_code(caught, "journal_identity_changed")
            self.assertEqual(str(caught.exception), "Journal identity changed")

    def test_evidence_identity_read_failure_is_stable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            evidence_dir = root / "evidence"
            evidence_dir.mkdir(mode=0o700)
            expected = evidence_dir.stat()
            expected_identity = (expected.st_dev, expected.st_ino)
            real_fstat = os.fstat
            matching_reads = [0]

            def fail_direct_evidence_identity_read(descriptor):
                info = real_fstat(descriptor)
                if (info.st_dev, info.st_ino) == expected_identity:
                    matching_reads[0] += 1
                    if matching_reads[0] == 2:
                        raise OSError(errno.EIO, "raw evidence identity failure")
                return info

            with mock.patch.object(
                    evidence.os, "fstat",
                    side_effect=fail_direct_evidence_identity_read):
                with self.assertRaises(ControlError) as caught:
                    evidence.write_manifest(
                        root, "ev_evidence_fstat", manifest(), ()
                    )
            self.assert_error_code(caught, "journal_identity_changed")
            self.assertEqual(str(caught.exception), "Journal identity changed")

    def test_unsupported_state_identity_read_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            expected = root.stat()
            expected_identity = (expected.st_dev, expected.st_ino)
            real_fstat = os.fstat
            matching_reads = [0]

            def reject_unsupported_state_fstat(descriptor):
                info = real_fstat(descriptor)
                if (info.st_dev, info.st_ino) == expected_identity:
                    matching_reads[0] += 1
                    if matching_reads[0] == 2:
                        raise NotImplementedError("raw unsupported state fstat")
                return info

            with mock.patch.object(
                    evidence.os, "fstat",
                    side_effect=reject_unsupported_state_fstat):
                with self.assertRaises(ControlError) as caught:
                    evidence.write_manifest(
                        root, "ev_state_unsupported", manifest(), ()
                    )
            self.assert_error_code(caught, "durability_unavailable")
            self.assertEqual(
                str(caught.exception), "Required durability is unavailable"
            )

    def test_unsupported_evidence_identity_read_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            evidence_dir = root / "evidence"
            evidence_dir.mkdir(mode=0o700)
            expected = evidence_dir.stat()
            expected_identity = (expected.st_dev, expected.st_ino)
            real_fstat = os.fstat
            matching_reads = [0]

            def reject_unsupported_evidence_fstat(descriptor):
                info = real_fstat(descriptor)
                if (info.st_dev, info.st_ino) == expected_identity:
                    matching_reads[0] += 1
                    if matching_reads[0] == 2:
                        raise NotImplementedError(
                            "raw unsupported evidence fstat"
                        )
                return info

            with mock.patch.object(
                    evidence.os, "fstat",
                    side_effect=reject_unsupported_evidence_fstat):
                with self.assertRaises(ControlError) as caught:
                    evidence.write_manifest(
                        root, "ev_evidence_unsupported", manifest(), ()
                    )
            self.assert_error_code(caught, "durability_unavailable")
            self.assertEqual(
                str(caught.exception), "Required durability is unavailable"
            )

    def test_rejected_payload_leaves_no_evidence_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            with self.assertRaises(ControlError) as caught:
                evidence.write_manifest(
                    root,
                    "ev_forbidden",
                    manifest(password={"approval-payload": "never-write"}),
                    (),
                )
            self.assert_error_code(caught, "forbidden_payload")
            self.assertFalse((root / "evidence").exists())

    def test_evidence_schema_is_versioned_additive_and_tiered(self):
        schema = json.loads(
            (pathlib.Path(evidence.__file__).parent / "schemas" / "v1"
             / "evidence.json").read_text(encoding="utf-8")
        )
        self.assertEqual(schema["$id"], "jx://schemas/v1/evidence-manifest")
        self.assertEqual(
            schema["$schema"], "http://json-schema.org/draft-07/schema#"
        )
        self.assertEqual(schema["properties"]["tier"]["enum"], [1, 2, 3])

        def assert_additive_objects(value, path):
            if isinstance(value, dict):
                if value.get("type") == "object":
                    self.assertIs(
                        value.get("additionalProperties"), True,
                        "%s closes an object boundary" % path,
                    )
                for key, item in value.items():
                    assert_additive_objects(item, path + "." + key)
            elif isinstance(value, list):
                for index, item in enumerate(value):
                    assert_additive_objects(item, "%s[%d]" % (path, index))

        assert_additive_objects(schema, "evidence.json")


if __name__ == "__main__":
    unittest.main()
