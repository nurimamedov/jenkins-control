"""Real backend on loopback. No extended configuration or network access."""
import io
import json
import os
import pathlib
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from jx_control import admin, cli, protocol
from test_jx_control_cli import CONTEXT


@unittest.skipUnless(os.environ.get('JX_TEST_JKIT_BIN'), 'compiled backend not supplied')
class AdminBinaryTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = pathlib.Path(root.name).resolve()
        self.posts = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                path = self.path.split('?')[0]
                if path == '/crumbIssuer/api/json':
                    self.send_error(404)
                    return
                if path == '/job/ALPHA/job/demo/42/logText/progressiveText':
                    self.send_response(200)
                    self.send_header('X-Text-Size', '15')
                    self.send_header('X-More-Data', 'false')
                    self.end_headers()
                    self.wfile.write(b'line1\nline2\nOK\n')
                    return
                if path == '/job/ALPHA/job/demo/42/api/json':
                    data = dict(number=42, building=False, timestamp=2, result='SUCCESS')
                elif path == '/credentials/store/system/domain/_/api/json':
                    data = {'credentials': [dict(id='demo', typeName='Secret text',
                                                 description='metadata', secret='canary')]}
                elif path == '/job/ALPHA/api/json':
                    data = {'jobs': [dict(name='demo', _class='hudson.model.FreeStyleProject')]}
                else:
                    self.send_error(403, 'canary')
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())

            def do_POST(self):
                owner.posts.append(self.path)
                self.send_response(303)
                self.send_header('Location', '/job/ALPHA/job/demo/')
                self.end_headers()

        server = HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        origin = 'http://127.0.0.1:%d' % server.server_port
        patch = mock.patch.object(admin, 'ORIGIN', origin)
        patch.start()
        self.addCleanup(patch.stop)
        cfg = self.root / 'config.yml'
        cfg.write_text('hosts:\n  "%s":\n    user: fixture\n    token: fixture\n    default: true\n' % origin)
        cfg.chmod(0o600)
        self.env = {'JX_JKIT_BIN': os.environ['JX_TEST_JKIT_BIN'], 'JKIT_CONFIG_DIR': str(self.root)}

    def invoke(self, args, payload=None, expected=0):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryFile() as stream, mock.patch('sys.stdin', stream):
            stream.write(json.dumps(payload or {}).encode())
            stream.seek(0)
            code = cli.main(args, environ=self.env, stdout=out, stderr=err, context=CONTEXT)
        self.assertNotIn('canary', out.getvalue() + err.getvalue())
        self.assertEqual(code, expected, out.getvalue()[:1500])
        rows = [json.loads(row) for row in out.getvalue().splitlines()]
        for row in rows:
            protocol.validate_envelope(row)
        return rows

    def test_reads_and_policy(self):
        args = ['--json', 'admin', 'credentials', 'metadata']
        data = self.invoke(args, {'store':'system', 'id':'demo'})[0]['data']['data']
        self.assertEqual(data['metadata']['description'], 'metadata')
        self.invoke(args, {'store':'system', 'id':'demo', 'secret':'canary'}, 5)
        self.invoke(['--async'] + args, expected=2)
        self.invoke(['--json','doctor','--remote'], expected=3)
        self.assertFalse(self.posts)

    def test_plan_change_apply_receipt(self):
        args = ['--json','admin','pipeline','replay','--idempotency-key','one']
        payload = dict(job='ALPHA/demo',build='42',script='canary')
        planned = self.invoke(args, payload)[0]['data']
        self.assertEqual(planned['state'],'planned')
        args += ['--approve', planned['requestHash']]
        self.invoke(args, dict(payload,script='other'), 4)
        self.assertFalse(self.posts)
        self.assertEqual(self.invoke(args, payload)[0]['data']['state'], 'accepted')
        self.invoke(args, payload, 7)
        self.assertEqual(self.posts, ['/job/ALPHA/job/demo/42/replay/run'])
        receipt = self.invoke(['--json','admin','local','receipt','--idempotency-key','one'])
        self.assertEqual(receipt[0]['data']['data']['state'], 'accepted')

    def test_console(self):
        rows = self.invoke(['--jsonl','console','ALPHA/demo','42','--regex','^line','--tail','0'])
        self.assertEqual([row['data']['type'] for row in rows], ['line','line','summary'])
