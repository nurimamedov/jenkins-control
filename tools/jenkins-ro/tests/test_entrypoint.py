"""Exercise the stdio MCP launcher using the saved diagnostic and a local fake CLI."""
import asyncio
import sys
import json
import os
from pathlib import Path
import tempfile
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
CANARY = {"status": "succeeded", "data": {"summary": {"result": "SUCCESS", "suspectedMaskedFailure": True},
          "complete": False, "items": [{"kind": "finding", "scope": "console_tail", "sampleLine": 165,
          "text": "ERROR: sample", "evidence": "https://jenkins.example.com/job/ALPHA/job/test/850/console"}]}}


class EntrypointTest(unittest.TestCase):
    def test_stdio_diagnose_uses_documented_jx_route_and_checkout(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temp:
            tmp = Path(temp)
            exe = tmp / 'jx'
            trace = tmp / 'calls'
            exe.write_text('''#!/usr/bin/env python3
import json, os, sys
with open(os.environ['TEST_TRACE'], 'a') as f:
    f.write(json.dumps([os.getcwd(), sys.argv[1:]]) + '\\n')
args = sys.argv[1:]
if args[:2] == ['--json', 'diagnose']:
    print(open(os.environ['TEST_CANARY']).read())
elif args and args[0] == '--json':
    print(json.dumps({'status':'succeeded', 'data':{'items':[], 'summary':{}}}))
else:
    print('')
''')
            exe.chmod(0o755)
            canary = tmp / 'canary.json'
            canary.write_text(json.dumps(CANARY))
            env = dict(os.environ, JX_PATH=str(exe), JX_CHECKOUT=temp,
                       TEST_TRACE=str(trace), TEST_CANARY=str(canary))
            params = StdioServerParameters(command=sys.executable, args=['-I', str(ROOT / 'server.py')], env=env)
            async def run():
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        return await session.call_tool('diagnose', {'url': 'ALPHA/releases/publish/chart/850'})
            result = asyncio.run(run())
            output = '\n'.join(c.text for c in result.content if c.type == 'text')
            self.assertIn('#850 SUCCESS', output)
            self.assertIn('console_tail sample line 165', output)
            calls = [json.loads(line) for line in trace.read_text().splitlines()]
            calls = [(cwd, args) for cwd, args in calls if args[:2] == ['--json', 'diagnose']]
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][0], temp)
            self.assertTrue(calls[0][1][2].endswith('/850/'))
