import subprocess
import sys
import time
import unittest

from jx_control.process import bounded_output, CaptureError


class BoundedInputTest(unittest.TestCase):
    def process(self, source):
        return subprocess.Popen([sys.executable, '-c', source], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def test_input_and_output_can_exceed_pipe_capacity_without_deadlock(self):
        data = b'x' * (1024 * 1024)
        process = self.process('import sys; sys.stdout.buffer.write(b"y"*100000); sys.stdout.flush(); d=sys.stdin.buffer.read(); sys.stdout.buffer.write(d)')
        code, out, err = bounded_output(process, 5, len(data) + 100000, input_bytes=data)
        self.assertEqual((code, out, err), (0, b'y' * 100000 + data, b''))

    def test_stalled_stdin_is_killed_on_shared_deadline(self):
        process = self.process('import time; time.sleep(10)')
        started = time.monotonic()
        with self.assertRaises(CaptureError):
            bounded_output(process, .1, 1024, input_bytes=b'x' * 1000000)
        self.assertLess(time.monotonic() - started, 2)
        self.assertIsNotNone(process.poll())


if __name__ == '__main__':
    unittest.main()
