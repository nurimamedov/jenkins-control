"""Bounded, non-interactive subprocess capture shared by local and remote reads."""
import os
import selectors
import subprocess
import time


class CaptureError(Exception):
    pass


def terminate(process):
    try:
        if process.poll() is None:
            process.kill()
    except OSError:
        pass
    process.wait()


def bounded_output(process, timeout, maximum, input_bytes=None):
    selector = None
    try:
        buffers = [[], []]
        total = 0
        deadline = time.monotonic() + timeout
        selector = selectors.DefaultSelector()
        for index, stream in enumerate((process.stdout, process.stderr)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, index)
        offset = 0
        if input_bytes is not None:
            if type(input_bytes) is not bytes or process.stdin is None:
                raise CaptureError("invalid_input")
            os.set_blocking(process.stdin.fileno(), False)
            if input_bytes:
                selector.register(process.stdin, selectors.EVENT_WRITE, 2)
            else:
                process.stdin.close()
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CaptureError("timeout")
            try:
                events = selector.select(remaining)
            except InterruptedError:
                continue
            if not events:
                raise CaptureError("timeout")
            for key, unused_mask in events:
                if key.data == 2:
                    try:
                        written = os.write(key.fd, input_bytes[offset:offset + 16384])
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        raise CaptureError("invalid_input")
                    offset += written
                    if offset == len(input_bytes):
                        selector.unregister(key.fileobj)
                        process.stdin.close()
                    continue
                try:
                    chunk = os.read(key.fd, min(16384, maximum - total + 1))
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                total += len(chunk)
                if total > maximum:
                    raise CaptureError("output_limit")
                buffers[key.data].append(chunk)
        try:
            code = process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise CaptureError("timeout")
        return code, b"".join(buffers[0]), b"".join(buffers[1])
    except BaseException:
        terminate(process)
        raise
    finally:
        try:
            if selector is not None:
                selector.close()
        finally:
            for stream in (getattr(process, 'stdin', None), process.stdout, process.stderr):
                try:
                    if stream is not None:
                        stream.close()
                except OSError:
                    pass
