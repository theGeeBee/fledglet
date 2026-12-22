"""Read a public key through the documented local Sylve serial console."""

import errno
import os
import pty
import select
import signal
import time

from . import client, vm_seed


_OUTPUT_LIMIT = 1024 * 1024


def _read(fd):
    try:
        return os.read(fd, 8192)
    except OSError as error:
        if error.errno == errno.EIO:  # Linux PTY master after the slave closes.
            return b""
        raise


def _close_console(pid, fd):
    try:
        # cu's documented beginning-of-line disconnect sequence. Let it
        # release the serial device before terminating the owned session.
        os.write(fd, b"\r~.")
        until = time.monotonic() + 1
        while (remaining := until - time.monotonic()) > 0:
            if not select.select([fd], [], [], remaining)[0] or not _read(fd):
                break
    except OSError:
        pass  # The client may already have disconnected.
    finally:
        try:
            # Do not reap the leader before signalling its process group.
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            os.close(fd)
            os.waitpid(pid, 0)


def _capture(argv, marker, *, timeout):
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir("/")
            os.execve(argv[0], argv, {"PATH": client._NATIVE_PATH, "TERM": "dumb"})
        finally:
            os._exit(127)
    output = bytearray()
    try:
        deadline = time.monotonic() + timeout
        wake = time.monotonic()
        while (now := time.monotonic()) < deadline:
            if now >= wake:
                # Only a blank line. The selected Alpine getty rereads its
                # issue file without credentials or invoking a login shell.
                os.write(fd, b"\r")
                wake = now + 2
            if not select.select([fd], [], [], min(deadline, wake) - now)[0]:
                continue
            data = _read(fd)
            if not data:
                break
            output.extend(data)
            if len(output) > _OUTPUT_LIMIT:
                raise client.SylveError("Sylve serial console exceeded its observation limit.")
            if key := vm_seed.serial_public_key(output, marker):
                return key
        raise client.SylveError("Sylve serial console did not return the guest public key.")
    finally:
        _close_console(pid, fd)


def capture_public_key(binary, rid, marker, *, timeout=150):
    """Caller must bind the native VM identity before and after the console read."""
    if (not os.path.isabs(binary) or type(rid) is not int or not 1 <= rid <= 9999
            or type(timeout) not in (int, float) or not 0 < timeout <= 240):
        raise ValueError("Invalid Sylve serial console request")
    vm_seed._marker(marker)
    argv = [binary, "--config", client._CONFIG, "vms", "access", "serial", "--rid", str(rid)]
    try:
        return _capture(argv, marker, timeout=timeout)
    except OSError:
        raise client.SylveError("Could not read the native Sylve serial console.") from None
