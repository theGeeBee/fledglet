"""Run native commands without disclosing private worker output."""

import os
import signal
import subprocess
import time


class PrivateCommandError(RuntimeError):
    """A private command failed; the diagnostic contains only local status."""


class Runner:
    def __init__(self, *, heartbeat=None):
        self.heartbeat = heartbeat

    def run(self, *args, capture=True, check=True, timeout=3600, input=None, stdin_file=None, hide_output=False,
            progress_label=None, env=None):
        if input is not None and stdin_file is not None:
            raise ValueError("Choose either inline input or a file stream")
        private = input is not None or stdin_file is not None or hide_output
        capture = capture or private
        options = {
            "text": True, "stdout": subprocess.PIPE if capture else None,
            "stderr": subprocess.PIPE if capture else None, "umask": 0o022,
        }
        if env is not None:
            options["env"] = env
        if stdin_file is not None:
            options["stdin"] = stdin_file
        command = [str(arg) for arg in args]
        try:
            if progress_label is None:
                result = subprocess.run(command, input=input, timeout=timeout, check=False, **options)
            else:
                result = self._with_progress(command, input, timeout, str(progress_label), options)
        except (subprocess.SubprocessError, OSError, UnicodeError) as error:
            if not private:
                raise
            if isinstance(error, (subprocess.TimeoutExpired, subprocess.CalledProcessError)):
                error.output = error.stderr = None
            if isinstance(error, subprocess.TimeoutExpired):
                raise PrivateCommandError(f"timed out after {timeout} seconds") from None
            raise PrivateCommandError("private command could not complete") from None
        if check and result.returncode:
            if private:
                raise PrivateCommandError(f"private command failed (exit status {result.returncode})")
            detail = (result.stderr or "").strip()
            raise RuntimeError(f"Command failed ({result.returncode}): {' '.join(command)}\n{detail}")
        return result

    def _with_progress(self, command, input, timeout, label, options):
        started = time.monotonic()
        if input is not None:
            options["stdin"] = subprocess.PIPE
        with subprocess.Popen(command, start_new_session=True, **options) as process:
            try:
                while True:
                    remaining = timeout - (time.monotonic() - started)
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(command, timeout)
                    try:
                        stdout, stderr = process.communicate(input=input, timeout=min(30, remaining))
                        return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
                    except subprocess.TimeoutExpired:
                        input = None  # communicate retains its unsent input on retry.
                        elapsed = int(time.monotonic() - started)
                        message = f"  {label}: still running ({elapsed}s elapsed); private output is not displayed."
                        if self.heartbeat is None:
                            print(message, flush=True)
                        else:
                            self.heartbeat(message)
            except BaseException:
                # Bound cleanup even if a descendant inherited capture pipes.
                if process.returncode is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                try:
                    process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    for stream in (process.stdin, process.stdout, process.stderr):
                        if stream is not None:
                            stream.close()
                    process.wait(timeout=5)
                raise

    def output(self, *args):
        return self.run(*args).stdout.strip()
