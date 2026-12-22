#!/bin/sh
# newsyslog R hook: read PID files and signal only after dropping privileges.
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH

reopen()
{
    /usr/bin/env -i PATH="$PATH" /usr/bin/mdo -u "$1" \
        /usr/local/bin/python3 -I -B - "$@" <<'PYTHON'
import os
import pwd
import signal
import stat
import subprocess
import sys

user, path, binary = sys.argv[1:]
uid = pwd.getpwnam(user).pw_uid
if uid == 0 or os.geteuid() != uid:
    sys.exit("Talk log reopen requires the service account.")
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except FileNotFoundError:
    sys.exit(0)  # Service is stopped.
with os.fdopen(fd, "rb") as stream:
    info = os.fstat(stream.fileno())
    raw = stream.read(65)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1
            or info.st_mode & 0o022 or len(raw) > 64 or not raw.strip().isdigit()):
        sys.exit("Unsafe Talk service PID file.")
pid = int(raw)
if pid <= 1:
    sys.exit("Invalid Talk service PID.")
try:
    os.kill(pid, 0)
    identity = subprocess.run(
        ["/usr/bin/procstat", "-h", "-b", str(pid)], check=True,
        stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        stdout=subprocess.PIPE, text=True, timeout=5,
    ).stdout.split()
    if (len(identity) != 4 or identity[0] != str(pid)
            or identity[3] != "/usr/local/bin/" + binary):
        sys.exit("Unexpected Talk service process.")
    os.kill(pid, signal.SIGHUP)
except ProcessLookupError:
    pass
PYTHON
}

result=0
reopen cloudjanus /var/run/cloud-janus/janus.pid janus || result=1
reopen _turnserver /var/run/turnserver/turnserver.pid turnserver || result=1
exit "$result"
