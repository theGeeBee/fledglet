"""Private file operations shared by installation attempts and installer updates."""

from contextlib import contextmanager
import errno
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile


def atomic_write(path, text, mode=0o600):
    """Never truncate the last good journal/config; fsync file and directory."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Refusing to replace a symlink with managed state")
    fd, temporary = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb" if isinstance(text, bytes) else "w") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)  # Only our uncommitted temporary file.


def atomic_json(path, value):
    atomic_write(path, json.dumps(value, indent=2, sort_keys=True) + "\n")


def read_private(path):
    path = Path(path)
    message = f"{path} must be an owner-only regular file owned by the invoking user"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.EMLINK):
            raise ValueError(message) from None
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError(message)
        with os.fdopen(fd, closefd=False) as stream:
            return stream.read()
    finally:
        os.close(fd)


def require_ancestors(path):
    for parent in reversed((path, *path.parents)):
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or (info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX))):
            raise ValueError("Unsafe artifact directory ancestry")


def require_directory(path, *, private=False):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or (stat.S_IMODE(info.st_mode) != 0o700 if private else info.st_mode & 0o7022)):
        raise ValueError("Unsafe artifact directory")


def require_file(info, limit, *, private=False):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
            or not 0 <= info.st_size <= limit
            or (stat.S_IMODE(info.st_mode) != 0o600 if private else info.st_mode & 0o7022)):
        raise ValueError("Unsafe artifact file or byte bound exceeded")


class OperationLockBusy(RuntimeError):
    """The host installer operation lock is held."""


@contextmanager
def operation_lock(root, *, create=True):
    """Hold the nonblocking host operation lock in an already private directory."""
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    if create:
        flags |= os.O_CREAT
    descriptor = os.open(Path(root) / "operation.lock", flags, 0o600)
    with os.fdopen(descriptor, "w") as lock:
        info = os.fstat(lock.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise ValueError("Unsafe global operation lock")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise OperationLockBusy("Another installer operation is active on this host") from None
        yield


@contextmanager
def locked_state(root):
    """Create/open a private state namespace and hold its host operation lock."""
    root = Path(root)
    require_ancestors(root.parent)
    root.mkdir(mode=0o700, exist_ok=True)
    require_directory(root, private=True)
    with operation_lock(root):
        yield root
