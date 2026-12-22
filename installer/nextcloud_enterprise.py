"""Admit one administrator-supplied Nextcloud Server release archive."""

from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import stat

from . import jail_staging
from .private_files import require_ancestors


@dataclass(frozen=True)
class Archive:
    """Local input and an expected digest obtained from an authenticated vendor source."""

    path: Path
    digest: str

    def __post_init__(self):
        if not self.path.is_absolute() or ".." in self.path.parts:
            raise ValueError("Supply the absolute path to the vendor Nextcloud archive")
        if not re.fullmatch(r"[a-fA-F0-9]{64}", self.digest):
            raise ValueError("Supply the trusted vendor SHA-256 for the selected Nextcloud archive")
        object.__setattr__(self, "digest", self.digest.lower())

    def _open(self):
        require_ancestors(self.path.parent)
        fd = os.open(self.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        stream = os.fdopen(fd, "rb")
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) not in (0o400, 0o600) or info.st_nlink != 1
                or not info.st_size):
            stream.close()
            raise ValueError("Supply a root-owned, private regular Nextcloud archive (mode 0400 or 0600)")
        return stream

    def _copy_and_check(self, destination=None):
        digest = sha256()
        with self._open() as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
                if destination is not None:
                    destination.write(block)
        if digest.hexdigest() != self.digest:
            raise ValueError("The selected Nextcloud archive does not match the trusted vendor SHA-256")

    def verify(self):
        """Check the selected bytes before creating any native resources."""
        self._copy_and_check()

    def stage(self, directory):
        """Stream directly to the new jail; never stage a second copy on the host."""
        path = directory / "nextcloud-enterprise.tar"
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                self._copy_and_check(stream)
            jail_staging.new_file(directory / "nextcloud-enterprise.sha256", (self.digest + "\n").encode("ascii"))
        except BaseException:
            path.unlink()
            raise
