"""Verify and stream an official office image archive to its selected guest."""

from dataclasses import dataclass
from hashlib import file_digest
import os
from pathlib import Path
import re
import stat

from .paths import RESOURCES
from .private_files import require_ancestors


_WORKER = RESOURCES / "vm/office-image-load.sh"
_LOAD_ERRORS = {
    65: "The received office archive does not match the trusted vendor SHA-256.",
    66: "The guest could not stage or clear the temporary office archive; check /var/tmp and available disk space.",
    67: "The dedicated Docker image store is not empty; the archive could replace existing tags.",
    68: "Docker could not load the vendor archive for Linux amd64; check the image format and guest disk space.",
    69: "The archive did not load the selected Linux amd64 vendor image tag.",
}


class OfficeArchiveError(ValueError):
    """Fixed guidance for private office archive input and transfer failures."""


@dataclass(frozen=True)
class Archive:
    path: Path
    digest: str

    def __post_init__(self):
        if not self.path.is_absolute() or ".." in self.path.parts:
            raise OfficeArchiveError("Supply the absolute path to the vendor office Docker archive.")
        if not isinstance(self.digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", self.digest):
            raise OfficeArchiveError("Supply the independently trusted vendor SHA-256 for the office archive.")
        object.__setattr__(self, "digest", self.digest.lower())

    def _open(self):
        error = "Supply a private regular office archive owned by the installer user (mode 0400 or 0600)."
        try:
            require_ancestors(self.path.parent)
            stream = os.fdopen(os.open(self.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb")
        except (OSError, ValueError):
            raise OfficeArchiveError(error) from None
        try:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) not in (0o400, 0o600) or info.st_nlink != 1
                    or not info.st_size):
                raise OfficeArchiveError(error)
        except BaseException:
            stream.close()
            raise
        return stream

    def verify(self):
        try:
            with self._open() as source:
                matches = file_digest(source, "sha256").hexdigest() == self.digest
        except OSError:
            raise OfficeArchiveError("Could not read the protected vendor office archive.") from None
        if not matches:
            raise OfficeArchiveError("The selected office archive does not match the trusted vendor SHA-256.")


def load_arguments(run, image, archive):
    """Return the worker's local-only image option after a verified Docker load."""
    if archive is None:
        return ()
    with archive._open() as source:
        result = run(("/bin/sh", "-c", _WORKER.read_text(), _WORKER.name, image, archive.digest),
                     stdin_file=source, timeout=1800, check=False)
    if result.returncode:
        raise OfficeArchiveError(_LOAD_ERRORS.get(result.returncode, "Could not load the office archive on the guest."))
    identity = result.stdout.strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", identity):
        raise OfficeArchiveError("Docker did not return an immutable ID for the loaded vendor image.")
    return ("--loaded", identity)
