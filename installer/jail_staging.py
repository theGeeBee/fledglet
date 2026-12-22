"""Fresh, protected application staging below a caller-verified jail root."""

import os
from pathlib import Path
import stat

from .private_files import atomic_write, require_ancestors, require_directory


def target(root):
    root = Path(root)
    if root.anchor != "/" or root == Path("/") or ".." in root.parts:
        raise ValueError("Expected the exact native jail root before staging")
    require_ancestors(root)
    parent = root / "root"
    require_directory(parent)
    return parent / "fledglet"


def new_file(path, data):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def stage(root, files):
    """Create one private tree, without replacing an incumbent or following links."""
    paths = [(Path(name), value) for name, value in files.items()]
    if any(not path.parts or path.is_absolute() or ".." in path.parts for path, _ in paths):
        raise ValueError("Expected relative application staging paths")
    destination = target(root)
    destination.mkdir(mode=0o700)
    for relative, value in paths:
        parent = destination
        for component in relative.parts[:-1]:
            parent /= component
            parent.mkdir(mode=0o700, exist_ok=True)
            require_directory(parent, private=True)
        new_file(parent / relative.name, value)
    return destination


def private_hostname(root, hostname, address):
    """Keep the HTTPS name while routing a new app jail to its paired peer."""
    path = Path(root) / "etc/hosts"
    require_ancestors(path.parent)
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or info.st_mode & 0o022):
        raise ValueError("Unsafe application jail hosts file")
    text = path.read_text()
    assigned = set()
    for line in text.splitlines():
        fields = line.partition("#")[0].lower().split()
        if hostname.lower() in fields[1:]:
            assigned.add(fields[0])
    if assigned and assigned != {address}:
        raise ValueError("Jail hosts file already routes the Nextcloud hostname elsewhere")
    if not assigned:
        atomic_write(path, text.rstrip("\n") + f"\n{address} {hostname}\n", stat.S_IMODE(info.st_mode))
