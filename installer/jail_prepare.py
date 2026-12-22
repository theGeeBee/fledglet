"""Concrete host observations and directory preparation shared by jail managers."""

import json
import re
import stat


def require_compatible_kernel(output, release):
    # A running jail shares the booted kernel, not necessarily the installed one.
    kernel = re.match(r"^([0-9]+)\.([0-9]+)-", output("/bin/freebsd-version", "-r"))
    selected = re.fullmatch(r"([0-9]+)\.([0-9]+)-RELEASE", release)
    if kernel is None or selected is None:
        raise ValueError("Could not compare the running FreeBSD kernel with the selected jail release")
    if tuple(map(int, kernel.groups())) < tuple(map(int, selected.groups())):
        raise ValueError("The selected jail release is newer than the running FreeBSD kernel")


def directory(path, boundary, *, create=False, missing_ok=False):
    """Walk below an already validated filesystem root without following links."""
    current = boundary
    for part in path.relative_to(boundary).parts:
        current /= part
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            if missing_ok:
                return None
            if not create:
                raise
            current.mkdir(mode=0o755)
            current.chmod(0o755)  # The host launcher uses a private umask.
        else:
            if not stat.S_ISDIR(mode):
                raise ValueError(f"Expected a real directory, not a symlink: {current}")
    return current


def require_visible(output, paths, expected):
    """Distinguish a listed mount from the filesystem actually reached."""
    data = output("/bin/df", "-T", "--libxo", "json", *(str(path) for path in paths))
    try:
        rows = json.loads(data)["storage-system-information"]["filesystem"]
        actual = [(row["name"], row["mounted-on"], row["type"].strip()) for row in rows]
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ValueError("Could not observe the selected jail filesystems") from None
    if actual != expected:
        raise ValueError("A selected jail path is not covered by the expected filesystem")


def require_backing_directory(source, target):
    # FreeBSD nullfs preserves inode and generation, not device number. A
    # pathname printed by mount can still name an old, since renamed vnode.
    left, right = source.stat(), target.stat()
    if (left.st_ino, getattr(left, "st_gen", None)) != (right.st_ino, getattr(right, "st_gen", None)):
        raise ValueError(f"The live mount does not reference the selected backing directory: {target}")


def destination(target, root, sources):
    """For a nested projection, prepare the directory in its parent's source."""
    for parent in target.parents:
        if parent in sources:
            source = sources[parent]
            return source, source / target.relative_to(parent)
    return root, target


def stage_volume(output, volume, source, prepared):
    """Create guest-visible contents below a host-only dataset mountpoint."""
    source.mkdir(mode=0o755)
    source.chmod(0o755)
    source.parent.chmod(0o700)
    if volume.seed:
        output("/bin/cp", "-a", str(prepared) + "/.", str(source))
