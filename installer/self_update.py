"""Stage an official installer release and atomically select its retained path."""

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tarfile
import tomllib
import uuid

from .discovery import fetch_releases
from .paths import INSTALLER_STATE_DIR, PROJECT_ROOT
from .private_files import (atomic_write, locked_state, read_private, require_ancestors,
                            require_directory, require_file)


PROJECT = "theGeeBee/fledglet"
RELEASES = f"https://api.github.com/repos/{PROJECT}/releases?per_page=100&page={{}}"
CURRENT = "current-installer"
SEMVER = r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}"
_CACHE_NAME = r"([a-f0-9]{64})-[a-zA-Z0-9_]+"


def _release_candidates(major):
    """Fetch once for both the update and the first pinned rollback candidate."""
    candidates = {}
    for page in range(1, 11):
        body = fetch_releases(RELEASES.format(page))
        try:
            releases = json.loads(body)
        except json.JSONDecodeError as error:
            raise ValueError("Malformed official release list") from error
        if not isinstance(releases, list) or len(releases) > 100:
            raise ValueError("Malformed official release list")
        for release in releases:
            if not isinstance(release, dict) or not isinstance(release.get("tag_name"), str):
                raise ValueError("Malformed official release list")
            tag = release["tag_name"]
            if (tag.startswith(f"v{major}.") and re.fullmatch("v" + SEMVER, tag)
                    and release.get("draft") is not True and release.get("prerelease") is not True):
                candidates.setdefault(tag[1:], []).append(release)
        if len(releases) < 100:
            break
    else:
        raise ValueError("Official release list exceeds its pagination limit; availability is indeterminate")
    return candidates


def _verified_release(candidates, version):
    if len(candidates[version]) != 1:
        raise ValueError("Official stable release tag is ambiguous")
    release, = candidates[version]
    assets = release.get("assets")
    if (release.get("draft") is not False or release.get("prerelease") is not False
            or release.get("immutable") is not True or not isinstance(assets, list)
            or any(not isinstance(asset, dict) or not isinstance(asset.get("name"), str) for asset in assets)):
        raise ValueError("Official stable release metadata is unavailable or unverified")
    asset_name = f"fledglet-{version}.tar.gz"
    url = f"https://github.com/{PROJECT}/releases/download/v{version}/{asset_name}"
    matches = [asset for asset in assets if asset["name"] == asset_name]
    if len(matches) != 1:
        raise ValueError("Official release has no unique verified SHA256 archive")
    asset, = matches
    digest = asset.get("digest")
    if (asset.get("browser_download_url") != url or asset.get("state") != "uploaded"
            or not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest)):
        raise ValueError("Official release has no unique verified SHA256 archive")
    return url, digest[7:]


def _version(payload):
    project = tomllib.loads((payload / "release.toml").read_text()).get("project")
    if not isinstance(project, dict):
        raise ValueError("Installer payload does not declare a valid fledglet version")
    version = project.get("version", "")
    if (project.get("name") != "fledglet" or not isinstance(version, str)
            or not re.fullmatch(SEMVER + r"(?:-dev)?", version)):
        raise ValueError("Installer payload does not declare a valid fledglet version")
    return version


def _walk_failed(error):
    raise error


def _retained_payload(root, payload, expected_digest=None):
    match = re.fullmatch(_CACHE_NAME, payload.parent.name)
    if (not payload.is_absolute() or ".." in payload.parts or payload.name != "fledglet"
            or payload.parent.parent != root / "downloads" or not match):
        raise ValueError("Installer selection does not name a retained release")
    digest = match[1]
    if expected_digest is not None and digest != expected_digest:
        raise ValueError("Staged installer does not match the selected release digest")
    require_ancestors(payload)
    for directory in (root, payload.parent.parent, payload.parent, payload):
        require_directory(directory, private=True)
    require_file((payload / "install.sh").lstat(), 1024 * 1024)

    archive_path = payload.parent / "release.tar.gz"
    require_file(archive_path.lstat(), 64 * 1024 * 1024, private=True)
    with archive_path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("Retained installer archive no longer matches its pinned digest")
        stream.seek(0)
        # An intact archive does not prove that the unpacked files still match.
        files = {}
        for directory, children, names in os.walk(payload, onerror=_walk_failed):
            parent = Path(directory)
            for name in children:
                require_directory(parent / name)
            for name in names:
                path = parent / name
                files[path.relative_to(payload.parent).as_posix()] = path
        mismatch = "Unpacked installer files do not match the verified archive"
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            for member in archive:
                if member.isdir():
                    continue
                path = files.pop(member.name, None)
                if not member.isfile() or path is None:
                    raise ValueError(mismatch)
                info = path.lstat()
                require_file(info, member.size)
                if info.st_size != member.size:
                    raise ValueError(mismatch)
                with path.open("rb") as disk, archive.extractfile(member) as packaged:
                    packaged_digest = hashlib.file_digest(packaged, "sha256").digest()
                    if hashlib.file_digest(disk, "sha256").digest() != packaged_digest:
                        raise ValueError(mismatch)
        if files:
            raise ValueError(mismatch)
    return payload


def _verified_running_payload(root):
    """Verify local bytes; a pin alone does not establish a stable release."""
    if PROJECT_ROOT.parent.parent == root / "downloads" and re.fullmatch(_CACHE_NAME, PROJECT_ROOT.parent.name):
        return _retained_payload(root, PROJECT_ROOT)
    return None


def _read_selection(root, link):
    try:
        info = link.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid():
        raise ValueError("Installer selection is not an owned symlink")
    return _retained_payload(root, Path(os.readlink(link)))


def _stage(url, digest):
    result = subprocess.run(
        ["/bin/sh", str(PROJECT_ROOT / "install.sh"), "--archive", url, "--sha256", digest, "_stage-self-update"],
        check=True, text=True, stdout=subprocess.PIPE,
    )
    return Path(result.stdout.rstrip("\n"))


def _sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _activate(link, target):
    pending = link.with_name(".pending-installer-" + uuid.uuid4().hex)
    pending.symlink_to(target)
    try:
        os.replace(pending, link)
        _sync(link.parent)
    finally:
        if pending.is_symlink():
            pending.unlink()


def _launcher(root):
    path = root / "install.sh"
    link = shlex.quote(str(root / CURRENT))
    downloads = shlex.quote(str(root / "downloads"))
    text = f"""#!/bin/sh
set -eu
target=$(/usr/bin/readlink {link}) || {{ echo 'No active verified installer' >&2; exit 1; }}
case "$target" in
    {downloads}/*/fledglet) exec /bin/sh "$target/install.sh" "$@" ;;
    *) echo 'Invalid active installer selection' >&2; exit 1 ;;
esac
"""
    try:
        path.lstat()
    except FileNotFoundError:
        atomic_write(path, text, mode=0o700)
    else:
        if read_private(path) != text:
            raise ValueError("Stable installer launcher differs; refusing replacement")
    return path


def update(ui, *, rollback=False, root=INSTALLER_STATE_DIR):
    """Update only the installer, independently of any deployed applications."""
    with locked_state(root) as root:
        run(root, ui, rollback=rollback)


def run(root, ui, *, rollback=False):
    """Select an installer while the caller holds the installer operation lock."""
    root = Path(root)
    link = root / CURRENT
    active = _read_selection(root, link)
    if active is not None and active != PROJECT_ROOT:
        raise ValueError(f"Use sh {root / 'install.sh'} self-update to manage the active installer")
    prior = active or _verified_running_payload(root)
    running = _version(PROJECT_ROOT)
    major = running.split(".", 1)[0]
    # A development checkout may select a stable release but cannot become
    # a stable rollback target, even when bootstrapped from a pinned archive.
    if running.endswith("-dev"):
        prior = None
    if rollback:
        previous = _read_selection(root, active.parent / "previous") if active is not None else None
        if previous is None or previous == active:
            raise ValueError("No previous installer selection is available for rollback")
        selected = _version(previous)
        if selected.endswith("-dev"):
            raise ValueError("A development build cannot be a stable rollback target")
        if selected.split(".", 1)[0] != major:
            raise ValueError("A different installer major release cannot be selected by rollback")
        if ui.confirm(f"Switch installer from v{running} back to v{selected}? No instances will change."):
            _launcher(root)
            _activate(link, previous)
            ui.message(f"Active installer: v{selected}")
        return

    candidates = _release_candidates(major)
    if not candidates:
        ui.message(f"Running installer: v{running}\nNo official stable installer was found in the v{major} release line. "
                   "No change was made.")
        return
    # Select before checking trust: never fall back from an unverified newest tag.
    selected = max(candidates, key=lambda version: tuple(map(int, version.split("."))))
    url, digest = _verified_release(candidates, selected)
    ui.message(f"Running installer: v{running}\nLatest published stable installer in the v{major} release line: v{selected}")
    if tuple(map(int, selected.split("."))) < tuple(map(int, running.removesuffix("-dev").split("."))):
        ui.message("No newer official stable installer is available. You are running a newer build; it was not downgraded. "
                   "No instances were changed.")
        return
    if selected == running and active is not None and active.parent.name.startswith(digest + "-"):
        ui.message("The published stable installer is already active. Nothing changed.")
        return
    if prior is not None and active is None:
        # A rolling download may carry the last stable version number. Only
        # the exact immutable asset can seed an offline rollback chain.
        try:
            expected = _verified_release(candidates, running)[1] if running in candidates else None
        except ValueError as error:
            ui.message(f"Cannot verify the original v{running} download: {error}")
            expected = None
        if expected is None or not prior.parent.name.startswith(expected + "-"):
            ui.message("This download is not a verified stable release; it will not be a rollback target.")
            prior = None
    if not ui.confirm(f"Verify and activate installer v{selected}? No instances will change."):
        ui.message("Installer update canceled. Nothing was activated.")
        return
    target = _retained_payload(root, _stage(url, digest), digest)
    if (_version(target) != selected or not (target / "installer/self_update.py").is_file()
            or target == active):
        raise ValueError("Staged installer does not match the selected stable release")
    # The static plan path needs no root host probes, bootstrap or application writes.
    subprocess.run(["/bin/sh", str(target / "install.sh"), "plan",
                    str(target / "examples/nextcloud-only.json")], check=True, timeout=30, stdout=subprocess.DEVNULL)
    for directory, _, files in os.walk(target, topdown=False, onerror=_walk_failed):
        parent = Path(directory)
        for name in files:
            _sync(parent / name)
        _sync(parent)
    _sync(target.parent / "release.tar.gz")
    if prior is not None:
        (target.parent / "previous").symlink_to(prior)
    _sync(target.parent)
    _sync(target.parent.parent)
    launcher = _launcher(root)
    _activate(link, target)
    ui.message(f"Activated installer v{selected} for future launches. No instances were changed.\n"
               f"This session is still running v{running}. To open the newly active installer: sh {launcher}")


def main(argv=None):
    import argparse
    import sys
    from types import SimpleNamespace

    parser = argparse.ArgumentParser(prog="fledglet self-update", description=__doc__)
    parser.add_argument("--rollback", action="store_true", help="Select the previous verified installer")
    args = parser.parse_args(argv)
    if not (os.geteuid() == 0 and os.uname().sysname == "FreeBSD" and sys.stdin.isatty() and sys.stdout.isatty()):
        print("Installer update requires an interactive root terminal on the FreeBSD host.", file=sys.stderr)
        return 1
    ui = SimpleNamespace(
        confirm=lambda message: input(f"{message} [y/N]: ").strip().lower() in ("y", "yes"),
        message=print,
    )
    try:
        update(ui, rollback=args.rollback)
    except (OSError, EOFError, ValueError, RuntimeError, subprocess.SubprocessError, tarfile.TarError) as error:
        print(f"Installer update did not complete: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInstaller update interrupted. Check the stable launcher to see the active selection.", file=sys.stderr)
        return 1
    return 0
