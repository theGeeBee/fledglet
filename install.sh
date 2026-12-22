#!/bin/sh

# The operator entrypoint, from a checkout or a verified release archive.
set +x
set +v
set -eu

fail() {
	printf 'Error: %s\n' "$*" >&2
	exit 1
}

usage() {
	cat <<'USAGE'
fledglet  |  made for FreeBSD

Guided installation:
  sh install.sh                       Start the guided installer.
  sh install.sh --plain               Use numbered terminal prompts.

Other commands:
  sh install.sh install --config FILE Install from a saved configuration.
  sh install.sh plan FILE             Preview a configuration offline.
  sh install.sh resume ATTEMPT        Resume an install stopped before app setup.
  sh install.sh serve [--port PORT]   Start the temporary local browser installer.
  sh install.sh self-update [--rollback]
                                      Change the installer, not installed apps.
  sh install.sh --help                Show this help.

Install from a verified archive (local file or HTTPS URL, trusted SHA-256):
  sh install.sh --archive SOURCE --sha256 DIGEST install --config FILE

FILE is relative to the caller's working directory. All commands except help
require Python 3.11 or later. Except for plan and help, use an interactive
root terminal on a FreeBSD 15 or later amd64 host, outside a jail.
USAGE
}

require_installer_host() {
	[ "$(id -u)" = 0 ] && [ "$(uname -s)" = FreeBSD ] && [ "$(uname -m)" = amd64 ] \
		|| fail 'Run as root on a FreeBSD 15 or later amd64 host.'
	[ "$(sysctl -n security.jail.jailed)" = 0 ] || fail 'Run on the host, outside any jail.'
	userland=$(freebsd-version -u) || fail 'Cannot determine the FreeBSD userland version.'
	major=${userland%%.*}
	case "$major" in ''|*[!0-9]*) fail 'Cannot determine the FreeBSD userland major version.' ;; esac
	[ "$major" -ge 15 ] || fail 'FreeBSD 15 or later is required.'
}

require_terminal() {
	[ -t 0 ] && [ -t 1 ] || fail 'An interactive terminal is required.'
}

confirm() {
	printf '%s [y/N]: ' "$1" >&2
	IFS= read -r reply || return 1
	case "$reply" in y|Y|yes|YES|Yes) return 0 ;; *) return 1 ;; esac
}

require_python() {
	if ! command -v python3 >/dev/null 2>&1 ||
		! python3 -I -B -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
		fail 'Python 3.11 or later is required; install it before running this command.'
	fi
}

bootstrap_archive() {
	# This self-contained, stdlib verifier must work before installer/ exists.
	# stdout contains only the verified release directory; diagnostics use stderr.
	python3 -I -B - "$archive_source" "$archive_sha256" <<'PY_ARCHIVE'
import gzip
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit

CACHE = Path("/var/db/fledglet/downloads")
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_EXPANDED = 256 * 1024 * 1024
MAX_FILE = 32 * 1024 * 1024
MAX_ENTRIES = 4096
DIRECTORIES = {"installer", "resources", "docs", "examples", "tools"}
ROOT_FILES = {"install.sh", "LICENSE", "release.toml", "README.md"}


def copy_bounded(source, destination, limit):
    total = 0
    while True:
        block = source.read(min(1024 * 1024, limit - total + 1))
        if not block:
            return total
        total += len(block)
        if total > limit:
            raise ValueError("Release archive exceeds the size limit")
        destination.write(block)


def validate_source(source):
    if any(ord(char) < 32 or ord(char) == 127 for char in source):
        raise ValueError("Archive source contains a control character")
    url = urlsplit(source)
    if url.scheme or url.netloc:
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.password is not None or url.query or url.fragment):
            raise ValueError("Use an HTTPS archive URL without credentials, query or fragment, or a local file path")
        return True
    if not source:
        raise ValueError("An archive source is required")
    return False


def private_cache(cache):
    # Reject symlinks and writable ancestors before creating root-owned state.
    for parent in reversed(cache.parent.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Archive cache ancestors must be root-owned directories without group/other writes")
    for directory in (cache.parent, cache):
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Archive cache directories must be root-owned, private (0700), and not symlinks")


def acquire(source, target):
    if validate_source(source):
        environment = {key: value for key, value in os.environ.items()
                       if key not in ("SSL_NO_VERIFY_PEER", "SSL_NO_VERIFY_HOSTNAME", "SSL_ALLOW_SSL3")}
        # fetch is in FreeBSD base; certificates are verified normally. Bound
        # the stream before writing it, even when Content-Length is missing.
        with subprocess.Popen(["/usr/bin/fetch", "-T", "60", "-o", "-", source],
                              stdout=subprocess.PIPE, env=environment) as process:
            try:
                with target.open("xb") as output:
                    copy_bounded(process.stdout, output, MAX_ARCHIVE)
                if process.wait(timeout=65):
                    raise ValueError("Archive download failed")
            except BaseException:
                process.kill()
                process.wait()
                raise
    else:
        descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as input_file:
            if not stat.S_ISREG(os.fstat(input_file.fileno()).st_mode):
                raise ValueError("Local archive must be a regular file")
            with target.open("xb") as output:
                copy_bounded(input_file, output, MAX_ARCHIVE)


def checked_members(archive):
    members, names, expanded = [], {}, 0
    for member in archive:
        if len(members) >= MAX_ENTRIES:
            raise ValueError("Release archive contains too many entries")
        name = member.name.rstrip("/") if member.isdir() else member.name
        parts = name.split("/")
        if (len(name) > 1024 or not parts or parts[0] != "fledglet"
                or any(part in ("", ".", "..") for part in parts) or "\\" in name
                or any(ord(char) < 32 or ord(char) == 127 for char in name)):
            raise ValueError("Unsafe release archive path")
        if name in names:
            raise ValueError("Duplicate release archive path")
        if not (member.isfile() or member.isdir()) or member.sparse is not None:
            raise ValueError("Release archive may contain only regular files and directories")
        if len(parts) == 1 and not member.isdir():
            raise ValueError("Release root must be a directory")
        if len(parts) > 1 and parts[1] == "assets":
            allowed_assets = {"fledglet/assets/branding/nextcloud/" + image for image in
                              ("logo.png", "logoheader.png", "favicon.png", "background.jpg")}
            allowed_dirs = {"fledglet/assets", "fledglet/assets/branding",
                            "fledglet/assets/branding/nextcloud"}
            if not ((member.isfile() and name in allowed_assets) or (member.isdir() and name in allowed_dirs)):
                raise ValueError("Unexpected branding asset path")
        elif len(parts) > 1 and parts[1] == "scripts":
            scripts = {"install-sylve-tip.sh", "pkg-signed-refresh.sh", "populate-jail.sh"}
            if not ((member.isfile() and len(parts) == 3 and parts[2] in scripts)
                    or (member.isdir() and name == "fledglet/scripts")):
                raise ValueError("Unexpected installer script path")
        elif len(parts) > 1 and parts[1] not in DIRECTORIES:
            if len(parts) != 2 or parts[1] not in ROOT_FILES or not member.isfile():
                raise ValueError("Unexpected path outside the release payload allowlist")
        if member.size < 0 or member.size > MAX_FILE or (member.isdir() and member.size):
            raise ValueError("Release member exceeds the size limit")
        expanded += member.size
        if expanded > MAX_EXPANDED:
            raise ValueError("Expanded release exceeds the size limit")
        names[name] = member
        members.append((name, member))
    # Check the entrypoints here; the release builder owns the complete inventory.
    required = {"fledglet/" + name for name in
                ("install.sh", "LICENSE", "release.toml", "installer/__init__.py", "installer/apply.py", "installer/branding.py",
                 "installer/recipe.py", "installer/self_update.py")}
    if not required.issubset(names) or any(not names[name].isfile() for name in required):
        raise ValueError("Archive is not a complete fledglet release")
    for name, member in members:
        for parent in PurePosixPath(name).parents:
            if str(parent) in names and not names[str(parent)].isdir():
                raise ValueError("Release archive has conflicting file/directory paths")
    return members


def verify_and_extract(source, digest, destination):
    """Verify the exact bytes before inspecting/extracting into a fresh directory."""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
        raise ValueError("SHA256 must contain exactly 64 hexadecimal digits")
    with source.open("rb") as stream:
        if source.stat().st_size > MAX_ARCHIVE:
            raise ValueError("Release archive exceeds the size limit")
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != digest.lower():
        raise ValueError("Archive SHA256 mismatch; nothing was extracted or executed")
    # Bound the decompressed TAR itself before tarfile parses extended headers.
    # This also caps hostile gzip/PAX expansion, not just normal member sizes.
    with tempfile.TemporaryFile(dir=destination) as unpacked:
        with gzip.open(source, "rb") as compressed:
            copy_bounded(compressed, unpacked, MAX_EXPANDED)
        unpacked.seek(0)
        with tarfile.open(fileobj=unpacked, mode="r:") as archive:
            members = checked_members(archive)
            for name, member in members:
                target = destination / name
                if member.isdir():
                    target.mkdir(mode=0o700, parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with archive.extractfile(member) as input_file, target.open("xb") as output:
                    if copy_bounded(input_file, output, member.size) != member.size:
                        raise ValueError("Truncated release archive member")
                target.chmod(0o700 if member.mode & 0o111 else 0o600)
    return destination / "fledglet"


def bootstrap(source, digest):
    validate_source(source)
    if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
        raise ValueError("SHA256 must contain exactly 64 hexadecimal digits")
    private_cache(CACHE)
    stage = Path(tempfile.mkdtemp(prefix=digest.lower() + "-", dir=CACHE))
    try:
        archive = stage / "release.tar.gz"
        acquire(source, archive)
        return verify_and_extract(archive, digest, stage)
    except BaseException:
        shutil.rmtree(stage)
        raise


if __name__ == "__main__":
    try:
        if os.geteuid() != 0 or not sys.platform.startswith("freebsd"):
            raise ValueError("Archive bootstrap requires root on the FreeBSD host")
        os.umask(0o077)
        print(bootstrap(sys.argv[1], sys.argv[2]))
    except KeyboardInterrupt:
        print("Archive bootstrap cancelled.", file=sys.stderr)
        raise SystemExit(130)
    except (OSError, ValueError, tarfile.TarError, EOFError, subprocess.SubprocessError) as error:
        print(f"Archive bootstrap failed: {error}", file=sys.stderr)
        raise SystemExit(1)
PY_ARCHIVE
}

launch_python() {
	resuming=no
	case "$1" in
		plan) module=recipe; set -- -- "$2" ;;
		configure) module=guided; shift ;;
		install) module=apply; set -- "--config=$3" ;;
		serve) module=browser; shift ;;
		resume) module=apply; resuming=yes; set -- -- "$2" ;;
		self-update) module=self_update; shift ;;
	esac
	[ -f "$script_dir/installer/$module.py" ] || fail 'Use a complete, unpacked fledglet payload.'
	# Keep the caller's cwd and ignore Python user-site/PYTHONPATH code.
	set -- python3 -I -B -c '
from importlib import import_module
import sys

payload, module, resuming, *args = sys.argv[1:]
sys.path.insert(0, payload)
main = import_module("installer." + module).main
raise SystemExit(main(args, resuming=True) if resuming == "yes" else main(args))
' "$script_dir" "$module" "$resuming" "$@"
	# Privileged Python may handle installation credentials; static planning remains portable.
	[ "$module" = recipe ] || set -- /usr/bin/limits -B -c 0 "$@"
	exec "$@"
}

main() {
	case "${1:-}" in
		-h|--help) [ "$#" -eq 1 ] || fail 'Usage: sh install.sh --help'; usage; return ;;
	esac
	if [ "$#" -eq 0 ]; then
		# A pipe or bare launcher without a terminal still gives portable help.
		if [ ! -t 0 ] || [ ! -t 1 ]; then
			usage
			return
		fi
		set -- configure
	elif [ "$#" -eq 1 ] && [ "$1" = --plain ]; then
		set -- configure --plain
	fi

	archive_source='' archive_sha256=''
	while :; do
		case "${1:-}" in
			--archive)
				[ -z "$archive_source" ] && [ -n "${2:-}" ] || fail 'Specify --archive SOURCE once.'
				archive_source=$2 ;;
			--sha256)
				[ -z "$archive_sha256" ] && [ -n "${2:-}" ] || fail 'Specify --sha256 DIGEST once.'
				archive_sha256=$2 ;;
			*) break ;;
		esac
		shift 2
	done
	if [ -n "$archive_source$archive_sha256" ]; then
		[ -n "$archive_source" ] && [ "${#archive_sha256}" -eq 64 ] \
			|| fail 'Supply both --archive and its trusted 64-digit --sha256.'
		case "$archive_sha256" in *[!a-fA-F0-9]*) fail 'Invalid SHA256 digest.' ;; esac
		case "${1:-}" in
			install|_stage-self-update) ;;
			*) fail 'Archive transport is only available for install.' ;;
		esac
	fi

	case "${1:-}" in
		configure)
			[ "$#" -eq 1 ] || { [ "$#" -eq 2 ] && [ "$2" = --plain ]; } \
				|| fail 'Usage: sh install.sh [--plain]' ;;
		plan)
			[ "$#" -eq 2 ] && [ -n "$2" ] || fail 'Usage: plan FILE' ;;
		install)
			[ "$#" -eq 3 ] && [ "$2" = --config ] && [ -n "$3" ] || fail 'Usage: install --config FILE'
			[ -f "$3" ] && [ -r "$3" ] && [ ! -L "$3" ] \
				|| fail 'Configuration must be a readable regular file, not a symlink.' ;;
		serve)
			[ "$#" -eq 1 ] || { [ "$#" -eq 3 ] && [ "$2" = --port ] && [ -n "$3" ]; } \
				|| fail 'Usage: serve [--port PORT]' ;;
		resume)
			[ "$#" -eq 2 ] && [ -n "$2" ] || fail 'Usage: resume ATTEMPT' ;;
		self-update)
			[ "$#" -eq 1 ] || { [ "$#" -eq 2 ] && [ "$2" = --rollback ]; } \
				|| fail 'Usage: self-update [--rollback]' ;;
		_stage-self-update)
			[ "$#" -eq 1 ] || fail 'Unexpected staging arguments.'
			version=${archive_source#*/releases/download/v}
			version=${version%%/*}
			case "$version" in
				*[!0-9.]*) fail 'Self-update staging requires an official fledglet release URL and checksum.' ;;
			esac
			if [ "$archive_source" != "https://github.com/theGeeBee/fledglet/releases/download/v$version/fledglet-$version.tar.gz" ] ||
				! printf '%s\n' "$version" | LC_ALL=C grep -Eq '^0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'; then
				fail 'Self-update staging requires an official fledglet release URL and checksum.'
			fi ;;
		*) fail 'Unknown command. See sh install.sh --help.' ;;
	esac

	if [ "$1" != plan ]; then
		PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
		export PATH
		require_installer_host
		[ "$1" = _stage-self-update ] || require_terminal
		umask 077
	fi
	require_python

	if [ "$1" = _stage-self-update ]; then
		bootstrap_archive
		return
	fi
	if [ -n "$archive_source" ]; then
		confirm 'Verify and unpack the supplied archive in the private fledglet download cache?' \
			|| fail 'Archive bootstrap declined.'
		script_dir=$(bootstrap_archive) || fail 'Verified archive bootstrap did not complete.'
	else
		case "$0" in /*) entrypoint=$0 ;; *) entrypoint=./$0 ;; esac
		script_dir=$(CDPATH='' cd -P "$(dirname "$entrypoint")" && pwd -P) || fail 'Cannot locate the installer.'
	fi
	launch_python "$@"
}

main "$@"
