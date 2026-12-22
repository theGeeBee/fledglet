#!/bin/sh
# Fresh software only. Leaves Sylve stopped for administrator first-run setup.
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
LC_ALL=C
export PATH LC_ALL
unset ALIAS SSL_NO_VERIFY_PEER SSL_NO_VERIFY_HOSTNAME SSL_ALLOW_SSL3

fail() { printf 'Sylve tip: %s\n' "$*" >&2; exit 1; }

[ "$#" -eq 0 ] || fail "Usage: sh install-sylve-tip.sh (no arguments)"
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] &&
    [ "$(sysctl -n security.jail.jailed)" = 0 ] || fail "Run as root on the FreeBSD host"
case "$(uname -m)" in
    amd64) asset=sylve-amd64 ;;
    arm64|aarch64) asset=sylve-arm64 ;;
    *) fail "No official tip binary for this architecture" ;;
esac

binary=/usr/local/sbin/sylve
rc=/usr/local/etc/rc.d/sylve
config=/usr/local/etc/sylve
for target in "$binary" "$rc" "$config" /var/db/sylve; do
    if [ -e "$target" ] || [ -L "$target" ]; then
        fail "Existing $target; this worker does not convert or upgrade Sylve"
    fi
done
if command -v sylve >/dev/null 2>&1; then
    fail "Sylve is already on PATH"
fi
if pgrep -q -x -j none sylve; then
    fail "Sylve is already running"
else
    [ "$?" -eq 1 ] || fail "Cannot inspect running processes"
fi
if (
    # Native rc code expects neither nounset nor errexit. In particular,
    # /libexec/debug.sh tests for a TTY, but this worker receives /dev/null.
    set +eu
    # shellcheck source=/dev/null
    . /etc/rc.subr || exit 2
    name=sylve
    unset sylve_enable
    load_rc_config "$name" || exit 2
    : "${sylve_enable:=NO}"
    if checkyesno sylve_enable; then exit 1; fi
); then
    :
else
    fail "Sylve is already enabled at boot or its rc configuration could not be read"
fi

require_no_package() {
    packages=$(native_pkg query -a '%n') || fail "Cannot read the installed package database"
    case "
$packages
" in
        *'
sylve
'*) fail "The Sylve package is already installed" ;;
    esac
}
# Invoke installed pkg directly, so a missing binary can never fall through
# to the base shim's unsigned bootstrap. Use FreeBSD's native LOCALBASE.
localbase=${LOCALBASE:-$(sysctl -n user.localbase)} || fail "Cannot determine the native pkg installation path"
case "$localbase" in ''|/*) ;; *) fail "LOCALBASE must be an absolute path" ;; esac
pkg=${localbase:-/usr/local}/sbin/pkg
[ -x "$pkg" ] ||
    fail "Installed pkg is required; prepare pkg using a signed repository and rerun"
# pkg expands aliases even for builtins. Replace the alias map for these
# invocations only; a non-command placeholder keeps it a valid pkg object.
native_pkg() {
    "$pkg" -o 'ALIAS=__unused__=disabled' "$@"
}
require_no_package

# The rolling release publishes its asset digests as GitHub API JSON.
command -v jq >/dev/null 2>&1 ||
    fail "jq is required to verify the tip digest before changing packages; install jq separately and rerun"
umask 077
stage=$(mktemp -d /tmp/sylve-tip.XXXXXXXX) || fail "Cannot create a private staging directory"
trap 'rm -rf -- "$stage"' 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
api=https://api.github.com/repos/AlchemillaHQ/Sylve/releases/tags/tip
fetch -T 60 -o "$stage/release.json" "$api" || fail "Cannot fetch official tip release metadata"
digest=$(jq -ers --arg asset "$asset" '
    select(length == 1) | .[0].assets | select(type == "array") |
    [.[] | select(.name == $asset) | .digest] | select(length == 1) | .[0] |
    select(type == "string" and test("^sha256:[a-f0-9]{64}$")) | ltrimstr("sha256:")
' "$stage/release.json") || fail "Official tip release has no unique SHA-256 digest for $asset"
url=https://github.com/AlchemillaHQ/Sylve/releases/download/tip/$asset
fetch -T 60 -o "$stage/sylve" "$url" || fail "Cannot download $asset"
actual=$(sha256 -q "$stage/sylve") || fail "Cannot hash the tip download"
[ "$actual" = "$digest" ] || fail "Tip SHA-256 mismatch (the rolling asset may have changed); retry with current metadata"

repository=${SYLVE_PKG_REPOSITORY-FreeBSD-ports}
settings=$(native_pkg -vv) || fail "Cannot inspect effective pkg repository settings"
if ! printf '%s\n' "$settings" | SYLVE_PKG_REPOSITORY="$repository" awk '
    $0 == "Repositories:" { repositories = 1; next }
    repositories && $0 ~ /^  [^ ]/ {
        sub(/[[:blank:]]+$/, "")
        selected = ($0 == "  " ENVIRON["SYLVE_PKG_REPOSITORY"] ": {")
    }
    selected && /^    enabled[[:blank:]]*:[[:blank:]]+yes( \(overridden by pkg\))?,?$/ { enabled++ }
    selected && /^    signature_type[[:blank:]]*:[[:blank:]]+"(FINGERPRINTS|PUBKEY)",?$/ { signed++ }
    END { exit !(enabled == 1 && signed == 1) }
'; then
    fail "Select an enabled, signed pkg repository with SYLVE_PKG_REPOSITORY (default: FreeBSD-ports)"
fi
# An existing catalogue may predate the current trust settings.
# shellcheck source=scripts/pkg-signed-refresh.sh
. "$(dirname "$0")/pkg-signed-refresh.sh"
if ! pkg_signed_refresh "$repository" native_pkg; then
    fail "Cannot refresh the signed Sylve package catalogue"
fi
# No conflict-driven removal of unrelated packages, even with unattended consent.
native_pkg -o AUTOREMOVE=false -o HANDLE_RC_SCRIPTS=false install --no-remove -y -U -r "$repository" sylve ||
    fail "Cannot install the Sylve package and its dependencies; inspect the pkg result"
[ -f "$rc" ] && [ ! -L "$rc" ] && [ -f "$binary" ] && [ ! -L "$binary" ] ||
    fail "The package did not install the documented manual-install paths; packaged Sylve remains installed"
cp "$rc" "$stage/sylve.rc" || fail "Cannot stage the packaged rc.d script"
dependencies=$(native_pkg query '%dn' sylve) || fail "Cannot read Sylve's direct package dependencies"
dependents=$(native_pkg query '%rn' sylve) || fail "Cannot read Sylve's reverse package dependencies"
[ -z "$dependents" ] || fail "Other packages depend on Sylve; packaged Sylve remains installed"
if [ -n "$dependencies" ]; then
    # Native package names are a whitespace-separated list, not shell patterns.
    set -f
    # shellcheck disable=SC2086
    set -- $dependencies
    native_pkg set -y -A 0 -- "$@" || fail "Cannot retain Sylve's package dependencies across autoremove"
    flags=$(native_pkg query -C '%n %a' "$@") || fail "Cannot verify the retained package dependencies"
    actual=$(printf '%s\n' "$flags" | LC_ALL=C sort) || fail "Cannot sort observed package flags"
    expected=$(printf '%s 0\n' "$@" | LC_ALL=C sort) || fail "Cannot sort expected package flags"
    [ "$actual" = "$expected" ] ||
        fail "Not all of Sylve's dependencies are retained; packaged Sylve remains installed"
fi
native_pkg -o AUTOREMOVE=false -o HANDLE_RC_SCRIPTS=false delete -y sylve ||
    fail "Cannot delete the Sylve package; inspect the pkg result before continuing"
for target in "$binary" "$rc" "$config/config.json"; do
    if [ -e "$target" ] || [ -L "$target" ]; then
        fail "Package deletion left $target; no tip files installed"
    fi
done
install -S -o root -g wheel -m 0555 "$stage/sylve" "$binary" ||
    fail "Package removed; failed to install the verified tip binary"
# This only checks native loadability. Use the final path, not a possibly noexec /tmp.
"$binary" --version ||
    fail "Tip binary installed without rc.d integration: it cannot run with this host and packages"
install -S -o root -g wheel -m 0555 "$stage/sylve.rc" "$rc" ||
    fail "Tip binary installed without rc.d integration; finish manually"
printf '%s\n' 'Sylve tip software installed. Sylve is stopped and not enabled.' \
    'Configure secure first-run settings before enabling or starting it:' \
    'https://sylve.io/getting-started/#setting-up-sylve'
