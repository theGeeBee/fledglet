#!/bin/sh
# Run as root inside a freshly provisioned FreeBSD Talk jail.
# prepare [latest|quarterly], configure (four secrets on stdin), enable, verify.
set +x
set +v
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
LC_ALL=C
export PATH LC_ALL

fail() { printf '%s\n' "Talk worker: $*" >&2; exit 1; }
case "${1-}:$#" in
    prepare:1|prepare:2|configure:1|enable:1|verify:1) ;;
    *) fail 'Expected prepare [latest|quarterly], configure, enable or verify.' ;;
esac
mode=$1
[ "$(id -u)" -eq 0 ] && [ "$(uname -s)" = FreeBSD ] && [ "$(uname -m)" = amd64 ] \
    || fail 'Run as root in a FreeBSD amd64 jail.'
[ "$(sysctl -n security.jail.jailed)" = 1 ] && [ "$(sysctl -n security.jail.vnet)" = 1 ] \
    || fail 'A dedicated VNET Talk jail is required.'

case "$0" in
    */*) worker_dir=${0%/*} ;;
    *) worker_dir=. ;;
esac
worker_dir=$(cd -P -- "$worker_dir" && pwd -P)
helper=$worker_dir/talk-runtime.py
[ -f "$helper" ] && [ ! -L "$helper" ] || fail 'Missing Talk configuration helper.'

if [ "$mode" = prepare ]; then
    exec </dev/null
    umask 077
    branch=${2-latest}
    case "$branch" in latest|quarterly) ;; *) fail 'Select latest or quarterly.' ;; esac
    logs=$(mktemp -d /var/log/talk-install.XXXXXX)
    printf 'Talk package diagnostics: %s\n' "$logs"
    mkdir "$logs/repo"
    cat > "$logs/repo/talk.conf" <<EOF
FreeBSD-ports: {
  url: "pkg+https://pkg.FreeBSD.org/\${ABI}/${branch}",
  mirror_type: "srv",
  signature_type: "fingerprints",
  fingerprints: "/usr/share/keys/pkg",
  enabled: yes
}
EOF
    pkg=/usr/local/sbin/pkg
    if [ ! -e "$pkg" ] && [ ! -L "$pkg" ]; then
        (umask 022; /usr/bin/env -i PATH="$PATH" LC_ALL=C REPOS_DIR="$logs/repo" \
            PACKAGESITE="file:///dev/null/\${ABI}" /usr/sbin/pkg bootstrap -y -r FreeBSD-ports) \
            > "$logs/bootstrap.log" 2>&1 || fail 'Cannot bootstrap signed FreeBSD packages.'
    fi
    native_pkg() { /usr/bin/env -i PATH="$PATH" LC_ALL=C "$pkg" -C /dev/null -R "$logs/repo" "$@"; }
    installed=$(native_pkg query -a '%n') \
        || fail 'Cannot read the installed pkg inventory.'
    if printf '%s\n' "$installed" | grep -Ex 'nextcloud-spreed-signaling|nats-server|janus|turnserver' >/dev/null; then
        fail 'Talk packages already exist; fresh prepare does not upgrade or resume an installation.'
    else
        [ "$?" -eq 1 ] || fail 'Cannot check for installed Talk packages.'
    fi
    # shellcheck source=scripts/pkg-signed-refresh.sh
    . "$worker_dir/../../scripts/pkg-signed-refresh.sh"
    pkg_signed_refresh FreeBSD-ports native_pkg > "$logs/update.log" 2>&1 \
        || fail 'Signed Talk package catalog update failed.'
    # An inherited pkg may upgrade and rebuild the catalogue on re-exec.
    (umask 022; native_pkg install -y -r FreeBSD-ports \
        nextcloud-spreed-signaling nats-server janus turnserver python3) > "$logs/install.log" 2>&1 \
        || fail 'Native Talk package installation failed.'
elif [ "$mode" = enable ]; then
    # Enable only after the caller has completed Nextcloud integration.
    for service in cloud_talk_runtime nats janus turnserver ncs_signaling; do
        /usr/sbin/sysrc -f "/etc/rc.conf.d/$service" "${service}_enable=YES" </dev/null
    done
    exit 0
fi

[ -x /usr/local/bin/python3 ] || fail 'The Talk worker needs native python3.'
umask 077
[ "$mode" = configure ] || exec </dev/null
diagnostic=$(mktemp "/var/log/talk-$mode.XXXXXX")
exec /usr/bin/env -i PATH="$PATH" LC_ALL=C /usr/bin/limits -B -c 0 \
    /usr/local/bin/python3 -I -B "$helper" "$mode" >> "$diagnostic" 2>&1
