#!/bin/sh
# Populate a stopped, empty ZFS root with a signed FreeBSD RELEASE.
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin
LC_ALL=C
export PATH LC_ALL
umask 022

fail()
{
    printf 'populate-jail: %s\n' "$*" >&2
    exit 1
}

[ "$#" -eq 4 ] || fail 'usage: sh populate-jail.sh ROOT DATASET GUID MAJOR.MINOR-RELEASE'
root=$1 dataset=$2 guid=$3 release=$4
case "$root" in /|*[!a-zA-Z0-9_./-]*) fail 'invalid root path' ;; /*) ;; *) fail 'expected an absolute root path' ;; esac
case "$dataset" in ""|-*|*[!a-zA-Z0-9_./:-]*) fail 'invalid dataset' ;; esac
case "$guid" in ""|*[!0-9]*) fail 'invalid ZFS GUID' ;; esac
branch=${release%-RELEASE}
major=${branch%%.*} minor=${branch#*.}
case "$major:$minor" in :*|*:|*[!0-9:]*) fail 'invalid RELEASE' ;; esac
[ "$release" = "$major.$minor-RELEASE" ] || fail 'expected MAJOR.MINOR-RELEASE'
[ "$(uname -s):$(uname -m):$(id -u):$(sysctl -n security.jail.jailed)" = FreeBSD:amd64:0:0 ] ||
    fail 'run as root on the FreeBSD amd64 host'
[ -x /usr/local/sbin/pkg ] || fail 'install pkg from a trusted host repository first'

# The target is a privileged pkg --rootdir, not merely a destination for files.
[ "$(realpath "$root")" = "$root" ] || fail "not a canonical root: $root"
ancestor=$root
while [ "$ancestor" != / ]; do
    protection=$(stat -f '%u:%OLp' "$ancestor") || fail "cannot inspect $ancestor"
    case "$protection" in
        0:[0-7][0145][0145]) ;;
        *) fail "root path is writable by another user: $ancestor" ;;
    esac
    ancestor=${ancestor%/*}
    ancestor=${ancestor:-/}
done
check_root()
{
    [ "$(zfs get -H -o value guid "$dataset")" = "$guid" ] || fail "unexpected GUID for $dataset"
    visible=$(df -P -T "$root") || fail "cannot inspect $root"
    printf '%s\n' "$visible" | awk -v ds="$dataset" -v mp="$root" '
        NR == 2 && $1 == ds && $2 == "zfs" && $NF == mp { match_found = 1 }
        END { exit !(NR == 2 && match_found) }
    ' || fail "$root is not covered by the expected ZFS filesystem"
    paths=$(jls -d path) || fail 'cannot inspect live and dying jails'
    printf '%s\n' "$paths" | awk -v root="$root" '
        $0 != "" && ($0 == root || $0 == "/" ||
            index($0, root "/") == 1 || index(root, $0 "/") == 1) { conflict = 1 }
        END { exit conflict }
    ' || fail "$root overlaps a live or dying jail"
}

check_root
entries=$(find "$root" ! -path "$root" -prune -print) || fail "cannot inspect $root"
[ -z "$entries" ] || fail "$root is not empty; do not retry an uncertain population"

# pkg reads fingerprints inside the target root. Use the host's trusted
# FreeBSD keys, including revocations, and isolate all working paths from host pkg.
keys=/usr/share/keys/pkgbase-$major
[ -d "$keys/trusted" ] || fail "missing trusted FreeBSD pkgbase fingerprints under $keys"
mkdir -p "$root$keys"
cp -RL "$keys/trusted" "$root$keys/"
if [ -e "$keys/revoked" ] || [ -L "$keys/revoked" ]; then
    cp -RL "$keys/revoked/." "$root$keys/revoked"
else
    mkdir "$root$keys/revoked"
fi
scratch=$(mktemp -d "$root/.pkgbase.XXXXXXXX")
osversion=$(sysctl -n kern.osreldate) || fail 'cannot read the host kernel ABI version'
# pkg derives the ABI major from OSVERSION even with an explicit ABI. For a
# jail from an older major, use the selected RELEASE's branch ABI, not the host's.
case "$osversion" in ""|*[!0-9]*) fail 'invalid kernel ABI version' ;; esac
if [ "$((osversion / 100000))" -ne "$major" ]; then
    osversion=$((major * 100000 + minor * 1000))
fi
mkdir "$scratch/repos" "$scratch/tmp"
: > "$scratch/pkg.conf"
cat > "$scratch/repos/FreeBSD-base.conf" <<EOF
FreeBSD-base: {
    url: "pkg+https://pkg.FreeBSD.org/\${ABI}/base_release_$minor",
    mirror_type: "srv",
    signature_type: "fingerprints",
    fingerprints: "$keys",
    enabled: yes
}
EOF

target_pkg()
{
    env -i PATH="$PATH" LC_ALL=C HOME=/nonexistent TMPDIR="$scratch/tmp" \
        ABI="FreeBSD:$major:amd64" OSVERSION="$osversion" \
        PKG_DBDIR="$root/var/db/pkg" PKG_CACHEDIR="$root/var/cache/pkg" \
        REPO_AUTOUPDATE=NO \
        /usr/local/sbin/pkg --rootdir "$root" -C "$scratch/pkg.conf" \
        --repo-conf-dir "$scratch/repos" "$@" </dev/null
}

# shellcheck source=scripts/pkg-signed-refresh.sh
. "${0%/*}/pkg-signed-refresh.sh"
pkg_signed_refresh FreeBSD-base target_pkg || fail 'signed pkgbase catalogue refresh failed'
check_root
target_pkg install -y -U -r FreeBSD-base FreeBSD-set-base-jail ||
    fail 'pkgbase install failed; inspect the partial root before further use'

check_root
[ "$(target_pkg query '%n' FreeBSD-set-base-jail)" = FreeBSD-set-base-jail ] ||
    fail 'the full jail set was not installed'
guest_release=$(chroot "$root" /bin/freebsd-version -u) || fail 'cannot identify installed base'
[ "${guest_release%%-p*}" = "$release" ] || fail "unexpected installed FreeBSD release: $guest_release"

# Leave the guest using native repository templates (not installer staging).
mkdir -p "$root/usr/local/etc/pkg/repos"
(
    set -C
    printf '%s\n' 'FreeBSD-base: { enabled: yes }' > "$root/usr/local/etc/pkg/repos/FreeBSD-base.conf"
)
rm "$scratch/repos/FreeBSD-base.conf" "$scratch/pkg.conf"
rmdir "$scratch/repos" "$scratch/tmp" "$scratch"
