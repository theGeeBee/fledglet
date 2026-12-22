#!/bin/sh
# Load one preverified vendor Docker archive from stdin into the local engine.
# Arguments: selected repository:tag, and SHA-256 of the entire archive file.
# Writes only the loaded Linux amd64 image ID on success.
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin
LC_ALL=C
export PATH LC_ALL
umask 077

docker() { env -i PATH="$PATH" HOME=/root docker --host=unix:///var/run/docker.sock "$@"; }

[ "$#" -eq 2 ] && [ "$(id -u)" -eq 0 ] || exit 64
image=$1
digest=$2
case "$digest" in *[!0-9a-f]*) exit 64 ;; esac
[ "${#digest}" -eq 64 ] || exit 64
case "$image" in
    ghcr.io/euro-office/documentserver:*|ghcr.io/nextcloud-releases/office-documentserver:*|\
    docker.io/collabora/code:*|registry.gitlab.collabora.com/collabora-online/docker:*|\
    docker.io/onlyoffice/documentserver-ee:*) ;;
    *) exit 64 ;;
esac
tag=${image#*:}
case "$tag" in ''|[.-]*|*[!A-Za-z0-9_.-]*) exit 64 ;; esac
[ "${#tag}" -le 128 ] || exit 64

# The archive can be several GiB. Keep it private on disk, not in /tmp,
# which may be a small tmpfs. Docker receives no bytes until the hash agrees.
stage=$(mktemp -d /var/tmp/fledglet-office.XXXXXX) || exit 66
trap 'rm -f "$stage/image.tar" && rmdir "$stage" || exit 66' 0
trap 'exit 1' HUP INT TERM
cat > "$stage/image.tar" || exit 66
actual=$(sha256sum < "$stage/image.tar") || exit 66
[ "${actual%% *}" = "$digest" ] || exit 65

# Docker restores every tag in an archive. This is a fresh, dedicated
# engine; never let a multi-tag archive replace images already on it.
existing=$(docker image ls --all --quiet </dev/null) || exit 68
[ -z "$existing" ] || exit 67
docker image load --platform=linux/amd64 --quiet --input "$stage/image.tar" </dev/null >/dev/null || exit 68
actual=$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}}' "$image" </dev/null) || exit 69
case "$actual" in 'linux/amd64 sha256:'*) identity=${actual#linux/amd64 } ;; *) exit 69 ;; esac
case "${identity#sha256:}" in *[!0-9a-f]*) exit 69 ;; esac
[ "${#identity}" -eq 71 ] || exit 69
printf '%s\n' "$identity"
