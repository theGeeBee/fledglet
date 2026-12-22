#!/bin/sh
# Fresh Collabora Online on a prepared Docker guest. Defaults writes the pinned
# image's XML to stdout. Install reads one base64 public-CA line (blank for
# system trust), then the rendered coolwsd.xml, and writes the public proof key.
# Commercial XML includes the support key and sets both log levels to warning.
set +x
set +v
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin
LC_ALL=C
export PATH LC_ALL
umask 077

fail() { printf '%s\n' "Collabora: $*" >&2; exit 1; }

docker() { env -i PATH="$PATH" HOME=/root docker --host=unix:///var/run/docker.sock "$@"; }

ipv4() {
    printf '%s\n' "$1" | awk -F '[.]' '
        NF != 4 || NR != 1 { exit 1 }
        {
            for (i = 1; i <= 4; i++)
                if ($i !~ /^(0|[1-9][0-9]?[0-9]?)$/ || $i > 255) exit 1
            if ($1 == 0 || $1 == 127 || $1 >= 224) exit 1
        }
        END { if (NR != 1) exit 1 }
    '
}

create() {
    id=$(docker container create --pull=never --platform=linux/amd64 "$@") ||
        fail 'Could not create the selected Collabora container.'
    case "$id" in *[!0-9a-f]*) fail 'Docker did not return a container ID.' ;; esac
    [ "${#id}" -eq 64 ] || fail 'Docker did not return a container ID.'
    printf '%s\n' "$id"
}

activate() (
    # Vendor builds can log key material. Attach only
    # through the filter, with no Docker log, health log, or network exposure.
    probe=$(create --network=none --log-driver=none --no-healthcheck "$@" \
        "$image" --o:logging.level_startup=information --o:logging.color=false)
    trap 'docker container rm -f -v "$probe" >/dev/null 2>&1 ||
        fail "Could not remove the isolated commercial Collabora activation container."' 0
    trap 'exit 1' HUP INT TERM
    # Kill only the attach client at the deadline; it would forward TERM to
    # coolwsd. After matching the key result, check the native container state.
    if ! timeout -s KILL 45 env -i PATH="$PATH" HOME=/root docker --host=unix:///var/run/docker.sock \
        container start --attach "$probe" 2>&1 | awk '
        /^wsd-[0-9]+-[0-9]+ [^[]+\[[^]]+\][[:blank:]]+INF[[:blank:]]+Your support key is valid for [1-9][0-9]* days\|[[:blank:]]+[^[:space:]|]*COOLWSD[.]cpp:[0-9]+$/ {
            accepted = 1
            exit
        }
        END { exit !accepted }
    ' 2>/dev/null; then
        printf '%s\n' 'Commercial Collabora did not confirm a valid, unexpired support key.' >&2
        exit 65
    fi
    running=$(docker container inspect --format '{{.State.Running}}' "$probe") ||
        fail 'Could not inspect the commercial Collabora activation container.'
    [ "$running" = true ] || fail 'The commercial Collabora activation container stopped during the check.'
)

loaded=
if [ "${1-}" = --loaded ]; then
    loaded=${2-}
    case "$loaded" in sha256:*) ;; *) fail 'Supply the loaded Docker image ID.' ;; esac
    case "${loaded#sha256:}" in *[!0-9a-f]*) fail 'Invalid loaded Docker image ID.' ;; esac
    [ "${#loaded}" -eq 71 ] || fail 'Invalid loaded Docker image ID.'
    shift 2
fi
case "$#:${1-}" in
    2:defaults|4:install|6:install) ;;
    *) fail 'Usage: collabora.sh [--loaded ID] {defaults IMAGE | install IMAGE GUEST_IP XML_BYTES [NEXTCLOUD_HOST NEXTCLOUD_IP]}' ;;
esac
[ "$(id -u)" -eq 0 ] || fail 'Run as root inside the selected Docker guest.'
phase=$1
image=$2
commercial=no
case "${image%%[:@]*}" in
    docker.io/collabora/code) ;;
    collabora/code) image=docker.io/$image ;;
    registry.gitlab.collabora.com/collabora-online/docker) commercial=yes ;;
    *) fail 'Select an official Collabora image supported by this worker.' ;;
esac
if [ -n "$loaded" ]; then
    image=$loaded
else
    digest=${image#"${image%%[:@]*}@sha256:"}
    case "$digest" in *[!0-9a-f]*) fail 'Invalid image digest.' ;; esac
    [ "${#digest}" -eq 64 ] || fail 'Invalid image digest.'
fi

root=/var/lib/collabora
if [ -e "$root" ] || [ -L "$root" ]; then
    fail 'The application directory already exists; preserve the existing installation data.'
fi

if [ "$phase" = defaults ] && [ -z "$loaded" ]; then
    docker pull --platform=linux/amd64 "$image" >&2 || fail 'Could not pull the selected Collabora digest for linux/amd64.'
fi
# Resolve the immutable reference on the local engine and verify the actual
# platform and user that will read the private bind-mounted key.
metadata=$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Config.User}}' "$image") ||
    fail 'Could not inspect the selected local CODE image digest.'
case "$metadata" in
    'linux/amd64 '*) owner=${metadata#* }; owner=${owner%%:*} ;;
    *) fail 'The selected CODE digest is not a Linux amd64 image.' ;;
esac
case "$owner" in ''|0*|*[!0-9]*) fail 'The CODE image must specify a numeric nonroot user.' ;; esac

target=/etc/coolwsd
if [ "$phase" = defaults ]; then
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' 0
    probe=$(create --network=none --read-only "$image")
    copied=0
    docker cp "$probe:$target/coolwsd.xml" "$tmp/coolwsd.xml" || copied=$?
    docker container rm -v "$probe" >/dev/null || fail 'Could not remove the temporary stopped CODE container.'
    [ "$copied" -eq 0 ] || fail 'Could not copy the default XML from the pinned CODE image.'
    [ -f "$tmp/coolwsd.xml" ] && [ ! -L "$tmp/coolwsd.xml" ] ||
        fail 'The pinned CODE image did not supply a regular coolwsd.xml file.'
    head -c 1048577 "$tmp/coolwsd.xml"
    exit
fi

address=$3
size=$4
ipv4 "$address" || fail 'Supply the selected non-loopback guest IPv4 address.'
case "$size" in ''|0*|*[!0-9]*) fail 'Invalid configuration byte count.' ;; esac
callback=
if [ "$#" -eq 6 ]; then
    case "$5" in ''|*[!a-z0-9.-]*) fail 'Invalid Nextcloud callback hostname.' ;; esac
    ipv4 "$6" || fail 'Invalid Nextcloud callback address.'
    [ "$address" != "$6" ] || fail 'Nextcloud and CODE require distinct addresses.'
    callback=$5:$6
fi

existing=$(docker container ls -a --filter 'name=^/collabora$' --format '{{.Names}}') ||
    fail 'Could not check the selected local container name.'
[ -z "$existing" ] || fail 'The collabora container already exists; no data was reused.'
IFS= read -r ca || fail 'Missing public CA line on stdin (use a blank line for system trust).'
mkdir "$root" || fail 'Could not create the fresh CODE application directory.'
if [ "$commercial" = yes ]; then
    # If the native key check fails, leave no unused copy of the support key.
    trap 'rm -f "$root/coolwsd.xml"' 0
    trap 'exit 1' HUP INT TERM
fi
cat > "$root/coolwsd.xml"
[ "$(wc -c < "$root/coolwsd.xml")" -eq "$size" ] || fail 'Incomplete CODE configuration on stdin.'
if [ "$commercial" = yes ]; then
    chown "$owner" "$root/coolwsd.xml"
else
    chmod 644 "$root/coolwsd.xml"
fi

key=$root/proof_key
ssh-keygen -q -t rsa -b 2048 -m PEM -N '' -f "$key" </dev/null ||
    fail 'Could not generate the CODE WOPI proof key.'
ssh-keygen -e -m PKCS8 -f "$key.pub" </dev/null > "$root/proof.pem" ||
    fail 'Could not export the public CODE WOPI proof key.'
mv "$root/proof.pem" "$key.pub"
chmod 600 "$key"
chmod 644 "$key.pub"
chown "$owner" "$key" "$key.pub"

set -- --mount "type=bind,source=$root/coolwsd.xml,target=$target/coolwsd.xml,readonly" \
    --mount "type=bind,source=$key,target=$target/proof_key,readonly" \
    --mount "type=bind,source=$key.pub,target=$target/proof_key.pub,readonly"
if [ -n "$ca" ]; then
    printf '%s\n' "$ca" | base64 -d > "$root/nextcloud-ca.pem" ||
        fail 'Could not decode the Nextcloud public CA.'
    if ! grep -q '^-----BEGIN CERTIFICATE-----' "$root/nextcloud-ca.pem" ||
        grep -q 'PRIVATE KEY' "$root/nextcloud-ca.pem"; then
        fail 'Supply only a public Nextcloud CA certificate.'
    fi
    chmod 644 "$root/nextcloud-ca.pem"
    set -- "$@" --mount "type=bind,source=$root/nextcloud-ca.pem,target=$target/nextcloud-ca.pem,readonly"
fi

if [ "$commercial" = yes ]; then
    activate "$@"
    # A different vendor build may emit key material even with warning-level
    # logging. Keep captured output and health history off the Docker host.
    set -- "$@" --log-driver=none --no-healthcheck
else
    set -- "$@" --log-driver json-file --log-opt max-size=10m --log-opt max-file=3
fi
[ -z "$callback" ] || set -- "$@" --add-host "$callback"
container=$(create "$@" --name collabora --restart unless-stopped --publish "$address:8081:9980/tcp" "$image")
if [ "$commercial" = yes ]; then
    trap - 0 HUP INT TERM
fi
binding=$(docker container inspect --format \
    '{{range $port, $binds := .HostConfig.PortBindings}}{{range $binds}}{{println $port .HostIP .HostPort}}{{end}}{{end}}' \
    "$container") ||
    fail 'Could not inspect the new CODE container port binding.'
[ "$binding" = "9980/tcp $address 8081" ] ||
    fail 'Docker did not configure the selected private CODE listener.'
docker container start "$container" >/dev/null || fail 'Could not start Collabora CODE.'
cat "$key.pub"
