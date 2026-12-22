#!/bin/sh
# Fresh HaRP installation in a dedicated guest with local Docker and callback DNS.
# Usage: sh harp.sh IMAGE NAME NETWORK LISTEN_IPV4 PROXY_IPV4 NEXTCLOUD_HTTPS_ORIGIN \
#           CALLBACK_IPV4 BRIDGE_CIDR KEY_TARGET CA_TARGET CA_BYTES
# Select a bridge CIDR disjoint from the guest's routes and Docker networks.
# stdin: one newline-terminated lowercase hex key, then exactly CA_BYTES bytes
# of verified public PEM (0 for system trust). stdout: CONTAINER_ID NETWORK_ID.
# Failures leave any new native resources in place for inspection.
set +avx
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin
LC_ALL=C
export PATH LC_ALL
umask 077

fail() { printf 'HaRP: %s\n' "$*" >&2; exit 1; }

docker_local() {
    env -i PATH="$PATH" HOME=/root docker --host=unix:///var/run/docker.sock "$@" </dev/null
}

valid_id() {
    case "$1" in *[!0-9a-f]*) return 1 ;; esac
    [ "${#1}" -eq 64 ]
}

[ "$#" -eq 11 ] || fail 'See harp.sh for the required installation inputs.'
[ "$(id -u)" = 0 ] || fail 'Run as root inside the selected HaRP guest.'
image=$1 name=$2 network=$3 address=$4 proxy=$5 url=$6 callback=$7 subnet=$8
key_target=$9 ca_target=${10} ca_bytes=${11}
case "$image" in
    ghcr.io/nextcloud/nextcloud-appapi-harp@sha256:*) valid_id "${image##*:}" || fail 'Invalid image digest.' ;;
    *) fail 'Select an official HaRP image pinned by digest.' ;;
esac
for label in "$name" "$network"; do
    case "$label" in ''|[!a-z]*|*[!a-z0-9-]*) fail 'Invalid HaRP container or network name.' ;; esac
    [ "${#label}" -le 63 ] || fail 'Invalid HaRP container or network name.'
done
case "$network" in bridge|host|none|default) fail 'Select a dedicated Docker bridge name.' ;; esac
case "$key_target" in /run/secrets/harp-?*) ;; *) fail 'Invalid shared-key mount target.' ;; esac
case "${key_target#/run/secrets/harp-}" in *[!a-z0-9-]*) fail 'Invalid shared-key mount target.' ;; esac
case "$ca_target" in /run/harp-?*.pem) ;; *) fail 'Invalid CA mount target.' ;; esac
ca_name=${ca_target#/run/harp-}
case "${ca_name%.pem}" in *[!a-z0-9-]*) fail 'Invalid CA mount target.' ;; esac

case "$url" in https://?*/) ;; *) fail "Supply the Nextcloud HTTPS origin ending in '/'." ;; esac
authority=${url#https://}
authority=${authority%/}
hostname=${authority%%:*}
case "$hostname" in ''|.*|*.|*..*|*[!a-z0-9.-]*) fail 'Invalid Nextcloud callback hostname.' ;; esac
case "$hostname" in *[a-z-]*) ;; *) fail 'Use the Nextcloud DNS hostname, not an IP literal.' ;; esac
if [ "$authority" != "$hostname" ]; then
    port=${authority#*:}
    case "$port" in ''|0*|*[!0-9]*) fail 'Invalid Nextcloud HTTPS port.' ;; esac
    [ "${#port}" -le 5 ] && [ "$port" -le 65535 ] || fail 'Invalid Nextcloud HTTPS port.'
fi

prefix=${subnet##*/}
case "$prefix" in [0-9]|[12][0-9]|3[012]) ;; *) fail 'Supply the Docker bridge IPv4 CIDR.' ;; esac
printf '%s\n' "${subnet%/*}" "$address" "$proxy" "$callback" |
    awk -F '[.]' -v prefix="$prefix" '
        NF != 4 { exit 1 }
        {
            ip = 0
            for (i = 1; i <= 4; i++) {
                if ($i !~ /^(0|[1-9][0-9]?[0-9]?)$/ || $i > 255) exit 1
                ip = 256 * ip + $i
            }
            if (NR == 1) {
                size = 2 ^ (32 - prefix)
                base = ip
                if (base % size != 0) exit 1
            } else if ($1 == 0 || $1 == 127 || $1 >= 224 || int(ip / size) == int(base / size)) exit 1
        }
        END { if (NR != 4) exit 1 }
    ' || fail 'Supply usable IPv4 peers and a Docker bridge CIDR disjoint from those peers.'

unset key
IFS= read -r key || fail 'Missing shared key on stdin.'
valid_id "$key" || fail 'The shared key must contain 64 lowercase hexadecimal characters.'
case "$ca_bytes" in ''|*[!0-9]*) fail 'Invalid byte count for the public CA.' ;; esac
[ "${#ca_bytes}" -le 7 ] && [ "$ca_bytes" -le 1048576 ] || fail 'Public CA exceeds 1 MiB.'
# Retain trailing newlines when verifying that all stdin reached the guest.
ca=$(cat && printf '.') || fail 'Cannot read the public CA from stdin.'
ca=${ca%.}
[ "${#ca}" = "$ca_bytes" ] || fail 'Incomplete or unexpected public CA input.'
if [ "$ca_bytes" != 0 ]; then
    case "$ca" in
        *'PRIVATE KEY'*) fail 'Supply only the verified public CA PEM.' ;;
        *'-----BEGIN CERTIFICATE-----'*'-----END CERTIFICATE-----'*) ;;
        *) fail 'Supply only the verified public CA PEM.' ;;
    esac
fi

root=/var/lib/harp
if [ -e "$root" ] || [ -L "$root" ]; then
    fail 'HaRP settings already exist at /var/lib/harp; inspect them before retrying.'
fi
existing=$(docker_local container ls --all --filter "name=^/$name$" --format '{{.ID}}') \
    || fail 'Could not list the local Docker containers.'
[ -z "$existing" ] || fail "Docker container $name already exists."
existing=$(docker_local network ls --filter "name=^$network$" --format '{{.ID}}') \
    || fail 'Could not list the local Docker networks.'
[ -z "$existing" ] || fail "Docker network $network already exists."
docker_local pull --platform linux/amd64 "$image" >&2 \
    || fail 'Could not pull the selected HaRP image; inspect guest registry access.'

mkdir "$root" || fail 'Cannot create /var/lib/harp exclusively; inspect existing settings.'
mkdir "$root/certs" || fail 'Cannot create the protected HaRP certificate directory.'
printf '%s\n' "$key" > "$root/shared-key" || fail 'Cannot write the protected HaRP key.'
unset key
if [ "$ca_bytes" != 0 ]; then
    (cat /etc/ssl/certs/ca-certificates.crt && printf '\n%s\n' "$ca") > "$root/nextcloud-ca.pem" \
        || fail 'Cannot write the HaRP callback trust bundle.'
fi

network_id=$(docker_local network create --driver bridge --subnet "$subnet" "$network") \
    || fail "Could not create Docker network $network on $subnet."
# Docker network names are not guaranteed unique. Start on the exact new
# bridge and reject ambiguity in the name AppAPI will use to deploy ExApps.
observed=$(docker_local network ls --no-trunc --filter "name=^$network$" --format '{{.ID}}') \
    || fail 'Could not observe the new Docker network.'
valid_id "$network_id" && [ "$observed" = "$network_id" ] \
    || fail "New Docker network $network does not have a unique ID."

# HaRP needs the dedicated guest's local socket to deploy ExApps. The FRP and
# Docker tunnel ports stay inside Docker; only the private frontend is published.
set -- --detach --name "$name" --hostname "$name" --network "$network_id" --network-alias "$name" \
    --publish "$address:8780:8780" --add-host "$hostname:$callback" --restart unless-stopped \
    --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
    --platform linux/amd64 --pull never \
    --mount type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock \
    --mount "type=bind,source=$root/certs,target=/certs" \
    --mount "type=bind,source=$root/shared-key,target=$key_target,readonly" \
    --env "HP_SHARED_KEY_FILE=$key_target" --env "NC_INSTANCE_URL=$url" \
    --env "HP_TRUSTED_PROXY_IPS=$proxy/32" --env HP_DOCKER_ENGINE_PORTS=24000 \
    --env HP_EXAPP_BIND_MOUNTS_DISABLED=true
if [ "$ca_bytes" != 0 ]; then
    set -- "$@" --mount "type=bind,source=$root/nextcloud-ca.pem,target=$ca_target,readonly" \
        --env "SSL_CERT_FILE=$ca_target"
fi
container_id=$(docker_local run "$@" "$image") || fail "Could not start Docker container $name."
valid_id "$container_id" || fail "Could not confirm Docker container creation; inspect $name."
printf '%s %s\n' "$container_id" "$network_id"
