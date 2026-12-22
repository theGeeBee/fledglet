#!/bin/sh
# Fresh Euro-Office on a prepared Docker guest. JWT on the first stdin line;
# optional verified public Nextcloud CA follows. No installer state is needed.
set +x
set +v
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin
LC_ALL=C
export PATH LC_ALL
umask 077

fail() { printf '%s\n' "Euro-Office: $*" >&2; exit 1; }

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

loaded=
if [ "${1-}" = --loaded ]; then
    loaded=${2-}
    case "$loaded" in sha256:*) ;; *) fail 'Supply the loaded Docker image ID.' ;; esac
    case "${loaded#sha256:}" in *[!0-9a-f]*) fail 'Invalid loaded Docker image ID.' ;; esac
    [ "${#loaded}" -eq 71 ] || fail 'Invalid loaded Docker image ID.'
    shift 2
fi
case "$#" in
    2|4) ;;
    *) fail 'Usage: sh euro-office.sh [--loaded ID] IMAGE GUEST_IP [NEXTCLOUD_HOST NEXTCLOUD_IP]' ;;
esac
[ "$(id -u)" -eq 0 ] || fail 'Run as root inside the selected Docker guest.'
image=$1
address=$2
brand=euro-office
volumes='postgresql|cache|logs'
case "${image%%[:@]*}" in
    ghcr.io/euro-office/documentserver) ;;
    ghcr.io/nextcloud-releases/office-documentserver)
        brand=nextcloud-office
        volumes="$volumes|runtime"
        ;;
    *) fail 'Select an official Euro-Office or Nextcloud Office production image.' ;;
esac
if [ -n "$loaded" ]; then
    image=$loaded
else
    digest=${image#"${image%%[:@]*}@sha256:"}
    case "$digest" in *[!0-9a-f]*) fail 'Invalid image digest.' ;; esac
    [ "${#digest}" -eq 64 ] || fail 'Invalid image digest.'
fi
ipv4 "$address" || fail 'Supply the selected non-loopback guest IPv4 address.'
callback=
if [ "$#" -eq 4 ]; then
    case "$3" in ''|*[!a-z0-9.-]*) fail 'Invalid Nextcloud callback hostname.' ;; esac
    ipv4 "$4" || fail 'Invalid Nextcloud callback address.'
    [ "$address" != "$4" ] || fail 'Nextcloud and Euro-Office need distinct addresses.'
    callback=$3:$4
fi

IFS= read -r jwt || fail 'Missing shared JWT on stdin.'
case "$jwt" in *[!0-9a-f]*) fail 'Invalid shared JWT.' ;; esac
[ "${#jwt}" -eq 64 ] || fail 'Invalid shared JWT.'

root=/var/lib/euro-office
mkdir "$root" || fail 'Cannot create fresh application directory; preserve existing installation data.'
mkdir "$root/data" "$root/data/.private"
# Both entrypoints read this from /var/www/euro-office/Data when JWT_SECRET is unset.
printf '%s' "$jwt" > "$root/data/.private/jwt_secret"
unset jwt
cat > "$root/nextcloud-ca.pem"

socket=unix:///var/run/docker.sock
db=euro-office-postgresql
existing=$(env -i PATH="$PATH" docker --host="$socket" volume ls \
    --filter "name=^euro-office-($volumes)$" --format '{{.Name}}') \
    || fail 'Could not check the selected local Docker volumes.'
[ -z "$existing" ] || fail 'A Euro-Office volume already exists; no data was reused.'

cache=/var/lib/$brand/documentserver
set -- --name euro-office --restart unless-stopped --platform linux/amd64 --publish "$address:8081:80" \
    --mount "type=volume,source=$db,target=/var/lib/postgresql" \
    --mount "type=volume,source=euro-office-cache,target=$cache" \
    --mount "type=bind,source=$root/data,target=/var/www/euro-office/Data" \
    --mount "type=volume,source=euro-office-logs,target=/var/log/$brand/documentserver" \
    --env JWT_ENABLED=true --env JWT_HEADER=AuthorizationJWT --env JWT_IN_BODY=false \
    --env EXAMPLE_ENABLED=false
if [ "$brand" = nextcloud-office ]; then
    # production-linux.json uses the branded Data for runtime.json; the
    # entrypoint still uses the unbranded $EO_LIB default for ownership repair.
    set -- "$@" --mount type=volume,source=euro-office-runtime,target=/var/www/nextcloud-office/Data \
        --env "EO_LIB=$cache"
fi
[ -z "$callback" ] || set -- "$@" --add-host "$callback"
[ -z "$loaded" ] || set -- "$@" --pull=never
if [ -s "$root/nextcloud-ca.pem" ]; then
    chmod 644 "$root/nextcloud-ca.pem"
    ca=/etc/$brand/nextcloud-ca.pem
    set -- "$@" --mount "type=bind,source=$root/nextcloud-ca.pem,target=$ca,readonly" \
        --env "NODE_EXTRA_CA_CERTS=$ca"
fi
exec env -i PATH="$PATH" docker --host="$socket" run -d "$@" "$image" </dev/null
