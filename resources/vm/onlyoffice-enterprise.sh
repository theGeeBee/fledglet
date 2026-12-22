#!/bin/sh
# Fresh ONLYOFFICE Docs Enterprise on a prepared Docker guest. Select an
# official Linux amd64 image by registry digest or loaded image ID. Stdin is one JWT line, one base64
# public-CA line (blank for system trust), then base64 operator licence bytes.
# The exact decoded licence byte count is required.
set +x
set +v
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin
LC_ALL=C
export PATH LC_ALL
umask 077

fail() { printf '%s\n' "ONLYOFFICE Docs Enterprise: $*" >&2; exit 1; }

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

loaded=
if [ "${1-}" = --loaded ]; then
    loaded=${2-}
    case "$loaded" in sha256:*) ;; *) fail 'Supply the loaded Docker image ID.' ;; esac
    case "${loaded#sha256:}" in *[!0-9a-f]*) fail 'Invalid loaded Docker image ID.' ;; esac
    [ "${#loaded}" -eq 71 ] || fail 'Invalid loaded Docker image ID.'
    shift 2
fi
case "$#" in
    4|5) ;;
    *) fail 'Usage: onlyoffice-enterprise.sh [--loaded ID] IMAGE GUEST_IP NEXTCLOUD_IP LICENCE_BYTES [NEXTCLOUD_HOST]' ;;
esac
[ "$(id -u)" -eq 0 ] || fail 'Run as root inside the selected Docker guest.'
image=$1
address=$2
peer=$3
size=$4
host=${5-}
case "${image%%[:@]*}" in
    docker.io/onlyoffice/documentserver-ee) ;;
    onlyoffice/documentserver-ee) image=docker.io/$image ;;
    *) fail 'Select an official docker.io/onlyoffice/documentserver-ee image.' ;;
esac
if [ -n "$loaded" ]; then
    image=$loaded
else
    digest=${image#"${image%%[:@]*}@sha256:"}
    case "$digest" in *[!0-9a-f]*) fail 'Invalid Enterprise image digest.' ;; esac
    [ "${#digest}" -eq 64 ] || fail 'Invalid Enterprise image digest.'
fi
ipv4 "$address" && ipv4 "$peer" && [ "$address" != "$peer" ] ||
    fail 'Supply distinct usable guest and Nextcloud IPv4 addresses.'
case "$size" in ''|0*|*[!0-9]*) fail 'Supply the operator licence byte count.' ;; esac
case "$host" in *[!a-z0-9.-]*) fail 'Invalid Nextcloud callback hostname.' ;; esac

unset jwt
IFS= read -r jwt || fail 'Missing shared JWT on stdin.'
case "$jwt" in *[!0-9a-f]*) fail 'Invalid shared JWT.' ;; esac
[ "${#jwt}" -eq 64 ] || fail 'Invalid shared JWT.'
IFS= read -r ca || fail 'Missing next line for the public CA (use blank for system trust).'
[ -z "$ca" ] || [ -n "$host" ] || fail 'A public CA requires a Nextcloud HTTPS callback hostname.'

root=/var/lib/onlyoffice-enterprise
name=onlyoffice-enterprise
data=/var/www/onlyoffice/Data
ca_target=/run/secrets/nextcloud-ca.pem
secret_target=/run/secrets/onlyoffice-jwt

existing=$(docker container ls -a --filter "name=^/$name\$" --format '{{.Names}}' </dev/null) ||
    fail 'Could not check the selected local Docker container name.'
[ -z "$existing" ] || fail 'The selected container already exists; preserve the existing deployment.'
[ ! -e "$root" ] && [ ! -L "$root" ] ||
    fail 'The application directory already exists; preserve the existing installation data.'
if [ -z "$loaded" ]; then
    docker pull --platform=linux/amd64 "$image" </dev/null >&2 ||
        fail 'Could not pull the selected official Enterprise image.'
fi
# Query the packaged account without running the vendor entrypoint or mounting any inputs.
ds_ids=$(docker container run --rm --pull=never --platform linux/amd64 --network=none --read-only \
    --user 65534:65534 --cap-drop=ALL --security-opt=no-new-privileges \
    --entrypoint /bin/sh "$image" -ec '/usr/bin/id -u ds; /usr/bin/id -g ds' </dev/null) ||
    fail 'Could not read the ds service account from the selected Enterprise image.'
{
    IFS= read -r ds_uid && IFS= read -r ds_gid
} <<EOF || fail 'The selected image did not return a ds UID and GID.'
$ds_ids
EOF
case "$ds_uid$ds_gid" in *[!0-9]*) fail 'The selected image did not return numeric ds IDs.' ;; esac
[ -n "$ds_uid" ] && [ -n "$ds_gid" ] || fail 'The selected image did not return numeric ds IDs.'

mkdir "$root" || fail 'Could not create the fresh application directory.'
mkdir "$root/data" "$root/state" "$root/logs" "$root/postgresql" "$root/rabbitmq" "$root/redis"
# The vendor's unprivileged services must traverse these mount roots.
chmod 755 "$root/state" "$root/logs"
base64 -d > "$root/license.lic" 2>/dev/null || fail 'Could not read the operator licence from stdin.'
[ "$(wc -c < "$root/license.lic")" -eq "$size" ] ||
    fail 'Incomplete operator licence on stdin.'
printf '%s' "$jwt" > "$root/jwt.secret"
unset jwt

# Let the unprivileged services read both files through read-only binds.
chown "$ds_uid" "$root/license.lic" "$root/jwt.secret"
chmod 400 "$root/license.lic" "$root/jwt.secret"
# The vendor keeps updating local.json. The production-linux override is
# separate. The native secret-file settings also work on images whose
# entrypoint ignores JWT_SECRET_FILE. An empty string selects the file.
cat > "$root/local-production-linux.json" <<EOF
{
  "externalRequest": {"directIfIn": {"jwtToken": false}},
  "services": {
    "CoAuthoring": {
      "request-filtering-agent": {"allowIPAddressList": ["$peer"]},
      "secret": {
        "browser": {"string": "", "file": "$secret_target"},
        "inbox": {"string": "", "file": "$secret_target"},
        "outbox": {"string": "", "file": "$secret_target"},
        "session": {"string": "", "file": "$secret_target"}
      }
    }
  }
}
EOF
chown "root:$ds_gid" "$root/local-production-linux.json"
chmod 640 "$root/local-production-linux.json"

# At INFO, commandFromServer can log the entire licence response.
set -- --name "$name" --restart unless-stopped --platform linux/amd64 --publish "$address:8081:80/tcp" \
    --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
    --mount "type=bind,source=$root/data,target=$data" \
    --mount "type=bind,source=$root/license.lic,target=$data/license.lic,readonly" \
    --mount "type=bind,source=$root/state,target=/var/lib/onlyoffice" \
    --mount "type=bind,source=$root/logs,target=/var/log/onlyoffice" \
    --mount "type=bind,source=$root/postgresql,target=/var/lib/postgresql" \
    --mount "type=bind,source=$root/rabbitmq,target=/var/lib/rabbitmq" \
    --mount "type=bind,source=$root/redis,target=/var/lib/redis" \
    --mount "type=bind,source=$root/local-production-linux.json,target=/etc/onlyoffice/documentserver/local-production-linux.json" \
    --mount "type=bind,source=$root/jwt.secret,target=$secret_target,readonly" \
    --env "JWT_SECRET_FILE=$secret_target" --env JWT_ENABLED=true --env JWT_HEADER=AuthorizationJWT \
    --env JWT_IN_BODY=false --env EXAMPLE_ENABLED=false --env ADMINPANEL_ENABLED=false --env DS_LOG_LEVEL=WARN

[ -z "$host" ] || set -- "$@" --add-host "$host:$peer"
if [ -n "$ca" ]; then
    printf '%s\n' "$ca" | base64 -d > "$root/nextcloud-ca.pem" 2>/dev/null ||
        fail 'Could not decode the Nextcloud public CA.'
    if ! grep -q '^-----BEGIN CERTIFICATE-----' "$root/nextcloud-ca.pem" ||
        grep -q 'PRIVATE KEY' "$root/nextcloud-ca.pem"; then
        fail 'Supply only the public Nextcloud CA certificate.'
    fi
    chmod 644 "$root/nextcloud-ca.pem"
    set -- "$@" --mount "type=bind,source=$root/nextcloud-ca.pem,target=$ca_target,readonly" \
        --env "NODE_EXTRA_CA_CERTS=$ca_target"
fi

container=$(docker container create --pull=never "$@" "$image" </dev/null) ||
    fail 'Could not create the Enterprise container.'
binding=$(docker container inspect --format \
    '{{range $port, $binds := .HostConfig.PortBindings}}{{range $binds}}{{println $port .HostIP .HostPort}}{{end}}{{end}}' \
    "$container" </dev/null) || fail 'Could not inspect the new Enterprise container port binding.'
[ "$binding" = "80/tcp $address 8081" ] ||
    fail 'Docker did not configure the selected Enterprise listener.'
docker container start "$container" </dev/null >/dev/null || fail 'Could not start the Enterprise container.'
