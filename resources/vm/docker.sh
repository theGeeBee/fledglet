#!/bin/sh
# Run as root inside a freshly prepared Alpine/OpenRC guest.
set -eu
umask 077
PATH=/sbin:/bin:/usr/sbin:/usr/bin
export PATH

fail() {
    printf 'Docker setup: %s\n' "$*" >&2
    exit 1
}

valid_ipv4() {
    printf '%s\n' "$1" | LC_ALL=C awk -F '[.]' '
        NF != 4 { exit 1 }
        {
            for (i = 1; i <= 4; i++)
                if ($i !~ /^(0|[1-9][0-9]?[0-9]?)$/ || $i > 255)
                    exit 1
        }
        END { if (NR != 1) exit 1 }
    '
}

case "$#" in
    1|2) ;;
    *) fail 'Usage: sh docker.sh BRIDGE_CIDR [DNS_IPV4]' ;;
esac
bridge=$1
case "${bridge##*/}" in
    [0-9]|[12][0-9]|3[012]) ;;
    *) fail 'BRIDGE_CIDR must be a Docker bridge IPv4 host address with prefix.' ;;
esac
valid_ipv4 "${bridge%/*}" \
    || fail 'BRIDGE_CIDR must be a Docker bridge IPv4 host address with prefix.'

dns_line=
if [ "$#" -eq 2 ]; then
    valid_ipv4 "$2" || fail 'DNS_IPV4 must be an IPv4 resolver address.'
    dns_line="    \"dns\": [\"$2\"],"
fi

if [ ! -f /etc/alpine-release ] || [ "$(id -u)" != 0 ] || ! command -v rc-service >/dev/null; then
    fail 'Run as root inside a fresh Alpine guest using OpenRC.'
fi

if command -v dockerd >/dev/null; then
    fail 'dockerd already exists; this worker cannot adopt or replay a Docker installation.'
fi
for path in /etc/init.d/docker /etc/conf.d/docker /etc/conf.d/docker.* \
    /etc/runlevels/*/docker /var/lib/docker /var/log/docker.log \
    /var/run/docker /var/run/docker.pid /var/run/docker.sock \
    /run/containerd/containerd.sock /sys/class/net/docker0; do
    if [ -e "$path" ] || [ -L "$path" ]; then
        fail "$path already exists; this worker cannot adopt or replay a Docker installation."
    fi
done

# Creating the real configuration directory claims the fresh install before
# APK changes anything, even if this invocation is interrupted.
config_dir=/etc/docker
mkdir "$config_dir" || fail 'Cannot create /etc/docker exclusively; inspect existing configuration and any earlier attempt.'
config=$config_dir/daemon.json
socket=unix:///var/run/docker.sock
cat > "$config" <<EOF || fail 'Cannot write /etc/docker/daemon.json.'
{
    "bip": "$bridge",
    "hosts": ["$socket"],
    "group": "root",
$dns_line
    "log-driver": "json-file",
    "log-opts": {"max-size": "10m", "max-file": "3"}
}
EOF

env -i PATH="$PATH" apk add --no-cache docker </dev/null >&2 \
    || fail 'APK could not install Docker from the configured repositories; see APK output.'
env -i PATH="$PATH" rc-update add cgroups boot </dev/null >&2 \
    || fail 'OpenRC could not enable the cgroups dependency at boot.'
env -i PATH="$PATH" rc-service docker start </dev/null >&2 \
    || fail 'OpenRC could not start Docker; inspect /var/log/docker.log.'

# The OpenRC supervisor can return before the Docker API is accepting requests.
attempt=0
while [ "$attempt" -lt 12 ]; do
    if version=$(env -i PATH="$PATH" timeout -k 1 4 \
        docker --host="$socket" version --format '{{.Server.Version}}' </dev/null 2>/dev/null) &&
        [ -n "$version" ]; then
        env -i PATH="$PATH" rc-update add docker default </dev/null >&2 \
            || fail 'Docker is running, but OpenRC could not enable it in the default runlevel.'
        printf '%s\n' "$version"
        exit 0
    fi
    attempt=$((attempt + 1))
    sleep 1
done
fail 'Docker did not answer on its local Unix socket within the startup wait; inspect /var/log/docker.log.'
