#!/bin/sh
# Run as root in the prepared Alpine/OpenRC HaRP guest (Python 3 and BusyBox).
# Usage: sh harp-dns.sh install|verify LISTEN_IPV4 HOSTNAME CALLBACK_IPV4 UPSTREAM_IPV4
# All four settings are public. No stdin is needed. Use the guest's assigned
# address, the Nextcloud HTTPS hostname and private callback address, and the
# administrator's upstream resolver. Install before starting containers that
# use LISTEN_IPV4 as their resolver. Restrict guest-network access to port 53.
# Install is fresh-only; inspect partial settings after any failure before
# taking further action. Verify observes OpenRC, the private sockets and the
# exact A and empty AAAA replies; it validates UPSTREAM_IPV4 without querying it.
# Status 0 means the checks passed; failures report the step on stderr.
set -eu
umask 077
PATH=/sbin:/bin:/usr/sbin:/usr/bin
export PATH

fail() { printf '%s\n' "$*" >&2; exit 1; }

if [ "$#" -ne 5 ]; then
    fail 'Usage: sh harp-dns.sh install|verify LISTEN_IPV4 HOSTNAME CALLBACK_IPV4 UPSTREAM_IPV4'
fi
case "$1" in
    install|verify) mode=$1; shift ;;
    *) fail 'HaRP DNS operation must be install or verify.' ;;
esac
[ "$(id -u)" = 0 ] && [ -f /etc/alpine-release ] && [ -x /sbin/rc-service ] \
    || fail 'HaRP DNS requires root in an Alpine guest with OpenRC.'

listen=$1
callback=$3
upstream=$4
hostname=$(python3 -I -B - "$@" <<'PY'
import ipaddress
import re
import sys

listen, hostname, callback, upstream = sys.argv[1:]
for label, raw in (('listen', listen), ('callback', callback), ('upstream', upstream)):
    try:
        address = ipaddress.IPv4Address(raw)
    except ValueError:
        sys.exit(f'HaRP DNS {label} address must be an IPv4 address.')
    if (str(address) != raw or address.packed[0] == 0 or address.is_loopback
            or address.is_multicast or address.is_reserved):
        sys.exit(f'HaRP DNS {label} address must be a usable unicast IPv4 address.')
if listen in (callback, upstream):
    sys.exit('HaRP DNS callback and upstream addresses must differ from the listen address.')

hostname = hostname.removesuffix('.')
label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
if (len(hostname) > 253 or not re.fullmatch(rf'(?:{label}\.)+{label}', hostname, re.ASCII | re.IGNORECASE)
        or re.fullmatch(r'[0-9.]+', hostname)):
    sys.exit('HaRP DNS hostname must be a fully qualified ASCII DNS hostname.')
print(hostname.lower())
PY
)

service=harp-dnsmasq
config=/etc/fledglet-harp-dnsmasq.conf
openrc_config=/etc/conf.d/$service
init_script=/etc/init.d/$service
packaged_script=/etc/init.d/dnsmasq
runlevel=/etc/runlevels/default/$service
pidfile=/run/$service.pid
leasefile=/var/lib/misc/$service.leases

if [ "$mode" = install ]; then
    for path in "$config" "$openrc_config" "$openrc_config.default" "$init_script" "$runlevel" "$pidfile" "$leasefile"; do
        if [ -e "$path" ] || [ -L "$path" ]; then
            fail "HaRP DNS path already exists: $path. Inspect it before retrying."
        fi
    done
    addresses=$(ip -4 address show) || fail 'Cannot read the Alpine guest IPv4 addresses.'
    printf '%s\n' "$addresses" | awk -v listen="$listen" '
        $1 == "inet" { split($2, address, "/"); if (address[1] == listen) found=1 }
        END { exit !found }' || fail 'HaRP DNS listen address is not assigned to the guest.'

    # A separate, non-dotted OpenRC alias leaves the packaged resolver settings
    # alone and does not activate Alpine's bridge/DHCP mode. Create the native
    # settings exclusively before APK so an interrupted attempt cannot replay.
    python3 -I -B - "$config" "$openrc_config" "$leasefile" "$listen" "$hostname" "$callback" "$upstream" <<'PY'
import sys

config, openrc_config, leasefile, listen, hostname, callback, upstream = sys.argv[1:]
try:
    with open(config, 'x', encoding='ascii') as out:
        # host-record answers A at the exact name. The local rule suppresses
        # forwarding there, and the more specific wildcard forwards descendants.
        out.write(f'bind-interfaces\nlisten-address={listen}\nno-hosts\nno-resolv\n'
                  f'server={upstream}\nserver=/*.{hostname}/{upstream}\n'
                  f'local=/{hostname}/\nhost-record={hostname},{callback}\n')
    with open(openrc_config, 'x', encoding='ascii') as out:
        out.write(f'cfgfile="{config}"\nleasefile="{leasefile}"\nrc_before="docker"\n')
except OSError as error:
    sys.exit(f'Could not create HaRP DNS settings: {error}')
PY
    env -i PATH="$PATH" timeout -k 5 300 apk add --no-cache dnsmasq dnsmasq-openrc </dev/null \
        || fail 'Could not install signed dnsmasq and dnsmasq-openrc with APK; inspect the native output.'
    env -i PATH="$PATH" timeout -k 2 10 dnsmasq --test --conf-file="$config" </dev/null \
        || fail "Could not validate dnsmasq settings at $config."
    [ -x "$packaged_script" ] || fail "The dnsmasq OpenRC script is missing: $packaged_script."
    ln -sT "$packaged_script" "$init_script" || fail "Could not create OpenRC service: $init_script."
    env -i PATH="$PATH" timeout -k 2 15 rc-update add "$service" default </dev/null \
        || fail "Could not enable $service in the default OpenRC runlevel."
    env -i PATH="$PATH" timeout -k 5 60 rc-service "$service" start </dev/null \
        || fail "Could not start $service. Inspect its OpenRC output and DNS port availability."
fi

env -i PATH="$PATH" timeout -k 2 10 rc-service "$service" status </dev/null >&2 \
    || fail "Could not confirm OpenRC service $service is running."
python3 -I -B - "$listen" "$hostname" "$callback" "$runlevel" "$packaged_script" "$pidfile" <<'PY'
import ipaddress
import re
import subprocess
import sys
from pathlib import Path

listen, hostname, callback, runlevel, packaged_script, pidfile = sys.argv[1:]

try:
    if Path(runlevel).resolve(strict=True) != Path(packaged_script).resolve(strict=True):
        sys.exit('HaRP DNS is not enabled as the Alpine dnsmasq service in the default runlevel.')
    process = Path('/proc') / str(int(Path(pidfile).read_text()))
    inodes = set()
    for fd in (process / 'fd').iterdir():
        try:
            target = fd.readlink()
        except FileNotFoundError:
            continue  # An accepted TCP connection may have closed.
        match = re.fullmatch(r'socket:\[([0-9]+)\]', str(target))
        if match:
            inodes.add(match[1])

    # Linux proc tables encode IPv4 socket addresses in host byte order.
    address = int.from_bytes(ipaddress.IPv4Address(listen).packed, sys.byteorder)
    for protocol in ('tcp', 'udp', 'tcp6', 'udp6'):
        ipv6 = protocol.endswith('6')
        try:
            rows = (process / 'net' / protocol).read_text().splitlines()[1:]
        except FileNotFoundError:
            if ipv6:
                continue  # IPv6 may be disabled in the guest kernel.
            raise
        sockets = [row.split() for row in rows]
        listeners = {row[1] for row in sockets if row[9] in inodes and row[1].endswith(':0035')
                     and (not protocol.startswith('tcp') or row[3] == '0A')}
        if listeners != (set() if ipv6 else {f'{address:08X}:0035'}):
            sys.exit(f'HaRP DNS must listen only on {listen}:53; unexpected {protocol} sockets.')
except (OSError, ValueError, IndexError) as error:
    sys.exit(f'Could not observe the HaRP DNS service and listeners: {error}')

for qtype, expected in (('A', [['Name:', hostname], ['Address:', callback]]), ('AAAA', [])):
    try:
        result = subprocess.run(['/bin/busybox', 'nslookup', f'-type={qtype}', hostname + '.', listen],
                                check=True, capture_output=True, text=True, timeout=8)
    except (OSError, subprocess.SubprocessError) as error:
        sys.exit(f'HaRP DNS {qtype} lookup failed: {error}')
    # BusyBox prints a server/address header and exits 0 for NOERROR/NODATA,
    # with no answer records (at most a non-authoritative heading).
    _, separator, answer = result.stdout.partition('\n\n')
    records = [line.split() for line in answer.splitlines() if line.strip() and line != 'Non-authoritative answer:']
    if not separator or records != expected:
        sys.exit(f'HaRP DNS returned an unexpected {qtype} answer for {hostname}.')
PY
printf '%s\n' 'HaRP callback DNS verified.'
