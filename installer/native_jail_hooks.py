"""Self-contained jail.conf hooks; no installer files are used at boot."""

import shlex


DEVICES = ("null", "zero", "crypto", "random", "urandom", "ptmx", "pts", "pts/*",
           "fd", "fd/*", "stdin", "stdout", "stderr")
SHELL = "set -eu\nPATH=/sbin:/bin:/usr/sbin:/usr/bin\nLC_ALL=C\nexport PATH LC_ALL\n"


def devices_for(network):
    return DEVICES + (("bpf*",) if network["method"] == "dhcp" else ())


def _literal(value):
    # jail.conf expands dollars before passing commands to /bin/sh.
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"'


def _check_mount():
    return r"""
expect_zfs() {
    [ -d "$1" ] && [ "$(realpath "$1")" = "$1" ] &&
        visible=$(df -P -T "$1") &&
        printf '%s\n' "$visible" | awk -v ds="$2" -v mp="$3" '
            NR == 2 && $1 == ds && $2 == "zfs" && $NF == mp { found = 1 }
            END { exit !(NR == 2 && found) }
        ' && return 0
    printf 'Missing or unexpected filesystem: %s (expected %s on %s)\n' "$1" "$2" "$3" >&2
    return 1
}
"""


def _pair_unit(tag):
    return rf"""
pair_unit() {{
    info=$("$@") || return 1
    printf '%s\n' "$info" | awk -v tag={tag} '
        $1 == "description:" && $2 == tag && NF == 2 {{ marked = 1 }}
        $1 == "drivername:" && $2 ~ /^epair[0-9]+$/ {{ driver = $2 }}
        END {{ if (!marked || !driver) exit 1; print driver }}
    '
}}
"""


_DESTROY = r"""
destroy_pair() {
    if one=$(pair_unit ifconfig -D "$1") && two=$(pair_unit ifconfig -D "$2") && [ "$one" = "$two" ]; then
        ifconfig "$1" destroy
    else
        printf 'Cannot establish the identity of epair %s / %s; inspect before retrying\n' "$1" "$2" >&2
        return 1
    fi
}
"""


def render(jail, ruleset):
    root = jail.root
    host, guest, tag = jail.host_end, jail.guest_end, jail.tag
    network = jail.network
    bridge = network["attachment"]
    ip = network["address"].partition("/")[0]
    mac = network.get("mac", "")
    devices = devices_for(network)
    # At boot an unmounted source may look like an ordinary directory;
    # never start services with writes redirected to the underlying filesystem.
    prepare = SHELL + _check_mount() + f"expect_zfs {root} {jail.system.name} {root}\n"
    for volume in jail.volumes:
        prepare += f"expect_zfs {volume.mountpoint}/contents {volume.name} {volume.mountpoint}\n"
    prepare += f"""
rules=$(devfs rule -s {ruleset} show)
if ! printf '%s\\n' "$rules" | grep -Eq '^[0-9]+[[:space:]]+hide$'; then
    printf 'Missing hide-all baseline in devfs ruleset %s\\n' {ruleset} >&2
    exit 1
fi
"""
    # mount.devfs has run, but jail creation (and its guest rc) has not.
    allowed = "|".join(f"{root}/dev/{device}" for device in devices)
    prestart = SHELL + _pair_unit(tag) + _DESTROY + rf"""
devices=$(find {root}/dev -print)
while IFS= read -r device; do
    case "$device" in
        {root}/dev|{allowed}) ;;
        *) printf 'Unexpected device before jail creation: %s\n' "$device" >&2; exit 1 ;;
    esac
done <<DEVICES
$devices
DEVICES
# Only check local addresses on the selected bridge and its direct members.
bridge_info=$(ifconfig -n {bridge})
members=$(printf '%s\n' "$bridge_info" | awk '
    $1 == "member:" && NF >= 2 {{ print $2 }}
')
while IFS= read -r interface; do
    [ -n "$interface" ] || continue
    if [ "$interface" = {bridge} ]; then
        info=$bridge_info
    else
        info=$(ifconfig -n -- "$interface")
    fi
    conflict=$(printf '%s\n' "$info" | awk -v mac={shlex.quote(mac)} -v ip={ip} '
        $1 == "inet" && $2 == ip {{ print "IPv4 address"; exit }}
        mac != "" && $1 == "ether" && tolower($2) == mac {{ print "MAC"; exit }}
    ')
    if [ -n "$conflict" ]; then
        printf 'Interface %s on selected bridge %s already has the selected jail %s\n' \
            "$interface" {bridge} "$conflict" >&2
        exit 1
    fi
done <<INTERFACES
{bridge}
$members
INTERFACES
host=$(ifconfig epair create)
unit=${{host#epair}}
unit=${{unit%a}}
case "$unit" in ""|*[!0-9]*) printf 'Unexpected epair allocation: %s\n' "$host" >&2; exit 1 ;; esac
guest="epair${{unit}}b"
cleanup() {{
    trap - 0
    destroy_pair "$host" "$guest" || :
    exit "$1"
}}
trap 'cleanup "$?"' 0
trap 'exit 1' HUP INT TERM
ifconfig "$host" description {tag}
ifconfig "$guest" description {tag}
ifconfig "$host" name {host}
host={host}
ifconfig "$guest" name {guest}
guest={guest}
"""
    if mac:
        prestart += f'ifconfig "$guest" ether {mac}\n'
    prestart += f"""\
ifconfig "$host" up
ifconfig {bridge} addm "$host"
trap - 0 HUP INT TERM
"""
    prestop = SHELL + _pair_unit(tag) + f"""\
# Shut down guest services normally, then reclaim only the selected peer
# while the jail can still be addressed. A dying VNET may retain it past
# jail removal while the kernel releases network references.
identity=$(jls -j {jail.name} jid path)
read -r jid path <<JAIL_IDENTITY
$identity
JAIL_IDENTITY
if [ "$path" != {root} ]; then
    printf 'Cannot establish the live identity of %s\\n' {jail.name} >&2
    exit 1
fi
case "$jid" in ""|*[!0-9]*) exit 1 ;; esac
jexec "$jid" /bin/sh /etc/rc.shutdown jail
if one=$(pair_unit ifconfig -D {host}) &&
    two=$(pair_unit jexec "$jid" /sbin/ifconfig -D {guest}) && [ "$one" = "$two" ]
then
    ifconfig {guest} -vnet "$jid"
else
    printf 'Cannot establish the selected epair identity before removing %s\\n' {jail.name} >&2
    exit 1
fi
"""
    poststop = SHELL + _pair_unit(tag) + _DESTROY + f"destroy_pair {host} {guest}"
    return f"""\
{jail.name} {{
    path = "{root}";
    host.hostname = "{jail.hostname}";
    exec.clean;
    exec.timeout = 120;
    persist;
    vnet;
    vnet.interface = "{guest}";
    sysvsem = new;
    sysvshm = new;
    mount.devfs;
    devfs_ruleset = {ruleset};
    mount.fstab = "{jail.fstab}";
    exec.prepare = {_literal(prepare.strip())};
    exec.prestart = {_literal(prestart.strip())};
    exec.start = "/bin/sh /etc/rc";
    exec.prestop = {_literal(prestop.strip())};
    exec.poststop = {_literal(poststop.strip())};
}}
"""
