"""Public NoCloud seed and exact serial key readback for the Sylve VM path."""

import ipaddress
import json
import re

from ..alpine_guest import dhcp_network, nocloud_user_data, public_key, static_network


MARKER_PREFIX = "fledglet-sylve-hostkey-"
_MARKER = re.compile(MARKER_PREFIX + r"[a-f0-9]{32}")
_INSTANCE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
# Stock Alpine getty rereads /etc/issue at an empty username prompt. Persist
# only an attempt marker and public key so attaching after first boot works.
_ISSUE = """read -r algorithm key comment </etc/ssh/ssh_host_ed25519_key.pub
test "$algorithm" = ssh-ed25519 && test -n "$key" || exit 1
printf '\\n%s %s %s\\n' "$1" "$algorithm" "$key" >>/etc/issue
"""


def _marker(value):
    if not isinstance(value, str) or not _MARKER.fullmatch(value):
        raise ValueError("Invalid Sylve serial host-key marker")
    return value


def render_seed(*, instance_id, hostname, client_public_key, marker, address, gateway, dns, mac, timezone,
                administrator_public_key=None):
    """Render only public material; the private host key is generated in Alpine."""
    if not isinstance(instance_id, str) or not _INSTANCE_ID.fullmatch(instance_id):
        raise ValueError("Invalid Sylve NoCloud instance ID")
    marker = _marker(marker)
    if isinstance(address, str) and "/" in address:
        network = static_network(address=address, gateway=gateway, dns=dns, mac=mac)
    else:
        ipaddress.IPv4Address(address)
        network = dhcp_network(mac=mac, dns=dns)
    keys = [client_public_key]
    if administrator_public_key is not None:
        keys.append(administrator_public_key)
    user_data = nocloud_user_data(hostname=hostname, timezone=timezone, public_keys=keys, dns=dns)
    user_data["ssh_genkeytypes"] = ["ed25519"]
    user_data["runcmd"] = [["/bin/sh", "-eu", "-c", _ISSUE, "sylve-hostkey", marker]]
    return {
        "cloudInitData": "#cloud-config\n" + json.dumps(user_data) + "\n",
        "cloudInitMetaData": json.dumps({"instance-id": instance_id, "local-hostname": hostname,
                                         "dsmode": "local"}) + "\n",
        "cloudInitNetworkConfig": network,
    }


def serial_public_key(output, marker):
    """Return one complete attempt-bound record, or None before one arrives."""
    marker = _marker(marker).encode("ascii")
    lines = re.findall(rb"(?:^|[\r\n])" + marker + rb" ([^\r\n]*)(?=[\r\n])", output)
    keys = set()
    for line in lines:
        if not re.fullmatch(rb"ssh-ed25519 [A-Za-z0-9+/=]+", line):
            raise ValueError("Invalid Sylve serial host public key")
        keys.add(public_key(line.decode("ascii")))
    if len(keys) > 1:
        raise ValueError("Conflicting Sylve serial host public keys")
    return next(iter(keys), None)
