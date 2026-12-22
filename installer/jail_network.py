"""Verify the address assigned by native jail networking, not a host topology."""

import re


class SelectionError(ValueError):
    """A fixed diagnostic about the reviewed jail attachment or address."""


def bridge_has_member(output, interface):
    """Observe the selected attachment without interpreting bridge port flags."""
    members = re.findall(
        rf"^[ \t]*member:[ \t]+{re.escape(interface)}(?=[ \t]|$)",
        output, re.MULTILINE,
    )
    return len(members) == 1


def verify_ipv4(run, selected, *, interface=None):
    """Return whether the selected static address or reserved lease is present.

    An observation error raises, rather than looking like a lease that has not
    arrived yet. Callers must also verify the connections their workload needs.
    """
    argv = ("/sbin/ifconfig", "-a", "-f", "inet:cidr") if interface is None else (
        "/sbin/ifconfig", "-f", "inet:cidr", interface,
    )
    result = run(argv, timeout=15)
    current = None
    interfaces = []
    for line in result.stdout.splitlines():
        match = re.match(r"^(\S+):\s+flags=", line)
        if match:
            current = {"name": match[1], "mac": None, "addresses": []}
            interfaces.append(current)
        elif current is not None:
            data = line.split()
            if len(data) >= 2 and data[0] == "inet":
                current["addresses"].append(data[1])
            elif len(data) >= 2 and data[0] == "ether":
                current["mac"] = data[1].lower()
    if not interfaces:
        raise SelectionError("Could not observe the selected jail's interfaces")

    dhcp = selected["method"] == "dhcp"
    expected = selected["address"]
    for current in interfaces:
        if interface is not None and current["name"] != interface:
            continue
        if selected.get("mac", current["mac"]) != current["mac"]:
            continue
        addresses = (address.partition("/")[0] for address in current["addresses"]) if dhcp else current["addresses"]
        if expected in addresses:
            return True
    return False


def verify_gateway_and_dns(run, selected, *, interface=None):
    """Check optional reviewed expectations, including DHCP-supplied values."""
    if "gateway" in selected:
        route = run(("/sbin/route", "-n", "get", "-inet", "default"), timeout=15).stdout
        if re.findall(r"^\s*gateway:[ \t]+(\S+)[ \t]*$", route, re.MULTILINE) != [selected["gateway"]]:
            raise SelectionError("The jail's IPv4 default gateway does not match the reviewed selection")
        if interface is not None and re.findall(r"^\s*interface:[ \t]+(\S+)[ \t]*$", route, re.MULTILINE) != [interface]:
            raise SelectionError("The jail's IPv4 default route does not use the reviewed interface")
    if selected.get("dns"):
        config = run(("/bin/cat", "/etc/resolv.conf"), timeout=15).stdout
        resolvers = re.findall(r"^[ \t]*nameserver[ \t]+(\S+)", config, re.MULTILINE)
        if not set(selected["dns"]).issubset(resolvers[:3]):
            raise SelectionError("The jail did not receive the reviewed DNS resolvers")
