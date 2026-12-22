"""Install and observe the local Docker engine on an authenticated Alpine guest."""

import ipaddress

from . import alpine_guest
from .paths import RESOURCES

LOCAL_DOCKER = ("/usr/bin/env", "-i", "PATH=/sbin:/bin:/usr/sbin:/usr/bin", "HOME=/root",
                "/usr/bin/docker", "--host=unix:///var/run/docker.sock")

_WAIT_FOR_VERSION = (
    "attempt=0; while [ \"$attempt\" -lt 12 ]; do "
    'if version=$(/bin/busybox timeout -k 1 4 "$@") && [ -n "$version" ]; then '
    'printf "%s\\n" "$version"; exit 0; fi; '
    'attempt=$((attempt + 1)); /bin/busybox sleep 1; done; exit 1'
)


def select_network(networks):
    """Choose one Docker /24 outside the addresses and routes supplied by the caller."""
    occupied = [ipaddress.IPv4Network(value, strict=True) for value in networks]
    for candidate in map(ipaddress.IPv4Network, ("172.31.250.0/24", "10.254.250.0/24", "192.168.250.0/24")):
        if all(not candidate.overlaps(network) for network in occupied):
            return str(candidate)
    for block in map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        if any(block.subnet_of(network) for network in occupied):
            continue
        for candidate in block.subnets(new_prefix=24):
            if all(not candidate.overlaps(network) for network in occupied):
                return str(candidate)
    raise ValueError("No non-overlapping Docker private network is available")


def guest_network(run, addresses, selected=None):
    """Keep Docker's connected route away from the guest's routes and peers."""
    routes = run(("/sbin/ip", "-4", "route", "show"), timeout=15).stdout
    occupied = [ipaddress.IPv4Interface(address).network for address in addresses]
    for line in routes.splitlines():
        fields = line.split()
        if fields and fields[0][0].isdigit():
            occupied.append(ipaddress.IPv4Network(fields[0], strict=False))
    if selected is None:
        return select_network(map(str, occupied))
    subnet = ipaddress.IPv4Network(selected)
    if any(subnet.overlaps(route) for route in occupied):
        raise ValueError("The selected Docker subnet overlaps a guest route or application address")
    return str(subnet)


def ipv4_resolvers(run):
    """Read the VM's effective resolvers, including those supplied by DHCP."""
    data = run(("/bin/cat", "/etc/resolv.conf"), timeout=15).stdout
    resolvers = []
    for line in data.splitlines():
        fields = line.partition("#")[0].partition(";")[0].split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            try:
                address = ipaddress.ip_address(fields[1])
            except ValueError:
                continue  # An invalid nameserver is not an IPv4 destination.
            if address.version == 4:
                resolvers.append(str(address))
    return resolvers


def install(run, network, *, resolver=None):
    """Run the fresh OpenRC worker, passing only bridge and optional resolver."""
    subnet = ipaddress.IPv4Network(network)
    bip = f"{subnet.network_address + 1}/{subnet.prefixlen}"
    args = (bip,) if resolver is None else (bip, str(ipaddress.IPv4Address(resolver)))
    result = alpine_guest.run_shell_worker(run, RESOURCES / "vm/docker.sh", *args, timeout=600)
    if result.returncode:
        raise RuntimeError(f"Alpine Docker setup failed (exit {result.returncode}); inspect APK, "
                           "/etc/docker/daemon.json and the OpenRC Docker log.")
    check_bridge(run, network)


def check_bridge(run, network):
    """Match the actual local bridge subnet to the selected host allocation."""
    result = run((*LOCAL_DOCKER, "network", "inspect", "bridge", "--format",
                  "{{(index .IPAM.Config 0).Subnet}}"), timeout=15, check=False)
    if result.returncode:
        raise RuntimeError("Could not inspect the Alpine Docker bridge on the local socket.")
    if result.stdout.strip() != str(network):
        raise ValueError("Running Docker bridge differs from the selected guest subnet")


def observe(run, network):
    """Allow OpenRC startup after reboot, then read the live bridge once."""
    result = run(("/bin/sh", "-ec", _WAIT_FOR_VERSION, "docker-version",
                  *LOCAL_DOCKER, "version", "--format", "{{.Server.Version}}"), timeout=75, check=False)
    version = result.stdout.strip()
    if result.returncode or not version:
        raise RuntimeError("Alpine Docker did not answer on the local socket; inspect the OpenRC Docker log.")
    check_bridge(run, network)
    return version
