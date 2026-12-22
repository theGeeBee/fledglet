"""Alpine guest preparation shared by native VM adapters, without workload policy."""

import base64
import hashlib
from html.parser import HTMLParser
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import time
from uuid import UUID

from .private_files import require_ancestors


_CLOUD_ORIGIN = "https://dl-cdn.alpinelinux.org/alpine/"
_CLOUD_FILENAME = re.compile(r"alpine-([1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)-x86_64-cloudinit-r(0|[1-9]\d*)\.qcow2",
                             re.ASCII)


def validate_guest_image(image):
    """Validate the official x86_64 Limine/NoCloud image selection."""
    if not isinstance(image, dict):
        raise ValueError("Select an official Alpine cloud image and SHA-512")
    url, digest = image.get("url"), image.get("sha512")
    branch = image.get("alpine_branch")
    if (not isinstance(url, str) or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{128}", digest)
            or tuple(image.get(key) for key in ("architecture", "firmware", "bootstrap"))
            != ("x86_64", "limine", "cloudinit")):
        raise ValueError("Select an official Alpine x86_64 Limine/NoCloud image and SHA-512")
    filename = url.rsplit("/", 1)[-1]
    release = _CLOUD_FILENAME.fullmatch(filename)
    if (not release or branch != f"{release[1]}.{release[2]}"
            or url not in tuple(f"{_CLOUD_ORIGIN}{line}/releases/cloud/{filename}"
                               for line in (f"v{branch}", "latest-stable"))):
        raise ValueError("Alpine image needs an official URL matching the selected stable branch")
    return {key: image[key] for key in ("url", "sha512", "architecture", "firmware", "bootstrap", "alpine_branch")}


def discover_image(*, branch="latest-stable", fetch=None):
    """Select the newest official image and its HTTPS SHA-512, with no fallback."""
    from .discovery import fetch_releases

    if branch != "latest-stable" and (not isinstance(branch, str)
                                     or not re.fullmatch(r"[1-9][0-9]*\.(?:0|[1-9][0-9]*)", branch)):
        raise ValueError("Select latest-stable or a stable Alpine major.minor branch")
    directory = f"{_CLOUD_ORIGIN}{branch if branch == 'latest-stable' else 'v' + branch}/releases/cloud/"
    fetch = fetch_releases if fetch is None else fetch

    class Links(HTMLParser):
        def __init__(self):
            super().__init__()
            self.releases = {}

        def handle_starttag(self, tag, attrs):
            if tag != "a":
                return
            hrefs = [value for key, value in attrs if key == "href"]
            if len(hrefs) == 1 and hrefs[0] and (release := _CLOUD_FILENAME.fullmatch(hrefs[0])):
                self.releases[tuple(map(int, release.groups()))] = hrefs[0]

    links = Links()
    links.feed(fetch(directory))
    if not links.releases:
        raise ValueError("Official Alpine directory has no stable x86_64 cloud-init image")
    release = max(links.releases)
    filename = links.releases[release]
    selected_branch = f"{release[0]}.{release[1]}"
    if branch != "latest-stable" and selected_branch != branch:
        raise ValueError("Official Alpine image listing does not match the selected branch")
    url = f"{_CLOUD_ORIGIN}v{selected_branch}/releases/cloud/{filename}"
    fields = fetch(url + ".sha512").split()
    if (len(fields) not in (1, 2) or not re.fullmatch(r"[a-fA-F0-9]{128}", fields[0])
            or (len(fields) == 2 and fields[1] not in (filename, "*" + filename))):
        raise ValueError("Official Alpine image SHA-512 metadata is malformed")
    return validate_guest_image({"url": url, "sha512": fields[0].lower(), "architecture": "x86_64",
                                 "firmware": "limine", "bootstrap": "cloudinit", "alpine_branch": selected_branch})


_SSHD = """HostKey /etc/ssh/ssh_host_ed25519_key
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AllowUsers root
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
"""

# Alpine may use BusyBox ip, so don't require iproute2's JSON mode. Check the
# selected route and resolvers, not absence of additional native configuration.
_BOOT_NETWORK = """import json, subprocess, sys
from pathlib import Path
instance, address, gateway, dns = sys.argv[1:]
if Path('/var/lib/cloud/data/instance-id').read_text().strip() != instance:
    sys.exit(1)
def output(*argv):
    return subprocess.check_output(argv, text=True, timeout=8)
addresses = [line.split()[1] for line in output('ip', '-4', 'addr', 'show', 'dev', 'eth0').splitlines()
             if line.split()[:1] == ['inet']]
if '/' not in address:
    addresses = [value.split('/')[0] for value in addresses]
if address not in addresses:
    sys.exit(1)
if gateway:
    routes = output('ip', '-4', 'route', 'show', 'default').splitlines()
    if not any(line.split()[:5] == ['default', 'via', gateway, 'dev', 'eth0'] for line in routes):
        sys.exit(1)
if selected := json.loads(dns):
    resolvers = [line.partition('#')[0].split() for line in Path('/etc/resolv.conf').read_text().splitlines()]
    # Alpine's musl resolver uses at most the first three nameservers.
    servers = [words[1] for words in resolvers if len(words) >= 2 and words[0] == 'nameserver'][:3]
    if not all(ip in servers for ip in selected):
        sys.exit(1)
print(Path('/proc/sys/kernel/random/boot_id').read_text().strip())
"""


def public_key(value):
    """Canonicalize one ed25519 public key, ignoring its optional comment."""
    try:
        if (not isinstance(value, str) or len(value) > 1024
                or any(ord(char) < 32 or ord(char) == 127 for char in value)):
            raise ValueError
        algorithm, data, *_ = value.split()
        blob = base64.b64decode(data, validate=True)
        if (algorithm != "ssh-ed25519" or len(blob) != 51
                or blob[:19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
                or base64.b64encode(blob).decode("ascii") != data):
            raise ValueError
    except (ValueError, UnicodeError):
        raise ValueError("Invalid OpenSSH ed25519 public key") from None
    return f"{algorithm} {data}"


def mac_address(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", value):
        raise ValueError("Expected a lowercase unicast MAC address")
    if int(value[:2], 16) & 1 or value == "00:00:00:00:00:00":
        raise ValueError("Expected a nonzero unicast MAC address")
    return value


def static_network(*, address, gateway=None, dns=(), mac):
    """Render a NoCloud v1 static interface for Alpine's ENI renderer."""
    try:
        if not isinstance(address, str) or "/" not in address:
            raise ValueError
        interface = ipaddress.IPv4Interface(address)
        router = ipaddress.IPv4Address(gateway) if gateway is not None else None
        endpoints = (interface.ip, router) if router is not None else (interface.ip,)
        if (router == interface.ip
                or any(ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_reserved for ip in endpoints)
                or (interface.network.prefixlen < 31 and
                    any(ip in (interface.network.network_address, interface.network.broadcast_address)
                        for ip in endpoints))):
            raise ValueError
    except ValueError:
        raise ValueError("Expected distinct usable IPv4 addresses for the guest and any gateway") from None
    if router is not None and router not in interface.network:
        # The ENI seed below emits a gateway only, with no route to reach an off-link next hop.
        raise ValueError("Alpine NoCloud static networking does not configure routes to off-subnet gateways")
    subnet = {"type": "static", "address": str(interface)}
    if router is not None:
        subnet["gateway"] = str(router)
    return _eni_network(mac, subnet, dns)


def dhcp_network(*, mac, dns=()):
    """Render a NoCloud interface using the administrator's DHCP reservation."""
    return _eni_network(mac, {"type": "dhcp4"}, dns)


def _eni_network(mac, subnet, dns):
    if not isinstance(dns, (tuple, list)):
        raise ValueError("Expected IPv4 DNS resolvers")
    resolvers = []
    for value in dns:
        resolver = ipaddress.IPv4Address(value) if isinstance(value, str) else None
        if (resolver is None or resolver.is_multicast or resolver.is_unspecified
                or resolver.is_loopback or resolver.is_reserved):
            raise ValueError("Invalid IPv4 DNS resolver")
        resolvers.append(str(resolver))
    config = [{"type": "physical", "name": "eth0", "mac_address": mac_address(mac), "subnets": [subnet]}]
    if resolvers:
        config.append({"type": "nameserver", "address": resolvers})
    return json.dumps({"version": 1, "config": config}, sort_keys=True, indent=2) + "\n"


def dns_name(hostname):
    """Validate a hostname used in NoCloud or as a private callback DNS name."""
    if (not isinstance(hostname, str) or not re.fullmatch(
            r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
            r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", hostname)
            or re.fullmatch(r"[0-9.]+", hostname)):
        raise ValueError("Expected a lowercase DNS guest hostname")
    return hostname


def nocloud_user_data(*, hostname, timezone, public_keys, dns):
    """Cloud-init settings independent of seed transport and host-key delivery."""
    hostname = dns_name(hostname)
    if not isinstance(timezone, str) or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+)*", timezone):
        raise ValueError("Expected a timezone identifier")
    keys = [public_key(key) for key in public_keys]
    if not keys or len(set(keys)) != len(keys):
        raise ValueError("Supply distinct authorized Alpine VM public keys")
    settings = {
        "hostname": hostname.split(".")[0], "fqdn": hostname, "manage_etc_hosts": True,
        "timezone": timezone, "disable_ec2_metadata": True,
        "disable_root": False, "ssh_pwauth": False,
        # '*' disables passwords without the '!' lock marker that would also
        # prevent key login with non-PAM OpenSSH on Alpine.
        "users": [{"name": "root", "lock_passwd": False, "hashed_passwd": "*",
                   "ssh_authorized_keys": keys}],
        "ssh_deletekeys": True, "ssh_quiet_keygen": True,
        "ssh_publish_hostkeys": {"enabled": False}, "ssh": {"emit_keys_to_console": False},
        "write_files": [
            {"path": "/etc/ssh/sshd_config", "owner": "root:root",
             "permissions": "0600", "content": _SSHD},
        ],
    }
    if dns:
        # Alpine's ENI renderer need not materialize resolv.conf.
        settings["write_files"].append(
            {"path": "/etc/resolv.conf", "owner": "root:root", "permissions": "0644",
             "content": "".join(f"nameserver {ipaddress.IPv4Address(value)}\n" for value in dns)})
    return settings


def cloud_init_status(result):
    """Read the native status; a recoverable diagnostic is not fatal by itself."""
    if result.returncode not in (0, 2):
        raise ValueError("Alpine cloud-init did not complete successfully")
    try:
        status = json.loads(result.stdout)
    except (ValueError, TypeError):
        raise ValueError("Alpine cloud-init status was not usable JSON") from None
    if not isinstance(status, dict) or status.get("status") != "done" or status.get("errors") != []:
        raise ValueError("Alpine cloud-init did not establish completed initialization")
    return status


def observe_network(run, *, instance_id, address, gateway, dns):
    """Verify NoCloud identity and selected network over already authenticated SSH."""
    # Keep one argv element with no literal newline for both SSH transports.
    result = run(("/usr/bin/python3", "-I", "-B", "-c", f"exec({_BOOT_NETWORK!r})",
                  instance_id, address, gateway or "", json.dumps(dns)), timeout=24, check=False)
    if result.returncode:
        raise ValueError("Alpine did not confirm the selected NoCloud identity, address, route and resolvers")
    boot_id = result.stdout.strip()
    try:
        identity = UUID(boot_id)
        if not identity.int or str(identity) != boot_id:
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError("Alpine did not report a valid boot identity") from None
    return boot_id


def wait_boot(run, *, instance_id, address, gateway, dns, timeout=180):
    """Wait for pinned SSH and cloud-init, then read the selected network."""
    deadline = time.monotonic() + timeout
    while (remaining := deadline - time.monotonic()) > 0:
        result = run(("cloud-init", "status", "--wait", "--format", "json"),
                     timeout=remaining, check=False)
        if result.returncode != 255:
            cloud_init_status(result)
            return observe_network(run, instance_id=instance_id, address=address, gateway=gateway, dns=dns)
        # SSH can be unavailable until the guest's first network start.
        time.sleep(min(max(deadline - time.monotonic(), 0), 1))
    raise RuntimeError("Alpine did not complete pinned SSH/cloud-init readiness; inspect the native guest console")


def run_shell_worker(run, script, *args, timeout):
    """Run a local public sh worker through an already authenticated guest transport."""
    source = script.read_text().rstrip("\n")
    if not source.strip() or "\0" in source:
        raise ValueError("Invalid public shell worker source")
    # Do not execute a valid prefix after premature SSH EOF. The C locale
    # counts bytes, matching the UTF-8 transfer; command substitution strips
    # trailing newlines, so count the trimmed source at both ends.
    command = ('LC_ALL=C; export LC_ALL; body=$(cat); '
               '[ "${#body}" = "$1" ] || { echo "Incomplete guest worker input" >&2; exit 65; }; '
               'shift; exec /bin/sh -c "$body" "$0" "$@"')
    return run(("/bin/sh", "-ec", command, script.name, str(len(source.encode("utf-8"))), *args),
               input=source, timeout=timeout, check=False)


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def verify_image(path, sha512, *, size=None, timeout=120):
    """Verify an unchanged, protected local Alpine image before native import.

    The expected SHA-512 comes from official image metadata. Native adapters
    own the transfer, destination format and the binding to their import.
    """
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("Alpine image path must be absolute")
    def check_ancestry():
        try:
            require_ancestors(path.parent)
        except (OSError, ValueError):
            raise ValueError("Alpine image has an unprotected or aliased parent") from None

    def checked(info):
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o7022):
            raise ValueError("Alpine image is not a protected, unaliased regular file")
        if info.st_size <= 0 or (size is not None and info.st_size != size):
            raise ValueError("Alpine image size does not match the completed download")
        return file_identity(info)

    check_ancestry()
    before = checked(path.lstat())
    deadline = time.monotonic() + timeout
    digest = hashlib.sha512()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if before != checked(os.fstat(fd)):
            raise ValueError("Alpine image changed before verification")
        remaining = before[2]
        while remaining:
            if time.monotonic() >= deadline:
                raise ValueError("Alpine image digest verification timed out")
            data = os.read(fd, min(remaining, 1024 * 1024))
            if not data:
                raise ValueError("Alpine image ended before its reported size")
            remaining -= len(data)
            digest.update(data)
        if time.monotonic() >= deadline:
            raise ValueError("Alpine image digest verification timed out")
        check_ancestry()
        if before != file_identity(os.fstat(fd)) or before != file_identity(path.lstat()):
            raise ValueError("Alpine image changed during verification")
    finally:
        os.close(fd)
    if digest.hexdigest() != sha512:
        raise ValueError("Alpine image checksum does not match the official SHA-512")
    return before
