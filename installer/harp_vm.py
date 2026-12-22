"""Install HaRP on a prepared Alpine guest. AppAPI registration is separate."""

import ipaddress
import json
import re
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from . import alpine_guest, docker_guest
from .paths import RESOURCES

_ROOT = "/var/lib/harp"
_HEX = re.compile(r"[0-9a-f]{64}")
HTTP_PORT = 8780
DEFAULT_VM_RESOURCES = {"cpus": 2, "memory_mb": 2048, "disk_gib": 24}
_ENGINE_PORT = 24000
_WORKER = RESOURCES / "vm/harp.sh"


@dataclass(frozen=True)
class HarpContainer:
    """Selected image and names shared with AppAPI, detached from VM policy."""

    reference: str = ("ghcr.io/nextcloud/nextcloud-appapi-harp@"
                      "sha256:4e9e5b5639de8f63b2a60c36ddcbef1888a0cf76e65ab5d864a5076922d93c8e")
    name: str = "appapi-harp"
    network: str = "cloud-harp"
    key_target: str = "/run/secrets/harp-shared-key"
    ca_target: str = "/run/harp-nextcloud-ca.pem"

    def __post_init__(self):
        if not re.fullmatch(r"ghcr\.io/nextcloud/nextcloud-appapi-harp@sha256:[0-9a-f]{64}", self.reference):
            raise ValueError("HaRP requires an official image reference pinned by digest")
        if (not all(re.fullmatch(r"[a-z][a-z0-9-]{0,62}", name) for name in (self.name, self.network))
                or self.network in ("bridge", "host", "none", "default")):
            raise ValueError("HaRP requires a container name and a dedicated Docker bridge")
        if (not re.fullmatch(r"/run/secrets/harp-[a-z0-9-]+", self.key_target)
                or not re.fullmatch(r"/run/harp-[a-z0-9-]+\.pem", self.ca_target)):
            raise ValueError("Invalid HaRP shared-key or CA mount target")


def ensure_callback_dns(run, *, address, hostname, callback_address, upstream, verify=False):
    """Set up or observe HaRP's private callback resolver independently of Docker."""
    action = "verify" if verify else "install"
    result = alpine_guest.run_shell_worker(
        run, RESOURCES / "vm/harp-dns.sh", action,
        address, hostname, callback_address, upstream, timeout=45 if verify else 450,
    )
    if result.returncode:
        raise ValueError(f"Could not {action} HaRP's private callback DNS; inspect guest dnsmasq configuration and status")


def _unicast(value):
    address = ipaddress.IPv4Address(value)
    if address.packed[0] == 0 or address.is_loopback or address.is_multicast or address.is_reserved:
        raise ValueError("HaRP requires usable IPv4 addresses for its listener, proxy and callback")
    return str(address)


def _https_origin(url):
    origin = urlsplit(url)
    hostname = alpine_guest.dns_name(origin.hostname)
    port = origin.port
    authority = hostname if port is None else f"{hostname}:{port}"
    if url != f"https://{authority}/" or port == 0:
        raise ValueError("HaRP requires a Nextcloud HTTPS origin ending in '/'")


def _verify_network(run, name, identity):
    result = run((*docker_guest.LOCAL_DOCKER, "network", "ls", "--no-trunc",
                  "--filter", f"name=^{name}$", "--format", "{{.ID}}"), timeout=15, check=False)
    if result.returncode:
        raise RuntimeError("Could not list Alpine Docker networks; inspect the local engine")
    if result.stdout.splitlines() != [identity]:
        raise ValueError("HaRP Docker bridge ID changed or its name is ambiguous")


def _inspect_container(run, container_id):
    result = run((*docker_guest.LOCAL_DOCKER, "container", "inspect", "--format", "{{json .}}", container_id),
                 timeout=30, check=False)
    if result.returncode:
        raise RuntimeError("HaRP Docker inspection failed; inspect the original container in Alpine Docker")
    try:
        info = json.loads(result.stdout)
        if not isinstance(info, dict):
            raise ValueError
    except ValueError:
        raise ValueError("Malformed HaRP Docker inspection") from None
    return info


def _ready(run, container, *, container_id, network_id, address, proxy, url, custom_ca):
    deadline = time.monotonic() + 120
    while True:
        info = _inspect_container(run, container_id)
        if info.get("Id") != container_id:
            raise ValueError("HaRP Docker container ID changed")
        state = info.get("State", {})
        health = (state.get("Health") or {}).get("Status")
        status = state.get("Status")
        if status == "running" and state.get("Running") is True and health == "healthy":
            break
        if (status not in ("created", "running", "restarting")
                or health in (None, "unhealthy") or time.monotonic() >= deadline):
            raise RuntimeError("HaRP did not become healthy; inspect its Docker status and logs")
        time.sleep(min(2, max(0, deadline - time.monotonic())))

    port = str(HTTP_PORT)
    bindings = {port + "/tcp": [{"HostIp": address, "HostPort": port}]}
    settings = info.get("NetworkSettings", {})
    networks = settings.get("Networks") or {}
    published = {key: value for key, value in (settings.get("Ports") or {}).items() if value is not None}
    config = info.get("Config", {})
    if (info.get("Name") != "/" + container.name or config.get("Image") != container.reference
            or published != bindings
            or set(networks) != {container.network}
            or networks[container.network].get("NetworkID") != network_id):
        raise ValueError("HaRP is not running on the selected Docker bridge and private listener")
    host = info.get("HostConfig", {})
    if host.get("Privileged") is not False or host.get("PidMode") or host.get("CapAdd"):
        raise ValueError("HaRP container privilege settings differ from the selected workload")
    mounts = {
        "/var/run/docker.sock": ("/var/run/docker.sock", True),
        "/certs": (_ROOT + "/certs", True),
        container.key_target: (_ROOT + "/shared-key", False),
    }
    env = {
        "HP_SHARED_KEY_FILE": container.key_target,
        "NC_INSTANCE_URL": url,
        "HP_TRUSTED_PROXY_IPS": proxy + "/32",
        "HP_DOCKER_ENGINE_PORTS": str(_ENGINE_PORT),
        "HP_EXAPP_BIND_MOUNTS_DISABLED": "true",
    }
    if custom_ca:
        mounts[container.ca_target] = (_ROOT + "/nextcloud-ca.pem", False)
        env["SSL_CERT_FILE"] = container.ca_target
    live_env = config.get("Env") or []
    if (any(item.partition("=")[0] == "HP_SHARED_KEY" for item in live_env)
            or any([item for item in live_env if item.startswith(name + "=")] != [f"{name}={value}"]
                   for name, value in env.items())):
        raise ValueError("HaRP container environment differs from the selected workload")
    live_mounts = info.get("Mounts") or []
    binds = {item["Destination"]: (item["Source"], item["RW"])
             for item in live_mounts if item.get("Type") == "bind"}
    if len(live_mounts) != len(mounts) or binds != mounts:
        raise ValueError("HaRP container mounts differ from the protected workload settings")
    result = run((*docker_guest.LOCAL_DOCKER, "exec", container_id, "curl", "--disable", "--noproxy", "*",
                  "--fail", "--silent", "--max-time", "8",
                  f"http://127.0.0.1:{_ENGINE_PORT}/_ping"), timeout=15, check=False)
    if result.returncode or result.stdout.strip() != "OK":
        raise ValueError("HaRP's local Docker engine tunnel did not answer its readiness probe")
    return {"container_id": container_id, "network_id": network_id, "image_id": info["Image"], "health": "healthy"}


def install_harp(run, container, *, address, nextcloud_address, nextcloud_url, callback_address,
                 bridge_subnet, shared_key, ca=None):
    """Create HaRP once on the selected guest with prepared local Docker and callback DNS.

    ``run`` is a checked root command runner over a trusted transport. Supply
    the listener, Nextcloud proxy and callback IPv4 addresses, HTTPS origin,
    and the non-overlapping IPv4 subnet selected for the dedicated bridge.
    The trusted key and optional verified public CA PEM go to private guest
    stdin. Keep the returned Docker IDs for ``verify_harp`` after Nextcloud's
    HTTPS service is live. Failures leave native resources for inspection; do
    not rerun an uncertain install.
    """
    address, proxy, callback = map(_unicast, (address, nextcloud_address, callback_address))
    _https_origin(nextcloud_url)
    if not isinstance(shared_key, str) or not _HEX.fullmatch(shared_key):
        raise ValueError("HaRP shared key must contain 64 lowercase hexadecimal characters")
    subnet = ipaddress.IPv4Network(bridge_subnet)
    if any(ipaddress.IPv4Address(endpoint) in subnet for endpoint in (address, proxy, callback)):
        raise ValueError("HaRP Docker subnet overlaps its listener, proxy or callback")
    if ca is not None and (not isinstance(ca, str) or not 0 < len(ca) <= 1024**2 or not ca.isascii()
                            or "\0" in ca or "PRIVATE KEY" in ca or "-----BEGIN CERTIFICATE-----" not in ca
                            or "-----END CERTIFICATE-----" not in ca):
        raise ValueError("HaRP callback trust input is not a bounded public certificate")
    pem = "" if ca is None else ca
    result = run(("/bin/sh", "-c", _WORKER.read_text(), _WORKER.name, container.reference,
                  container.name, container.network, address, proxy, nextcloud_url, callback,
                  str(subnet), container.key_target, container.ca_target, str(len(pem))),
                 input=shared_key + "\n" + pem, timeout=1200, check=False)
    if result.returncode:
        # The worker ends a native failure with a fixed, actionable message.
        reason = (result.stderr or "").rstrip().rpartition("\n")[2]
        if reason.startswith("HaRP: "):
            raise RuntimeError(reason.replace(shared_key, "[redacted]"))
        raise RuntimeError(f"HaRP installation failed (exit {result.returncode}); inspect the selected Docker guest")
    ids = result.stdout.split()
    if len(ids) != 2 or not all(_HEX.fullmatch(identity) for identity in ids):
        raise RuntimeError("Could not confirm the new HaRP Docker IDs; inspect the selected guest")
    container_id, network_id = ids
    return _ready(run, container, container_id=container_id, network_id=network_id, address=address,
                   proxy=proxy, url=nextcloud_url, custom_ca=ca is not None)


def verify_harp_https(run, container_id, *, nextcloud_url, callback_address, ca_target=None):
    """Verify TLS and the selected peer from the just-installed HaRP container."""
    _https_origin(nextcloud_url)
    peer = _unicast(callback_address)
    if not isinstance(container_id, str) or not _HEX.fullmatch(container_id):
        raise ValueError("HaRP callback requires the exact container ID")
    args = [*docker_guest.LOCAL_DOCKER, "exec", container_id, "curl", "--disable", "--noproxy", "*",
            "--proto", "=https", "--fail", "--silent", "--max-time", "12", "--max-filesize", "65536",
            "--write-out", r"\n%{remote_ip} %{response_code}\n"]
    if ca_target is not None:
        args.extend(("--cacert", ca_target))
    args.extend(("--", nextcloud_url + "status.php"))
    result = run(args, timeout=20, check=False)
    if result.returncode:
        raise ValueError(f"HaRP's strict HTTPS callback failed (exit {result.returncode}); "
                         "check connectivity and certificate trust from the HaRP guest")
    body, _, remote = result.stdout.rstrip().rpartition("\n")
    if remote != f"{peer} 200":
        raise ValueError(f"HaRP's strict HTTPS callback did not return HTTP 200 from {peer}")
    try:
        status = json.loads(body)
        if (status["installed"] is not True or status["maintenance"] is not False
                or status["needsDbUpgrade"] is not False):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise ValueError("HaRP's strict HTTPS callback did not return a ready Nextcloud status") from None
    return True


def verify_harp(run, container, *, created, address, nextcloud_address, nextcloud_url, callback_address,
                custom_ca=False):
    """Verify local readiness and authenticate the callback after Nextcloud starts."""
    if (not isinstance(created, dict)
            or not all(isinstance(created.get(key), str) and _HEX.fullmatch(created[key])
                       for key in ("container_id", "network_id"))):
        raise ValueError("HaRP verification requires the Docker IDs from this installation attempt")
    container_id, network_id = created["container_id"], created["network_id"]
    _verify_network(run, container.network, network_id)
    observed = _ready(run, container, container_id=container_id, network_id=network_id, address=_unicast(address),
                      proxy=_unicast(nextcloud_address), url=nextcloud_url, custom_ca=custom_ca)
    if observed["image_id"] != created.get("image_id"):
        raise ValueError("HaRP image differs from the one created during this attempt")
    return verify_harp_https(run, container_id, nextcloud_url=nextcloud_url,
                              callback_address=callback_address, ca_target=container.ca_target if custom_ca else None)
