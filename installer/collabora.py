"""Install Collabora Online in a prepared Alpine Docker VM."""

import base64
import ipaddress
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from .office_archive import load_arguments
from .office_config import public_base_url
from .office_vm import collabora_configuration, direct_callback_hostname, public_proof_sha256, read_collabora_discovery
from .paths import RESOURCES
from .private_files import require_ancestors, require_file


# Docker Hub release 26.04.6.2.1, Linux amd64 manifest (CODE 26.04.6.2).
IMAGE = "docker.io/collabora/code@sha256:c9ef38c5661befded0433bfecb60adc6fb727ebc3a6922e386d1402edc9c6b93"
# Vendor registry release 26.04.6.4.1, Linux amd64 (Collabora Online 26.04.6.4).
COMMERCIAL_REPOSITORY = "registry.gitlab.collabora.com/collabora-online/docker"
COMMERCIAL_IMAGE = COMMERCIAL_REPOSITORY + "@sha256:2dba7f70aa7f5801f1d6bdd136c1207067e02af8231fba078c7e9a7fea19923f"
_WORKER = RESOURCES / "vm/collabora.sh"
_SUPPORT_KEY_LIMIT = 4096


def validate_support_key(value):
    if isinstance(value, bytes) and value.isascii():
        value = value.decode("ascii")
    if (not isinstance(value, str) or not 0 < len(value) <= _SUPPORT_KEY_LIMIT
            or not re.fullmatch(r"[ -~]+", value) or value != value.strip()):
        raise ValueError("Supply the nonempty, single-line commercial Collabora support key")
    return value


def read_support_key(path):
    """Read an operator-owned support-key file without staging a copy."""
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("Supply the absolute path to the private Collabora support-key file")
    limit = _SUPPORT_KEY_LIMIT + 2
    try:
        require_ancestors(path.parent)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            require_file(info, limit)
            if info.st_mode & 0o077:
                raise ValueError
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError
        return validate_support_key(data.removesuffix(b"\r\n") if data.endswith(b"\r\n") else data.removesuffix(b"\n"))
    except (OSError, ValueError):
        raise ValueError("Supply an owner-only Collabora support-key file containing one nonempty line") from None


def install(run, *, address, nextcloud_address, public_url, direct, ca=None, image=IMAGE, support_key=None,
            archive=None):
    """Return local readiness after native proof and, for commercial, activation."""
    commercial = image.partition("@" if archive is None else ":")[0] == COMMERCIAL_REPOSITORY
    if commercial:
        support_key = validate_support_key(support_key)
    elif support_key is not None:
        raise ValueError("A support key requires the supported commercial Collabora image")
    address, peer = map(ipaddress.IPv4Address, (address, nextcloud_address))
    if address == peer or any(ip.packed[0] in (0, 127) or ip.packed[0] >= 224 for ip in (address, peer)):
        raise ValueError("Select distinct unicast Collabora and Nextcloud IPv4 addresses")
    public = public_base_url(public_url)
    hostname = direct_callback_hostname(urlsplit(public).hostname) if direct else None
    callback = public if direct else f"http://{peer}/"
    if ca is not None and (not isinstance(ca, bytes) or len(ca) > 1024**2
                           or b"-----BEGIN CERTIFICATE-----" not in ca or b"PRIVATE KEY" in ca):
        raise ValueError("Supply only the verified public Nextcloud CA certificate")
    prefix = ("/bin/sh", "-c", _WORKER.read_text(), _WORKER.name)
    local = load_arguments(run, image, archive)

    def worker(phase, *args, timeout, data=None):
        command = (*prefix, *local, phase, image, *args)
        if commercial and phase == "install":
            try:
                result = run(command, input=data, timeout=timeout, check=False)
            except Exception:
                raise RuntimeError("The private commercial Collabora install command could not complete") from None
            if result.returncode == 65:
                raise RuntimeError("Commercial Collabora did not confirm a valid, unexpired support key")
            if result.returncode:
                raise RuntimeError(f"Commercial Collabora installation failed on the guest (exit {result.returncode})")
            return result.stdout
        result = run(command, input=data, timeout=timeout, check=False)
        if result.returncode:
            raise RuntimeError(f"Collabora {phase} failed (exit {result.returncode}):\n{result.stderr[-2048:].strip()}")
        return result.stdout

    original = worker("defaults", timeout=960)
    xml = collabora_configuration(original, public_url=public, callback_url=callback,
                                  nextcloud_address=str(peer), direct_callback=direct, custom_ca=ca is not None,
                                  support_key=support_key)
    args = [str(address), str(len(xml.encode("utf-8")))]
    if hostname:
        args += [hostname, str(peer)]
    ca_line = base64.b64encode(ca or b"").decode("ascii")
    proof = worker("install", *args, data=f"{ca_line}\n{xml}", timeout=135 if commercial else 90)
    ready = read_collabora_discovery(run, address=str(address), public_url=public,
                                     expected_public_key_sha256=public_proof_sha256(proof), commercial=commercial)
    if commercial:
        ready["activation_verified"] = True
    return ready
