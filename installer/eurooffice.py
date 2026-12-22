"""Pass scoped Euro-Office inputs to its native guest worker."""

import ipaddress
from urllib.parse import urlsplit

from .office_archive import load_arguments
from .office_config import public_base_url
from .paths import RESOURCES


IMAGE = "ghcr.io/euro-office/documentserver@sha256:532e89eda4c69c6eb72b6645102a4b7c7858686661c63e4741a4232d9349bc7b"
# Nextcloud Office production v9.3.8, linux/amd64 manifest.
PRODUCTION_IMAGE = (
    "ghcr.io/nextcloud-releases/office-documentserver"
    "@sha256:b2c87b103afd4111f2719105359fd97538a6054ec443dbd7bf0b7e0d6e33876c"
)
_WORKER = RESOURCES / "vm/euro-office.sh"


def install(run, *, address, nextcloud_address, public_url, direct, jwt_secret, ca=None, image=IMAGE, archive=None):
    """Run on a prepared Docker VM; the JWT and optional CA arrive on stdin."""
    args = [image, str(ipaddress.IPv4Address(address))]
    if direct:
        args += [urlsplit(public_base_url(public_url)).hostname, str(ipaddress.IPv4Address(nextcloud_address))]
    data = jwt_secret + "\n" + (ca.decode("ascii") if ca else "")
    local = load_arguments(run, image, archive)
    run(("/bin/sh", "-c", _WORKER.read_text(), _WORKER.name, *local, *args), input=data, timeout=1200)
