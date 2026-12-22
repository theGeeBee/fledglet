"""Install and verify a fresh official ONLYOFFICE Docs Enterprise container."""

import base64
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import time
from urllib.parse import urlsplit

from .docker_guest import LOCAL_DOCKER
from .office_archive import load_arguments
from .office_config import public_base_url
from .paths import RESOURCES
from .private_files import require_ancestors, require_file


# Registry linux/amd64 manifest, package onlyoffice-documentserver-ee 10.0.5-55.
IMAGE = "docker.io/onlyoffice/documentserver-ee@sha256:1a2de73c7691aa0c3e4eacbc9e5ee7fcee8ea6a98c7a77e8e70c02bf4c35c3a3"
VERSION = "10.0.5"
BUILD = 55
_WORKER = RESOURCES / "vm/onlyoffice-enterprise.sh"
_CA = "/run/secrets/nextcloud-ca.pem"
_LICENCE_LIMIT = 1024**2


def read_licence(path):
    """Read an operator-owned, private vendor input before guest provisioning."""
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("Supply the absolute path to the private ONLYOFFICE Enterprise licence")
    try:
        require_ancestors(path.parent)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            require_file(os.fstat(stream.fileno()), _LICENCE_LIMIT, private=True)
            data = stream.read(_LICENCE_LIMIT + 1)
            validate_licence(data)
            return data
    except (OSError, ValueError):
        raise ValueError("Supply a nonempty private (0600) ONLYOFFICE Enterprise licence file") from None


def validate_licence(licence):
    if not isinstance(licence, bytes) or not 0 < len(licence) <= _LICENCE_LIMIT:
        raise ValueError("Supply the operator's nonempty ONLYOFFICE Enterprise licence (at most 1 MiB)")


def _address(value):
    ip = ipaddress.IPv4Address(value)
    if ip.packed[0] in (0, 127) or ip.packed[0] >= 224:
        raise ValueError("Select a usable ONLYOFFICE or Nextcloud IPv4 address")
    return str(ip)


def _callback(public_url, peer, direct):
    if not direct:
        return f"http://{peer}/", ""
    public = public_base_url(public_url)
    host = urlsplit(public).hostname
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if not re.fullmatch(rf"(?=.{{1,253}}$)(?:{label}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?", host):
        raise ValueError("Direct ONLYOFFICE callbacks require the selected Nextcloud DNS hostname")
    return public, host


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _check_jwt(secret):
    if not isinstance(secret, str) or not re.fullmatch(r"[a-f0-9]{64}", secret):
        raise ValueError("Invalid ONLYOFFICE shared JWT")


def _token(secret):
    _check_jwt(secret)

    def encode(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    payload = {"payload": {"c": "license"}, "operation": "command", "exp": int(time.time()) + 240}
    message = encode(b'{"alg":"HS256","typ":"JWT"}') + b"." + encode(json.dumps(payload).encode())
    return (message + b"." + encode(hmac.digest(secret.encode("ascii"), message, "sha256"))).decode("ascii")


# Run against the actual guest IPv4 bind without proxies or redirects. Keep
# the native response, which may contain the original licence, in this process.
_PROBE = """import http.client, json, sys, time
address, version, build = sys.argv[1:]
token = sys.stdin.read()
limit = 1048576

def request(method, path, headers=None, body=None):
    connection = http.client.HTTPConnection(address, 8081, timeout=5)
    try:
        connection.request(method, path, headers=headers or {}, body=body)
        response = connection.getresponse()
        return response.status, response.read(limit + 1)
    finally:
        connection.close()

deadline = time.monotonic() + 180
while time.monotonic() < deadline:
    try:
        if request("GET", "/healthcheck") == (200, b"true"):
            break
    except (OSError, http.client.HTTPException):
        pass
    time.sleep(2)
else:
    sys.exit(10)

def command(header):
    try:
        status, content = request("POST", "/command", header, b'{"c":"license"}')
        value = json.loads(content) if status == 200 and len(content) <= limit else None
        if isinstance(value, dict):
            return value
    except (ValueError, OSError, http.client.HTTPException):
        pass
    sys.exit(11)

headers = {"Content-Type": "application/json"}
denied = command(headers)
if type(denied.get("error")) is not int or denied["error"] != 6 or "server" in denied:
    sys.exit(12)
headers["AuthorizationJWT"] = "Bearer " + token
result = command(headers)
server = result.get("server")
if type(result.get("error")) is not int or result["error"] != 0 or not isinstance(server, dict):
    sys.exit(13)
if (type(server.get("packageType")) is not int or server["packageType"] != 1
        or server.get("buildVersion") != version or type(server.get("buildNumber")) is not int
        or server["buildNumber"] != int(build)):
    sys.exit(14)
if type(server.get("resultType")) is not int or server["resultType"] != 3:
    sys.exit(15)
"""

_PROBE_ERRORS = {
    10: "the selected private listener did not become healthy",
    11: "the native /command response was unavailable or malformed",
    12: "the native /command did not reject an unauthenticated licence request",
    13: "the native /command did not accept the authenticated licence request",
    14: "the running edition, version or build does not match the expected Enterprise release",
    15: "the vendor did not report an active Enterprise licence; check the selected entitlement",
}


def validate_build(version, build):
    if not isinstance(version, str) or not version or not version.isprintable() or version != version.strip():
        raise ValueError("Supply the expected ONLYOFFICE Enterprise version as a nonempty string")
    if type(build) is not int or build < 0:
        raise ValueError("Supply the expected ONLYOFFICE Enterprise build as a nonnegative integer")


def verify(run, *, address, jwt_secret, version=VERSION, build=BUILD):
    """Check health, JWT enforcement, installed build and vendor licence status."""
    validate_build(version, build)
    probe = run(("/usr/bin/python3", "-I", "-B", "-c", _PROBE, _address(address), version, str(build)),
                input=_token(jwt_secret), timeout=215, check=False)
    if probe.returncode:
        raise RuntimeError("ONLYOFFICE Enterprise verification failed: " +
                           _PROBE_ERRORS.get(probe.returncode, "could not run the private guest probe"))


def install(run, *, address, nextcloud_address, public_url, direct, jwt_secret, licence, ca=None,
            image=IMAGE, version=VERSION, build=BUILD, archive=None):
    """Start the selected Enterprise build and check its actual vendor activation."""
    validate_licence(licence)
    if archive is None and (not isinstance(image, str) or not re.fullmatch(
            r"(?:docker\.io/)?onlyoffice/documentserver-ee@sha256:[a-f0-9]{64}", image)):
        raise ValueError("Select an immutable docker.io/onlyoffice/documentserver-ee@sha256 digest")
    validate_build(version, build)
    address, peer = _address(address), _address(nextcloud_address)
    if address == peer:
        raise ValueError("ONLYOFFICE and Nextcloud need distinct IPv4 addresses")
    _, host = _callback(public_url, peer, direct)
    if ca is not None:
        if not host or not isinstance(ca, bytes) or b"PRIVATE KEY" in ca:
            raise ValueError("Supply only the public CA for the Nextcloud HTTPS callback")
        try:
            ssl.create_default_context(cadata=ca.decode("ascii"))
        except (ValueError, ssl.SSLError):
            raise ValueError("Invalid public CA for the Nextcloud HTTPS callback") from None
    # Validate the shared key before staging the native service.
    _check_jwt(jwt_secret)
    arguments = [image, address, peer, str(len(licence))]
    if host:
        arguments.append(host)
    data = f"{jwt_secret}\n{_b64(ca or b'')}\n{_b64(licence)}\n"
    local = load_arguments(run, image, archive)
    result = run(("/bin/sh", "-c", _WORKER.read_text(), _WORKER.name, *local, *arguments),
                 input=data, timeout=1200, check=False)
    if result.returncode:
        raise RuntimeError("ONLYOFFICE Enterprise guest setup failed; inspect Docker and "
                           "/var/lib/onlyoffice-enterprise on the selected VM")
    verify(run, address=address, jwt_secret=jwt_secret, version=version, build=build)


def verify_callback(run, *, nextcloud_address, public_url, direct, custom_ca=False):
    """After Nextcloud is ready, check the exact callback peer from the container."""
    peer = _address(nextcloud_address)
    url, host = _callback(public_url, peer, direct)
    if custom_ca and not host:
        raise ValueError("A public CA requires a Nextcloud HTTPS callback")
    options = ("--cacert", _CA) if custom_ca else ()
    result = run((*LOCAL_DOCKER, "container", "exec", "--user", "ds", "onlyoffice-enterprise",
                  "/usr/bin/curl", "--disable", "--silent", "--show-error", "--noproxy", "*",
                  "--max-filesize", "16384", "--max-time", "10",
                  "--write-out", "\n%{http_code} %{remote_ip}", *options, url + "status.php"),
                 timeout=20, check=False)
    if not result.returncode:
        body, _, observation = result.stdout.rpartition("\n")
        if observation == f"200 {peer}":
            try:
                status = json.loads(body)
            except ValueError:
                status = None
            if (isinstance(status, dict) and status.get("installed") is True
                    and status.get("maintenance") is False and status.get("needsDbUpgrade") is False):
                return
    raise RuntimeError("ONLYOFFICE Enterprise cannot reach the ready Nextcloud callback at the selected peer")
