"""Optional application integrations over a caller-verified native jail runner."""

import ipaddress
import json
import re

from .office_config import public_base_url


_TALK_CALLBACK = """import http.client, json, ssl, sys
from urllib.parse import urlsplit
url, target_ip = sys.argv[1:]
uri = urlsplit(url)
connection = http.client.HTTPSConnection(uri.hostname, uri.port, timeout=10,
                                         context=ssl.create_default_context())
try:
    connection.connect()
    if target_ip and connection.sock.getpeername()[0] != target_ip:
        raise ValueError("Talk did not reach the selected Nextcloud jail")
    connection.request("GET", "/status.php")
    reply = connection.getresponse()
    raw = reply.read(16385)
    if reply.status != 200 or len(raw) > 16384:
        raise ValueError("Unexpected Nextcloud callback response")
    value = json.loads(raw)
    if (not isinstance(value, dict) or value.get("installed") is not True
            or value.get("maintenance") is not False or value.get("needsDbUpgrade") is not False):
        raise ValueError("Nextcloud is not ready over the selected Talk callback")
finally:
    connection.close()
"""


def verify_talk_callback(run, *, public_url, callback_address=""):
    """Confirm verified HTTPS and Nextcloud status from the Talk jail."""
    run(("/usr/local/bin/python3", "-I", "-B", "-c", _TALK_CALLBACK, public_base_url(public_url),
         callback_address), timeout=20)


def configure_ssh(run, *, username, shell, admin, public_key):
    """Pass the selected SSH account and public key to the staged jail worker."""
    expected = {"username": username, "shell": shell, "admin": admin}
    result = run(("/bin/sh", "/root/fledglet/resources/jails/ssh.sh"),
                 input=json.dumps(expected | {"public_key": public_key}), timeout=180)
    try:
        observed = json.loads(result.stdout)
    except (TypeError, ValueError):
        observed = None
    if (not isinstance(observed, dict) or observed != expected
            or type(observed["admin"]) is not bool):
        raise RuntimeError("Jail SSH worker did not confirm the selected account policy")


def appapi(run, *, address, network, frp_address, shared_key, register=False):
    """Register or verify a prepared HaRP connection; the shared key travels only on stdin."""
    if not isinstance(shared_key, str) or not re.fullmatch(r"[a-f0-9]{64}", shared_key):
        raise ValueError("HaRP shared key must contain 64 lowercase hexadecimal characters")
    phase = "harp-register" if register else "harp-verify"
    payload = {"ip": str(ipaddress.IPv4Address(address)), "net": network, "frp": frp_address,
               "harp_shared_key": shared_key}
    run(("/bin/sh", "-ec",
         "exec /usr/bin/limits -B -c 0 /usr/bin/mdo -u www /usr/local/bin/php "
         "-d log_errors=0 -d error_log=/dev/null -d display_errors=0 -d zend.exception_ignore_args=1 "
         f"/usr/local/libexec/cloud-nextcloud-bootstrap.php {phase} 3< /root/fledglet/settings.json"),
         input=json.dumps(payload), timeout=90)


def verify_harp(run, *, address, network, frp_address, shared_key):
    """Observe AppAPI and the live frontend after native restart."""
    appapi(run, address=address, network=network, frp_address=frp_address, shared_key=shared_key)
    run(("/usr/local/bin/php", "-d", "display_errors=0", "-d", "log_errors=0",
         "/usr/local/libexec/cloud-nextcloud-bootstrap.php", "harp-frontend-check"), input="", timeout=15)
