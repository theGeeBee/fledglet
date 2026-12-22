"""Nextcloud operations that do not depend on how the jail was provisioned."""

from contextlib import contextmanager
import json

from .native_run import PrivateCommandError


WORKER = ("/bin/sh", "/root/fledglet/resources/jails/nextcloud.sh")
OCC = ("/usr/bin/mdo", "-u", "www", "/usr/local/bin/php", "/usr/local/www/nextcloud/occ")
INSTALLED_CA = "/usr/local/share/certs/fledglet/ca.pem"

_HTTPS = (
    '$tls = ["verify_peer" => true, "verify_peer_name" => true];'
    'if ($argv[2] !== "") { $tls["cafile"] = $argv[2]; }'
    '$context = stream_context_create(["http" => ["timeout" => 10, "follow_location" => 0],'
    '"ssl" => $tls]);'
    '$result = file_get_contents($argv[1], false, $context, 0, 16384);'
    'if ($result === false) { exit(1); } echo $result;'
)
_DAV = """\
import base64, http.client, json, re, ssl, sys
from urllib.parse import quote, unquote, urlsplit
from xml.etree import ElementTree as ET

class NoDoctype(ET.TreeBuilder):
    def doctype(self, name, pubid, system):
        raise ValueError('DAV does not allow a document type declaration')

def expected_href(href, url, path):
    peer = urlsplit(href)
    if peer.netloc or peer.scheme:
        peer_port = 443 if peer.port is None else peer.port
        url_port = 443 if url.port is None else url.port
        if (peer.scheme != 'https' or peer.username is not None
                or peer.hostname != url.hostname or peer_port != url_port):
            return False
    segments = [unquote(part) for part in peer.path.removesuffix('/').split('/')]
    expected = [unquote(part) for part in path.removesuffix('/').split('/')]
    return '?' not in href and '#' not in href and segments == expected

def is_account_collection(body, url, path):
    root = ET.fromstring(body, parser=ET.XMLParser(target=NoDoctype()))
    if root.tag != '{DAV:}multistatus':
        return False
    for item in root.findall('{DAV:}response'):
        hrefs = item.findall('{DAV:}href')
        if (len(hrefs) != 1 or not hrefs[0].text or item.find('{DAV:}status') is not None
                or not expected_href(hrefs[0].text, url, path)):
            continue
        for propstat in item.findall('{DAV:}propstat'):
            status = propstat.findtext('{DAV:}status', '')
            if (re.fullmatch(r'HTTP/[0-9]+\\.[0-9]+ 2[0-9]{2}(?: .*)?', status)
                    and propstat.find('{DAV:}prop/{DAV:}resourcetype/{DAV:}collection') is not None):
                return True
    return False

url = urlsplit(sys.argv[1])
credentials = json.load(sys.stdin)
authorization = base64.b64encode(
    (credentials['username'] + ':' + credentials['password']).encode()
).decode('ascii')
path = '/remote.php/dav/files/' + quote(credentials['username'], safe='') + '/'
query = b'<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>'
limit = 65536
context = ssl.create_default_context(cafile=sys.argv[2] or None)
connection = http.client.HTTPSConnection(url.hostname, url.port, timeout=15, context=context)
try:
    connection.request('PROPFIND', path, body=query, headers={
        'Authorization': 'Basic ' + authorization, 'Depth': '0', 'Content-Type': 'application/xml',
    })
    response = connection.getresponse()
    if response.status != 207:
        raise SystemExit(1)
    body = response.read(limit + 1)
    if len(body) > limit or not is_account_collection(body, url, path):
        raise SystemExit(1)
except (ET.ParseError, ValueError):
    raise SystemExit(1) from None
finally:
    connection.close()
"""


class WorkerFailure(ValueError):
    """A fixed worker stage, exit status and guidance without worker output."""


@contextmanager
def worker_failure(phase, guidance):
    """Report only a local phase label, command status and fixed private guidance."""
    try:
        yield
    except PrivateCommandError as error:
        raise WorkerFailure(f"{phase}: {error}. {guidance}") from None


def install_base(run, phase, *, db_password, admin_password):
    """Run first initialization only in a freshly provisioned, empty jail."""
    database = json.dumps({"db_password": db_password})
    credentials = json.dumps({"db_password": db_password, "admin_password": admin_password})
    phase("nextcloud-prepare", lambda: run((*WORKER, "prepare"), timeout=3600))
    phase("nextcloud-database", lambda: run((*WORKER, "database"), input=database, timeout=300))
    phase("nextcloud-install", lambda: run((*WORKER, "install"), input=credentials, timeout=300))
    phase("nextcloud-apps", lambda: run((*WORKER, "apps"), timeout=1800))


def https_json(run, url, ca_file):
    return json.loads(run(("/usr/local/bin/php", "-r", _HTTPS, url, ca_file), timeout=20).stdout)


def _installed(status):
    return (isinstance(status, dict) and status.get("installed") is True
            and status.get("maintenance") is False and status.get("needsDbUpgrade") is False)


def verify(run, *, apps, url, ca_file=""):
    """Confirm the installed Nextcloud, selected apps, Push and HTTPS endpoint."""
    with worker_failure("Nextcloud status after restart", "Inspect Nextcloud using OCC in the retained jail."):
        result = run((*OCC, "status", "--output=json"), timeout=30)
    try:
        exposed = json.loads(result.stdout)
    except (json.JSONDecodeError, TypeError):
        raise ValueError("Nextcloud did not return valid status after native restart") from None
    if not _installed(exposed):
        raise ValueError("Nextcloud is not ready after native restart")
    with worker_failure("Nextcloud app inventory", "Inspect Nextcloud using OCC in the retained jail."):
        result = run((*OCC, "app:list", "--output=json"), timeout=30)
    try:
        enabled = json.loads(result.stdout)["enabled"]
    except (json.JSONDecodeError, KeyError, TypeError):
        raise ValueError("Nextcloud did not report enabled applications") from None
    if not isinstance(enabled, dict) or not {"notify_push"}.union(apps) <= enabled.keys():
        raise ValueError("A selected Nextcloud app or Client Push is not enabled")
    for service in ("cloud_notify_push", "cron"):
        with worker_failure(f"Nextcloud service {service} after restart", "Check service status in the retained jail."):
            run(("/usr/sbin/service", service, "onestatus"), timeout=15)
    try:
        with worker_failure("Nextcloud HTTPS readiness", "Check DNS, TLS trust and access through the configured HTTPS path."):
            status = https_json(run, url + "status.php", ca_file)
    except (json.JSONDecodeError, TypeError):
        raise ValueError("Nextcloud HTTPS readiness failed on the private backend or configured proxy callback") from None
    if not _installed(status):
        raise ValueError("The Nextcloud HTTPS backend or proxy callback is not ready")
    return exposed


def verify_dav(run, *, url, ca_file, admin_username, admin_password):
    """Prove that the reviewed HTTPS endpoint reaches our newly created account."""
    with worker_failure("Authenticated Nextcloud WebDAV verification",
                        "Check HTTPS trust and that any proxy forwards PROPFIND and Authorization to Nextcloud."):
        run(("/usr/local/bin/python3", "-I", "-B", "-c", _DAV, url, ca_file),
            input=json.dumps({"username": admin_username, "password": admin_password}), timeout=30)


def verify_push_listener(run):
    """The native rc supervisor can start before its Push child binds."""
    run(("/bin/sh", "-ec", """
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if /usr/local/bin/php -r '
        $socket = @stream_socket_client("tcp://127.0.0.1:7867", $errno, $error, 1);
        if ($socket === false) { exit(1); }
        fclose($socket);
    ' < /dev/null; then exit 0; fi
    sleep 1
done
exit 1
"""), timeout=25)
