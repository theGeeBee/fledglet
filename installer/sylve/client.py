"""Data-only access to the local Sylve CLI and administrator HTTPS API."""

import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
from urllib.parse import urlsplit
from uuid import UUID


_CLI_PATH = "/usr/local/sbin:/usr/local/bin"
_NATIVE_PATH = "/sbin:/bin:/usr/sbin:/usr/bin:" + _CLI_PATH
_CONFIG = "/usr/local/etc/sylve/config.json"
_NO_DAEMON = b"Error: sylve daemon is not running; start it first with 'sylve'"


class SylveError(RuntimeError):
    """A native Sylve operation or observation did not establish success."""


class SylveStopped(SylveError):
    """The CLI reported a missing or refusing local console socket."""


def find_cli() -> str | None:
    """Find the native executable without consulting the inherited root PATH."""
    return shutil.which("sylve", path=_CLI_PATH)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError


def _read_json(raw: bytes, source: str):
    try:
        return json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        pass
    raise SylveError(f"Sylve {source} returned invalid JSON.")


def command(binary: str, *args: str, timeout: float = 30, config: str = _CONFIG):
    """Run one CLI JSON command. Arguments and config path must not contain secrets."""
    if not os.path.isabs(binary) or not os.path.isabs(config):
        raise SylveError("Sylve executable and configuration paths must be absolute.")
    if not args or not args[0] or args[0].startswith("-"):
        raise SylveError("Specify a Sylve CLI subcommand.")

    try:
        result = subprocess.run(
            [binary, "--config", config, *args, "--json"],
            cwd="/", env={"PATH": _NATIVE_PATH}, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        raise SylveError("Sylve CLI timed out; inspect native state before retrying.") from None
    except (OSError, ValueError):
        raise SylveError("Could not run the Sylve CLI.") from None

    if result.returncode:
        if result.stderr.strip() == _NO_DAEMON:
            raise SylveStopped("Sylve's local console is unavailable; check the Sylve service.")
        raise SylveError(
            f"Sylve CLI rejected or failed to confirm the operation (exit {result.returncode})."
        )
    data = _read_json(result.stdout, "CLI")
    if not isinstance(data, (dict, list)) or (isinstance(data, dict) and data.get("error")):
        raise SylveError("Sylve CLI returned an unexpected result.")
    return data


def _check_records(records, kind: str, identity: str, *names: str) -> None:
    if not isinstance(records, list):
        raise SylveError(f"Sylve {kind} inventory is not a list.")
    seen = set()
    for row in records:
        identifier = row.get(identity) if isinstance(row, dict) else None
        if (type(identifier) is not int or identifier <= 0 or identifier in seen
                or any(not isinstance(row.get(name), str) or not row[name].strip() for name in names)):
            raise SylveError(f"Sylve {kind} inventory contains an invalid or repeated identity.")
        seen.add(identifier)


def selected_switch(binary, name):
    """Resolve the one selected native switch and its bridge, without changing either."""
    rows = command(binary, "switches", "list")
    if not isinstance(rows, dict) or any(not isinstance(rows.get(kind), list) for kind in ("standard", "manual")):
        raise SylveError("Sylve did not return its switch inventory.")
    matches = [
        (kind, row) for kind in ("standard", "manual") for row in rows[kind]
        if isinstance(row, dict) and row.get("name") == name
    ]
    if len(matches) != 1:
        raise SylveError(f"Sylve did not identify one switch named {name!r}.")
    kind, row = matches[0]
    identifier = row.get("id")
    if type(identifier) is not int or identifier <= 0:
        raise SylveError(f"Sylve did not identify one switch named {name!r}.")
    bridge = row.get("bridgeName" if kind == "standard" else "bridge")
    if not isinstance(bridge, str) or not re.fullmatch(r"[^-\s\x00-\x1f\x7f][^\s\x00-\x1f\x7f]*", bridge):
        raise SylveError("The selected Sylve switch did not identify a usable bridge.")
    return (kind, identifier), bridge


def require_local_node(runner, node_id):
    """Bind the HTTPS login to the host on which the CLI and native probes run."""
    host_id = runner.output("/sbin/sysctl", "-n", "kern.hostuuid")
    try:
        host_uuid = UUID(host_id)
        matches = host_uuid.int != 0 and host_uuid == UUID(node_id)
    except (AttributeError, TypeError, ValueError):
        matches = False
    if not matches:
        raise SylveError("The Sylve HTTPS session does not identify this FreeBSD host.")


class _PinnedAddressHTTPSConnection(http.client.HTTPSConnection):
    """Keep the original TLS name; do not resolve a second transport peer."""

    def __init__(self, host, port, *, address, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._address = address

    def connect(self):
        raw = socket.create_connection((self._address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class SylveSession:
    """Use the administrator-confirmed local node origin and keep its token in memory.

    Supply the configured HTTPS host (matching the certificate) and explicit port.
    A supplied CA is the only trust source for that session; otherwise use
    system trust. The caller must revoke in a finally block after authentication.
    """

    def __init__(self, endpoint: str, *, cafile: str | None = None, cadata: str | None = None, timeout: float = 20,
                 local_addresses=None):
        try:
            origin = urlsplit(endpoint)
            host, port = origin.hostname, origin.port
        except ValueError:
            raise SylveError("Supply the Sylve HTTPS origin as https://host:port.") from None
        if (origin.scheme != "https" or not host or not port or origin.username is not None
                or origin.path not in ("", "/") or any(c in endpoint for c in "?#")
                or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in endpoint)):
            raise SylveError("Supply the Sylve HTTPS origin as https://host:port.")

        # Unlike create_default_context(), this does not enable SSLKEYLOGFILE.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        try:
            if cafile is None and cadata is None:
                context.load_default_certs()
            else:
                context.load_verify_locations(**({"cadata": cadata} if cadata is not None else {"cafile": cafile}))
                context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        except (OSError, ValueError):
            raise SylveError("Could not load the Sylve HTTPS trust anchors.") from None

        self._host = host
        self._port = port
        self._context = context
        self._timeout = timeout
        self._token: str | None = None
        self._address = None
        if local_addresses is not None:
            try:
                peers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
            except OSError:
                raise SylveError("Cannot resolve the selected local Sylve HTTPS origin.") from None
            self._address = next((peer[4][0] for peer in peers if peer[4][0] in local_addresses), None)
            if self._address is None:
                raise SylveError("The Sylve HTTPS origin does not resolve to an address assigned to this host.")

    def _request(self, method, route, payload, expected_status):
        if not route.startswith("/") or route.startswith("//") or "#" in route:
            raise SylveError("Supply a Sylve API route relative to /api.")
        if not 200 <= expected_status < 300:
            raise SylveError("Expected Sylve HTTP status must indicate success.")
        headers = {"Accept": "application/json"}
        if self._token is not None:
            headers["Authorization"] = "Bearer " + self._token
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            try:
                body = json.dumps(payload, allow_nan=False).encode("ascii")
            except (TypeError, ValueError, RecursionError):
                raise SylveError("Could not encode the Sylve API request.") from None

        options = {"timeout": self._timeout, "context": self._context}
        if self._address is None:
            conn = http.client.HTTPSConnection(self._host, self._port, **options)
        else:
            conn = _PinnedAddressHTTPSConnection(self._host, self._port, address=self._address, **options)
        try:
            conn.request(method, "/api" + route, body=body, headers=headers)
            response = conn.getresponse()
            if response.status != expected_status:
                raise SylveError(f"Sylve HTTPS API returned HTTP {response.status}.")
            raw = response.read()
        except ssl.SSLCertVerificationError:
            raise SylveError("Sylve HTTPS certificate or hostname verification failed.") from None
        except (OSError, http.client.HTTPException, ValueError):
            raise SylveError("Sylve HTTPS request did not complete; inspect native state before retrying.") from None
        finally:
            conn.close()

        reply = _read_json(raw, "HTTPS API")
        if (not isinstance(reply, dict) or reply.get("status") != "success"
                or reply.get("error") not in ("", None) or "data" not in reply):
            raise SylveError("Sylve HTTPS API did not return the expected success envelope.")
        return reply["data"]

    def request(self, method: str, route: str, payload=None, *, expected_status: int = 200):
        """Return response data, not proof of an asynchronous operation's completion."""
        if self._token is None:
            raise SylveError("No authenticated Sylve API session.")
        return self._request(method, route, payload, expected_status)

    def authenticate(self, username: str, password: str) -> dict:
        """Open a local login and return node information, never the token."""
        if self._token is not None:
            raise SylveError("A Sylve API session is already active.")
        data = self._request(
            "POST", "/auth/login",
            {"username": username, "password": password, "authType": "sylve", "remember": False},
            200,
        )
        token = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token or not all("!" <= c <= "~" for c in token):
            raise SylveError("Sylve login did not return a usable session token.")
        self._token = token
        return {key: data.get(key) for key in ("nodeId", "basicSettings")}

    def revoke(self) -> None:
        """Request native logout once and discard the in-memory token even on failure."""
        if self._token is not None:
            try:
                self._request("POST", "/auth/logout", None, 200)
            finally:
                self._token = None
