"""Prepare and invoke the native ONLYOFFICE worker in a verified jail."""

import json
import os
from pathlib import Path
import re
import sys

from . import jail_staging, plugins
from .office import inspect_listeners, install_custom_fonts, selected_address, validate_jwt, validate_runtime
from .paths import PROJECT_ROOT
from .private_files import require_ancestors, require_directory, require_file
from .zfs_layout import jail_dataset


_PAYLOAD = "/root/fledglet"
_WORKER = ("/bin/sh", f"{_PAYLOAD}/resources/jails/onlyoffice.sh")
_FONT_POLICY = "resources/packages/fonts.txt"
_FONT_WARNING = "ONLYOFFICE: optional font package unavailable: "
_FILES = (
    "installer/office.py", "installer/office_config.py", _FONT_POLICY,
    "resources/jails/onlyoffice.sh", "resources/templates/onlyoffice/nginx.conf",
    "resources/templates/onlyoffice/supervisord.conf", "scripts/pkg-signed-refresh.sh",
)
_FONT_BYTES = 2 * 1024**3
_FONT_COUNT = 10000

_SOCKSTAT = ("/usr/bin/sockstat", "--libxo=json", "-46l", "-P", "tcp,udp", "-p", "8000,8081,8125,8126")
STORAGE = {"oo-runtime": "/var/db/onlyoffice", "oo-data": "/usr/local/www/onlyoffice/Data", "oo-logs": "/var/log"}


def volumes(jail, parent, mount_parent, *, prefix="", storage=None, native_mount=False):
    return tuple(
        jail_dataset(parent, mount_parent, prefix + leaf, leaf, storage or {}, native_mount=native_mount,
                     jail=jail, target=target, seed=leaf == "oo-logs")
        for leaf, target in STORAGE.items()
    )


def runtime_from_plan(plan, spec):
    choices = plan["onlyoffice"]
    return {
        "public_hostname": spec["public_hostname"], "public_url": spec["public_url"],
        "nextcloud_ip": spec["nextcloud_ip"], "onlyoffice_ip": spec["onlyoffice_ip"],
        "storage_url": spec["storage_url"], "tls_mode": spec["tls_mode"], "repository": "latest",
        "font_profile": choices["font_profile"], "additional_fonts": bool(choices["font_directory"]),
        "accept_microsoft_fonts": choices["accept_microsoft_fonts"],
    }

# Nextcloud already has PHP CLI. Use its standard streams without php.ini or a
# redirect-following HTTP client; there is no Python dependency in this jail.
_NEXTCLOUD_PROBE = r"""
$address = $argv[1];
$context = stream_context_create(["http" => ["timeout" => 3, "follow_location" => 0]]);
$stream = @fopen("http://$address:8081/healthcheck", "rb", false, $context);
if ($stream === false) { echo "false"; return; }
$headers = stream_get_meta_data($stream)["wrapper_data"];
$status = $headers[0] ?? "";
foreach ($headers as $header) {
    if (stripos($header, "Content-Length:") === 0 && !preg_match('/^Content-Length:\s*4\s*$/i', $header)) {
        fclose($stream);
        echo "false";
        return;
    }
}
$body = stream_get_contents($stream, 5);
$complete = feof($stream) && !stream_get_meta_data($stream)["timed_out"];
fclose($stream);
echo (preg_match('/^HTTP\/1\.[01] 200(?: |$)/', $status) && $body === "true" && $complete) ? "true" : "false";
"""


def _walk_error(error):
    raise error


def _check_font_tree(root):
    """Keep staged font reads inside one protected tree and within the byte limit."""
    require_ancestors(root)
    require_directory(root)
    count = size = 0
    for path, directories, files in os.walk(root, onerror=_walk_error):
        parent = Path(path)
        for name in directories:
            require_directory(parent / name)
        for name in files:
            info = (parent / name).lstat()
            require_file(info, _FONT_BYTES)
            count += 1
            size += info.st_size
            if count > _FONT_COUNT or size > _FONT_BYTES:
                raise ValueError("Additional fonts exceed the 2 GiB / 10,000-file staging limit")


def stage(root, runtime, *, fonts=None, plugin_selection="", ca_pem=None):
    """Stage public worker inputs on a caller-verified jail root with mounted storage."""
    runtime = validate_runtime(runtime)
    if "jwt_secret" in runtime:
        raise ValueError("ONLYOFFICE JWT credentials must be passed on stdin")
    if runtime.get("additional_fonts", False) != (fonts is not None):
        raise ValueError("Additional font input does not match the ONLYOFFICE runtime")
    if not isinstance(plugin_selection, str):
        raise ValueError("Invalid ONLYOFFICE plugin selection")
    if fonts is not None:
        fonts = Path(fonts)
        if not fonts.is_absolute():
            raise ValueError("Supply the custom font directory by absolute path")
        _check_font_tree(fonts)
    sources = list(_FILES)
    if plugin_selection:
        plugins.select(plugin_selection)
        sources.extend(("installer/plugins.py", "resources/plugins/onlyoffice.json"))
    files = {path: (PROJECT_ROOT / path).read_bytes() for path in sources}
    files["runtime.json"] = json.dumps(runtime, sort_keys=True).encode()
    files["package-settings"] = f"{runtime['repository']}\n".encode("ascii")
    if ca_pem is not None:
        if (not isinstance(ca_pem, bytes) or not 0 < len(ca_pem) <= 1024 * 1024
                or b"PRIVATE KEY" in ca_pem):
            raise ValueError("Supply the reviewed PEM trust anchor bytes")
        files["tls/ca.pem"] = ca_pem
    target = jail_staging.stage(root, files)
    if fonts is not None:
        install_custom_fonts(runtime, fonts, target / "fonts")
    if plugin_selection:
        plugins.prepare(plugin_selection, target / "plugin-artifacts")
    if runtime["tls_mode"] != "external":
        jail_staging.private_hostname(root, runtime["public_hostname"], runtime["nextcloud_ip"])
    # Publish the explicit choice only once preparation succeeds. An empty
    # selection is one empty line, not a missing or incomplete staged file.
    jail_staging.new_file(target / "plugin-selection", plugin_selection.encode("ascii") + b"\n")
    return target


def _installed_version(run):
    """Read the actual native Docs package after installation."""
    result = run(("/usr/bin/env", "-i", "LC_ALL=C", "/usr/local/sbin/pkg", "-C", "/dev/null",
                  "query", "%v", "onlyoffice-documentserver"), timeout=30)
    value = result.stdout
    if isinstance(value, bytes):
        value = value.decode("ascii")
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._+][A-Za-z0-9.+_,~:\-]{0,127}\n?", value):
        raise ValueError("Cannot confirm the installed ONLYOFFICE package version")
    return value.rstrip("\n")


def install(run, *, jwt_secret):
    """Run the worker with its staged selections and JWT-only stdin."""
    result = run(_WORKER, input=json.dumps({"jwt_secret": validate_jwt(jwt_secret)}), timeout=3600)
    lines = (result.stderr or "").split("\n")
    if any(line.startswith(_FONT_WARNING) for line in lines):
        public = {_FONT_WARNING + match[1] for line in (PROJECT_ROOT / _FONT_POLICY).read_text().splitlines()
                  if (match := re.fullmatch(r"optional\s+([A-Za-z0-9][A-Za-z0-9_.+-]*)", line.strip()))}
        for line in lines:
            if line in public:
                print(line, file=sys.stderr)


def verify(run_office, run_nextcloud, *, address):
    """Confirm intended application binds and required Nextcloud-to-Docs health."""
    address = selected_address(address)
    observed = run_nextcloud(("/usr/bin/mdo", "-u", "www", "/usr/local/bin/php", "-n", "-r",
                              _NEXTCLOUD_PROBE, str(address)), timeout=15)
    if observed.stdout not in ("true", "false"):
        raise ValueError("Cannot read the ONLYOFFICE connectivity check from Nextcloud") from None
    if observed.stdout == "false":
        raise ValueError(f"Nextcloud could not confirm the ONLYOFFICE health response at {address}:8081")
    inspect_listeners(run_office(_SOCKSTAT, timeout=15).stdout, address)
    return {"package_version": _installed_version(run_office)}
