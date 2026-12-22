"""Pure configuration rendering for the private native ONLYOFFICE VNET jail.

Importing this module does not provision anything. The ``prepare`` CLI reads
public runtime.json, package files, and a JWT-only JSON object on stdin. It
writes a new private staging directory, removed on error.
Native installation and initial service startup belong to resources/jails/onlyoffice.sh.
"""

import argparse
from collections.abc import Mapping
import configparser
import grp
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import stat
import struct
import sys
from urllib.parse import urlsplit

if __package__:
    from . import office_config
else:
    # Direct-path execution is supported from any cwd, including a jail payload.
    # Python already puts the script directory on sys.path for this invocation.
    import office_config


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "resources/templates/onlyoffice"
PACKAGE_ETC = Path("/usr/local/etc/onlyoffice/documentserver")
CA_DESTINATION = str(PACKAGE_ETC / "nextcloud-ca.pem")
NGINX_PORT = 8081
DOCSERVICE_PORT = 8000
BACKEND_PORTS = {DOCSERVICE_PORT: "tcp", 8125: "udp", 8126: "tcp"}
RUNTIME_STRINGS = (
    "public_hostname", "public_url", "storage_url", "nextcloud_ip", "onlyoffice_ip",
    "repository", "tls_mode", "font_profile",
)
RUNTIME_KEYS = (*RUNTIME_STRINGS, "additional_fonts", "accept_microsoft_fonts")
REQUIRED_FONT_FAMILIES = (
    "DejaVu Sans", "Liberation Sans", "Arimo", "Caladea", "Carlito", "FreeSans",
    "Noto Sans", "Noto Serif", "Noto Sans Mono",
)
FONT_DESTINATION = Path("/usr/local/share/fonts/cloud-custom")
GENERATED_FONTS = tuple(Path("/usr/local/www/onlyoffice/documentserver") / name for name in (
    "sdkjs/common/AllFonts.js", "server/FileConverter/bin/AllFonts.js",
    "server/FileConverter/bin/font_selection.bin"))


def selected_address(value):
    """Validate a selected jail endpoint without inferring routing or subnet policy."""
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise ValueError("Jail addresses must be usable unicast IPv4 addresses") from None
    if address.is_loopback or address.is_multicast or address.is_reserved or address.packed[0] == 0:
        raise ValueError("Jail addresses must be usable unicast IPv4 addresses")
    return address


def validate_runtime(config):
    """Validate public office settings, optionally retaining an in-memory JWT.

    Host callers may pass their larger in-memory configuration. The file loader
    is stricter: no credential (including JWT) is permitted in runtime.json.
    """
    if not isinstance(config, Mapping):
        raise ValueError("The runtime must be a JSON object")
    config = dict(config)
    config.setdefault("public_url", f'https://{config.get("public_hostname", "")}/')
    config.setdefault("storage_url", (f'http://{config.get("nextcloud_ip", "")}/'
                                     if config.get("tls_mode") == "external"
                                     else f'https://{config.get("public_hostname", "")}/'))
    config.setdefault("font_profile", "comprehensive")
    config.setdefault("additional_fonts", False)
    config.setdefault("accept_microsoft_fonts", False)
    if any(not isinstance(config.get(key), str) for key in RUNTIME_STRINGS):
        raise ValueError("The runtime is missing a required office string field")
    result = {key: config[key] for key in RUNTIME_KEYS}
    hostname = result["public_hostname"]
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    if (len(hostname) > 253 or not re.fullmatch(rf"{label}(?:\.{label})+", hostname)
            or re.fullmatch(r"[0-9.]+", hostname)):
        raise ValueError("public_hostname must be a DNS hostname without a port")
    for key in ("nextcloud_ip", "onlyoffice_ip"):
        selected_address(result[key])
    if result["nextcloud_ip"] == result["onlyoffice_ip"]:
        raise ValueError("Nextcloud and ONLYOFFICE require distinct jail addresses")
    if "jwt_secret" in config:
        result["jwt_secret"] = validate_jwt(config["jwt_secret"])
    if result["repository"] not in ("latest", "quarterly"):
        raise ValueError("repository must be latest or quarterly")
    if result["tls_mode"] not in ("acme", "provided", "external"):
        raise ValueError("tls_mode must be acme, provided or external")
    public_url = office_config.public_base_url(result["public_url"])
    if urlsplit(public_url).hostname.lower() != hostname.lower():
        raise ValueError("The public URL must use public_hostname")
    result["public_url"] = public_url
    # External TLS terminates at the edge, while callbacks use the private HTTP
    # Nextcloud backend. Public scheme/authority never come from that backend.
    storage_url = result["storage_url"]
    if result["tls_mode"] == "external":
        if storage_url != f'http://{result["nextcloud_ip"]}/':
            raise ValueError("External TLS storage_url must use the private HTTP Nextcloud backend")
    else:
        storage_url = office_config.public_base_url(storage_url)
        if urlsplit(storage_url).hostname.lower() != hostname.lower():
            raise ValueError("Direct TLS storage_url must use the public HTTPS hostname")
        result["storage_url"] = storage_url
    if result["font_profile"] not in ("standard", "comprehensive"):
        raise ValueError("font_profile must be standard or comprehensive")
    if type(result["additional_fonts"]) is not bool:
        raise ValueError("additional_fonts must explicitly indicate whether fonts were staged")
    if type(result["accept_microsoft_fonts"]) is not bool:
        raise ValueError("Microsoft font license consent must be an explicit boolean")
    return result


def validate_jwt(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", value):
        raise ValueError("jwt_secret must contain 64 hexadecimal characters")
    return value


def read_credentials(stream):
    """Consume only the office credential; reject bundles, extra data and keys."""
    text = stream.read(4097)
    if len(text) > 4096:
        raise ValueError("Credential input is too large")
    value = strict_json(text)
    if not isinstance(value, dict) or set(value) != {"jwt_secret"}:
        raise ValueError("Expected a JWT-only JSON object on stdin")
    return {"jwt_secret": validate_jwt(value["jwt_secret"])}


def strict_json(text):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON member")
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=unique_pairs)


def inspect_listeners(output, address):
    """Verify the application's own binds, not firewall reachability."""
    try:
        rows = strict_json(output)["sockstat"].get("socket", [])
        sockets = [(row["proto"].strip(), int(row["local"]["port"]), row["local"]["address"])
                   for row in rows]
        if any(not isinstance(host, str) for _, _, host in sockets):
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ValueError("Cannot read the native ONLYOFFICE listener inventory") from None

    frontend = {host if proto in ("tcp4", "toe4") else None
                for proto, port, host in sockets
                if port == NGINX_PORT and proto.startswith(("tcp", "toe"))}
    if frontend != {str(address)}:
        raise ValueError(f"ONLYOFFICE nginx must listen only on TCP {address}:{NGINX_PORT}")

    docservice = False
    for proto, port, host in sockets:
        transport = "tcp" if proto.startswith("toe") else proto.rstrip("46")
        if BACKEND_PORTS.get(port) != transport:
            continue
        if port == DOCSERVICE_PORT:
            docservice = True
        try:
            ip = ipaddress.ip_address(host) if host != "*" else None
        except ValueError:
            raise ValueError(f"Cannot read the native ONLYOFFICE bind address for {transport.upper()} {port}") from None
        if ip is not None and ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip is None or not ip.is_loopback:
            raise ValueError(f"ONLYOFFICE backend {transport.upper()} {port} must bind only to jail loopback")
    if not docservice:
        raise ValueError(f"Missing native ONLYOFFICE DocService listener on TCP {DOCSERVICE_PORT}")


def health_ready(address):
    """Request the selected listener directly, with no redirection or proxy."""
    connection = http.client.HTTPConnection(str(address), NGINX_PORT, timeout=10)
    try:
        connection.request("GET", "/healthcheck")
        with connection.getresponse() as response:
            return (response.status == 200 and response.length in (None, 4)
                    and response.read(5) == b"true")
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def local_configuration(original, config):
    """Preserve vendor overrides and the helper-generated secure-link secret."""
    config = validate_runtime(config)
    secret = original.get("storage", {}).get("fs", {}).get("secretString")
    if not isinstance(secret, str) or not secret or secret == "verysecretstring":
        raise ValueError("Run the secure-link helper before rendering local.json")
    # The callback reaches the selected Nextcloud address. Allow private-address
    # callbacks while keeping the vendor's meta-address setting disabled.
    rendered = office_config.local_config(original, validate_jwt(config.get("jwt_secret")), True)
    server = rendered["services"]["CoAuthoring"].setdefault("server", {})
    server.update(host="127.0.0.1", port=DOCSERVICE_PORT)
    rendered.setdefault("statsd", {})["host"] = "127.0.0.1"
    return rendered


def nginx_frontend(original, config):
    config = validate_runtime(config)
    listener = f'{config["onlyoffice_ip"]}:{NGINX_PORT}'
    rendered = office_config.nginx_frontend(original, NGINX_PORT)
    # Change ONLY the frontend listener: vendor localhost upstreams are correct
    # in this true-VNET jail and must not be redirected to the Nextcloud jail.
    return rendered.replace(f"listen 127.0.0.1:{NGINX_PORT};",
                            f"listen {listener};", 1)


def supervisor_program(original, name):
    """Keep native commands/environment while enabling bounded child logs.

    Source: FreeBSD ports www/onlyoffice-documentserver/files/ds-{docservice,
    metrics}.conf and Supervisor 4.3 configuration documentation. The vendor
    sets all four rotation fields to zero; no signalling/restart is needed
    for Supervisor's own per-process rotation.
    """
    locations = {"docservice": "DocService/docservice", "metrics": "Metrics/metrics"}
    binary = "/usr/local/www/onlyoffice/documentserver/server/" + locations[name]
    expected_command = binary + (" ./config/config.js" if name == "metrics" else "")
    parsed = configparser.ConfigParser(interpolation=None)
    parsed.read_string(original)
    section = f"program:{name}"
    if parsed.sections() != [section]:
        raise ValueError("Unexpected ONLYOFFICE Supervisor program layout")
    program = parsed[section]
    if (program.get("command") != expected_command or program.get("user") != "onlyoffice"
            or program.get("directory") != str(Path(binary).parent)):
        raise ValueError("Unexpected ONLYOFFICE Supervisor command or user")
    if name == "docservice" and (
            "NODE_ENV=production-freebsd" not in program.get("environment", "")
            or f"NODE_CONFIG_DIR={PACKAGE_ETC}" not in program.get("environment", "")):
        raise ValueError("Unexpected native DocService environment")
    if name == "metrics":
        # ONLYOFFICE Metrics/config/config.js reads DS_METRICS_HOST for both
        # the StatsD receiver and management interface.
        original, count = re.subn(r"(?m)^(environment[ \t]*=[^\r\n]+)$",
                                  r'\1,DS_METRICS_HOST="127.0.0.1"', original)
        if count != 1 or "DS_METRICS_HOST" in program.get("environment", ""):
            raise ValueError("Unexpected native Metrics environment")
    for stream, filename in (("stdout", "out.log"), ("stderr", "err.log")):
        if program.get(f"{stream}_logfile") != f"/var/log/onlyoffice/documentserver/{name}/{filename}":
            raise ValueError("Unexpected ONLYOFFICE Supervisor log path")
        for field, value in (("maxbytes", "10MB"), ("backups", "5")):
            key = f"{stream}_logfile_{field}"
            original, count = re.subn(rf"(?m)^{key}\s*=\s*[0-9]+\s*$",
                                      f"{key}={value}", original)
            if count != 1:
                raise ValueError("Unexpected ONLYOFFICE Supervisor rotation layout")
    return original


def render_files(config, original, frontend, internal, programs, group, ca_pem=None):
    """Render jail files in memory. No commands, network access or deployment."""
    config = validate_runtime(config)
    local = local_configuration(original, config)
    links = re.findall(r"(?m)^\s*set\s+\$secure_link_secret\s+([^;]+);", frontend)
    if len(links) != 1 or links[0].strip().strip('"\'') != local["storage"]["fs"]["secretString"]:
        raise ValueError("nginx and local.json secure-link secrets must match")
    group_config = configparser.ConfigParser(interpolation=None)
    group_config.read_string(group)
    if (group_config.sections() != ["group:ds"]
            or group_config["group:ds"].get("programs") != "docservice,metrics"
            or set(programs) != {"docservice", "metrics"}):
        raise ValueError("Expected the native ds:docservice and ds:metrics group")

    supervisor = (TEMPLATES / "supervisord.conf").read_text()
    files = {
        "local.json": json.dumps(local, indent=2) + "\n",
        "ds.conf": nginx_frontend(frontend, config),
        "ds-docservice.conf": office_config.restrict_nginx_internal(internal),
        "nginx.conf": (TEMPLATES / "nginx.conf").read_text(),
        "supervisor-ds.conf": group,
        # The stock sample sends SIGHUP; explicitly reopen nginx logs with
        # SIGUSR1 instead. Supervisor rotates its logs itself, without restart.
        "nginx-newsyslog.conf": (
            "# nginx log reopening; child logs are rotated by Supervisor.\n"
            "/var/log/onlyoffice/documentserver/nginx.error.log "
            "root:wheel 640 7 10240 @T00 BJ /var/run/nginx.pid SIGUSR1\n"),
    }
    for name in ("docservice", "metrics"):
        files[f"supervisor-ds-{name}.conf"] = supervisor_program(programs[name], name)
    if ca_pem is not None:
        if supervisor.count("; ONLYOFFICE_CA_ENV") != 1:
            raise ValueError("Cannot configure the selected CA in the native Supervisor template")
        if config["tls_mode"] != "provided" or "PRIVATE KEY" in ca_pem:
            raise ValueError("The optional CA must be a certificate bundle for provided TLS")
        try:
            ssl.create_default_context().load_verify_locations(cadata=ca_pem)
        except (ssl.SSLError, ValueError):
            raise ValueError("Invalid Nextcloud CA certificate bundle") from None
        files["nextcloud-ca.pem"] = ca_pem
        supervisor = supervisor.replace("; ONLYOFFICE_CA_ENV",
                                        f'environment=NODE_EXTRA_CA_CERTS="{CA_DESTINATION}"')
    files["supervisord.conf"] = supervisor
    return files


def load_runtime(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) not in (0o600, 0o400)
                or info.st_uid != os.geteuid() or info.st_nlink != 1):
            raise ValueError("runtime.json must be a private regular file")
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("runtime.json is too large")
    value = strict_json(data.decode("utf-8"))
    if not isinstance(value, dict) or set(value) - set(RUNTIME_KEYS):
        raise ValueError("runtime.json may contain only public office settings")
    return validate_runtime(value)


def write_private(path, text):
    """Exclusive and private from creation, with no partial file on failure."""
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink()
        raise


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def securelink_matches(package):
    """Check both helper-managed frontends against the backend without printing it."""
    package = Path(package)
    original = strict_json((package / "local.json").read_text())
    secret = original.get("storage", {}).get("fs", {}).get("secretString")
    if not isinstance(secret, str) or not secret or secret == "verysecretstring":
        return False
    for name in ("ds.conf", "ds-ssl.conf"):
        text = (package / "nginx" / name).read_text()
        links = re.findall(r"(?m)^\s*set\s+\$secure_link_secret\s+([^;]+);", text)
        # Every server block in the native TLS template needs the same secret.
        # The helper updates every directive; all must agree with the backend.
        if not links or any(link.strip().strip('\"\'') != secret for link in links):
            return False
    return True


def prepare(args, credentials=None):
    """Read inputs completely before creating a private, exclusive staging dir."""
    config = load_runtime(args.runtime)
    config.update(read_credentials(sys.stdin) if credentials is None else credentials)
    config = validate_runtime(config)
    validate_jwt(config.get("jwt_secret"))
    package = Path(args.package_etc)
    if {path.name for path in (package / "supervisor").glob("*.conf")} != {
            "ds.conf", "ds-docservice.conf", "ds-metrics.conf"}:
        raise ValueError("Unexpected ONLYOFFICE Supervisor include files")
    files = render_files(
        config, strict_json((package / "local.json").read_text()),
        (package / "nginx/ds.conf").read_text(),
        (package / "nginx/includes/ds-docservice.conf").read_text(),
        {name: (package / f"supervisor/ds-{name}.conf").read_text()
         for name in ("docservice", "metrics")},
        (package / "supervisor/ds.conf").read_text(),
        Path(args.ca_file).read_text() if args.ca_file else None,
    )
    staging = Path(args.staging)
    staging.mkdir(mode=0o700)
    try:
        for name, contents in files.items():
            write_private(staging / name, contents)
    except BaseException:
        shutil.rmtree(staging)
        raise


def font_file_info(path):
    """Validate an untrusted supplied sfnt/collection, without executing a parser.

    A signature/table-boundary check is an input filter, not a full font parser.
    The package's font engine still determines which glyphs/styles are usable.
    """
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o111 or info.st_size < 12:
            raise ValueError("Custom fonts must be non-executable regular font files")
        header = stream.read(12)
        expected = {".ttf": (b"\x00\x01\x00\x00", b"true"), ".otf": (b"OTTO",), ".ttc": (b"ttcf",)}
        if header[:4] not in expected.get(path.suffix.lower(), ()):
            raise ValueError("Unrecognized custom font format or signature")
        if header[:4] == b"ttcf":
            count = struct.unpack(">I", header[8:12])[0]
            if header[4:8] not in (b"\x00\x01\x00\x00", b"\x00\x02\x00\x00") or not 0 < count <= 65535:
                raise ValueError("Invalid font collection header")
            if 12 + 4 * count > info.st_size:
                raise ValueError("Truncated font collection")
            offsets = struct.unpack(f">{count}I", stream.read(4 * count))
        else:
            offsets = (0,)
        for offset in offsets:
            if offset + 12 > info.st_size:
                raise ValueError("Truncated font header")
            stream.seek(offset)
            sfnt = stream.read(12)
            count = struct.unpack(">H", sfnt[4:6])[0]
            if (sfnt[:4] not in (b"\x00\x01\x00\x00", b"true", b"OTTO")
                    or not count or offset + 12 + count * 16 > info.st_size):
                raise ValueError("Invalid font table directory")
        stream.seek(0)
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        return {"size": info.st_size, "sha256": digest.hexdigest()}


def custom_font_plan(config, source):
    source = Path(source)
    enabled = config["additional_fonts"]
    if source.is_symlink() or (source.exists() and not source.is_dir()):
        raise ValueError("The custom font source must be a real directory")
    files = []
    if source.exists():
        for path in sorted(source.rglob("*")):
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise ValueError("Symlinks are forbidden in custom fonts")
            if stat.S_ISDIR(info.st_mode):
                continue
            relative = path.relative_to(source).as_posix()
            if not relative.isprintable():
                raise ValueError("Custom font paths must not contain control characters")
            files.append(dict(path=relative, **font_file_info(path)))
    if enabled != bool(files):
        raise ValueError("Custom font input does not match additional_fonts")
    return {"enabled": enabled, "files": files}


def install_custom_fonts(config, source, destination=FONT_DESTINATION):
    source, destination = Path(source), Path(destination)
    plan = custom_font_plan(config, source)
    if destination.exists() or destination.is_symlink():
        raise ValueError("Custom font destination already exists")
    if not plan["enabled"]:
        return
    destination.mkdir(mode=0o700)
    for item in plan["files"]:
        target = destination / item["path"]
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with os.fdopen(os.open(source / item["path"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK),
                       "rb") as input_stream:
            current = os.fstat(input_stream.fileno())
            if not stat.S_ISREG(current.st_mode) or current.st_mode & 0o111 or current.st_size != item["size"]:
                raise ValueError("A supplied font changed during copying")
            with target.open("xb") as output:
                shutil.copyfileobj(input_stream, output, 1024 * 1024)
        if sha256_file(target) != item["sha256"]:
            raise ValueError("A supplied font changed during copying")
        target.chmod(0o644)
    # Keep the new tree private until all files were validated and copied.
    for path in destination.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)
    destination.chmod(0o755)


def check_fonts(records, generated=GENERATED_FONTS):
    # fc-list joins aliases with commas and separates records with LF.
    families = {name for record in records.split("\n") for name in record.split(",")}
    if not set(REQUIRED_FONT_FAMILIES) <= families:
        raise ValueError("Required core font families are missing from fontconfig")
    for path in generated:
        if not path.is_file() or not path.stat().st_size:
            raise ValueError("ONLYOFFICE font helper did not produce all required outputs")
        if path.suffix == ".js" and any(name not in path.read_text() for name in REQUIRED_FONT_FAMILIES):
            raise ValueError("ONLYOFFICE did not register required core font families")


def check_secrets(package):
    package = Path(package)
    for path, group, mode in (("local.json", "onlyoffice", 0o640),
                              ("nginx/ds.conf", "wheel", 0o600),
                              ("nginx/ds-ssl.conf", "wheel", 0o600)):
        info = (package / path).lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_gid != grp.getgrnam(group).gr_gid or stat.S_IMODE(info.st_mode) != mode):
            raise ValueError("An ONLYOFFICE secret file has unexpected ownership or mode")
    if not securelink_matches(package):
        raise ValueError("Secure-link configuration no longer matches")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    render = commands.add_parser("prepare")
    render.add_argument("--runtime", default="/root/fledglet/runtime.json")
    render.add_argument("--package-etc", default=str(PACKAGE_ETC))
    render.add_argument("--staging", required=True)
    render.add_argument("--ca-file")
    fonts = commands.add_parser("install-fonts")
    fonts.add_argument("--runtime", default="/root/fledglet/runtime.json")
    fonts.add_argument("--font-source", required=True)
    commands.add_parser("check-fonts")
    secrets = commands.add_parser("check-secrets")
    secrets.add_argument("--package-etc", default=str(PACKAGE_ETC))
    inputs = commands.add_parser("check-inputs")
    inputs.add_argument("--runtime", default="/root/fledglet/runtime.json")
    inputs.add_argument("--credential-file", required=True)
    listeners = commands.add_parser("check-listeners")
    listeners.add_argument("--address", required=True, type=selected_address)
    health = commands.add_parser("check-health")
    health.add_argument("--address", required=True, type=selected_address)
    args = parser.parse_args(argv)
    if args.command == "check-health":
        if not health_ready(args.address):
            parser.exit(1, "ONLYOFFICE: expected HTTP 200 with body true from the selected listener.\n")
        return
    if args.command == "check-listeners":
        try:
            inspect_listeners(sys.stdin.read(), args.address)
        except ValueError as error:
            parser.exit(1, f"ONLYOFFICE: {error}\n")
        return
    try:
        if args.command == "prepare":
            prepare(args)
        elif args.command == "check-secrets":
            check_secrets(args.package_etc)
        elif args.command == "check-fonts":
            check_fonts(sys.stdin.buffer.read().decode("utf-8"))
        elif args.command == "install-fonts":
            install_custom_fonts(load_runtime(args.runtime), args.font_source)
        elif args.command == "check-inputs":
            config = load_runtime(args.runtime)
            credential = read_credentials(sys.stdin)
            write_private(args.credential_file, json.dumps(credential) + "\n")
            print(config["repository"], config["onlyoffice_ip"], config["font_profile"],
                  "true" if config["accept_microsoft_fonts"] else "false")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, configparser.Error, struct.error):
        # A malformed private input must not produce a traceback with secrets.
        parser.exit(1, "ONLYOFFICE validation failed; check the command's inputs and native files.\n")


if __name__ == "__main__":
    main()
