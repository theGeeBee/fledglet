"""Install Nextcloud and its selected integrations in a newly provisioned jail."""

from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import ssl
import stat
from types import SimpleNamespace
import urllib.request
from urllib.parse import urlsplit

from . import client_push, discovery, jail_staging, nextcloud_storage, nextcloud_user, nextcloud_worker
from .office_config import apache_office_denials, render_apache_office
from .paths import PROJECT_ROOT
from .private_files import require_ancestors
from .recipe import (
    DEFAULT_ADMIN_USERNAME, DEFAULT_DATABASE_VERSIONS, DEFAULT_NEXTCLOUD_FAMILY, DEFAULT_PHP_VERSION,
    NEXTCLOUD_RELEASE, TUNING_DEFAULTS,
)
from .talk import normalize_public


_WORKER = nextcloud_worker.WORKER
_EXTENSIONS = (
    "bcmath bz2 ctype curl dom exif fileinfo filter gd gmp iconv intl mbstring pcntl pdo "
    "pecl-APCu pecl-imagick phar posix session sodium simplexml sysvsem xml xmlreader xmlwriter zip zlib"
).split()
_WEB_PACKAGES = {"apache": "apache24", "nginx": "nginx"}
_TLS_LIMIT = 1024 * 1024
_EMAIL_LOCAL = r"[A-Za-z0-9_+%-]+(?:\.[A-Za-z0-9_+%-]+)*"
_EMAIL_DOMAIN = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_THEME_BACKGROUND = "branding/background.jpg"
_WORKER_INPUT_LIMIT = 65536  # Guest settings readers and the shell's private-file admission.
SCOPE = "This selection is not supported by the current Apply path"
_PHASE_LOGS = {
    "nextcloud-prepare": ("nextcloud-packages.log", "service-control.log", "database-init.log"),
    "nextcloud-database": ("database-init.log",),
    "nextcloud-install": ("nextcloud-install.log",),
    "nextcloud-apps": ("nextcloud-finish.log",),
    "publish Nextcloud": ("nextcloud-publish.log", "service-control.log"),
    "finish Nextcloud and prove integrations": ("nextcloud-finish.log", "service-control.log"),
}


def _encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def applicable(review):
    return (review.get("office") in ("none", "onlyoffice", "eurooffice", "collabora", "onlyoffice-enterprise")
            and type(review.get("harp")) is bool)


def validate_scope(review):
    # A draft has no eligibility. Never trust a copied or stored flag alone.
    if review.get("eligibility") != "installable" or not applicable(review):
        raise ValueError(SCOPE)


def latest_release(selected=None, *, family=DEFAULT_NEXTCLOUD_FAMILY):
    """Choose the requested signed-archive candidate or the newest in a selected major."""
    for version in discovery.nextcloud_versions(discovery.fetch_releases()):
        if version == selected or (selected is None and version.partition(".")[0] == family):
            return version
    if selected is not None:
        raise ValueError(f"No Nextcloud {selected} archive and detached signature were advertised")
    raise ValueError(f"No stable Nextcloud {family} archive and detached signature were advertised")


def _settings(review, *, release, admin_email):
    if not isinstance(admin_email, str) or not re.fullmatch(
        rf"{_EMAIL_LOCAL}@{_EMAIL_DOMAIN}(?:\.{_EMAIL_DOMAIN})*\.(?=[A-Za-z]){_EMAIL_DOMAIN}", admin_email
    ):
        raise ValueError("Supply a valid Nextcloud administrator email before Apply")
    if len(admin_email) > 254 or len(admin_email.partition("@")[0]) > 64:
        raise ValueError("The administrator email is too long")
    if (not re.fullmatch(NEXTCLOUD_RELEASE, release)
            or release.partition(".")[0] != review.get("nextcloud_family", DEFAULT_NEXTCLOUD_FAMILY)
            or release != review.get("nextcloud_release", release)):
        raise ValueError("Use a stable Nextcloud release matching the reviewed version selection")
    database, web, tls = review["database"], review["web_server"], review["tls"]["mode"]
    ip = review["guests"][0]["network"]["address"].partition("/")[0]
    url = f"https://{review['hostname']}/"
    settings = {
        "public_hostname": review["hostname"], "public_url": url, "nextcloud_ip": ip,
        "admin_username": review.get("admin_username", DEFAULT_ADMIN_USERNAME), "db_name": "nextcloud",
        "timezone": review["timezone"], "admin_email": admin_email,
        "tls_mode": tls, "acme_email": admin_email if tls == "acme" else "", "repository": "latest",
        **(TUNING_DEFAULTS | review.get("tuning", {})),
        "proxy_networks": review["tls"].get("trusted_proxies", []), "database": database,
        "nextcloud_release": release,
        "php_package": "php" + review.get("php_version", DEFAULT_PHP_VERSION).replace(".", ""),
        "office_backend": "onlyoffice" if review["office"] == "onlyoffice-enterprise" else review["office"],
        "web_server": web, "nextcloud_apps": review["apps"],
        "external_storage": review["external_storage"],
        "default_phone_region": review["phone_region"],
    }
    if "locale" in review:
        settings["default_locale"] = review["locale"]
    if review.get("nextcloud_edition") == "enterprise":
        settings["nextcloud_edition"] = "enterprise"
    if review["office"] != "none":
        office = next(guest for guest in review["guests"] if guest["role"] == "office")
        settings["onlyoffice_ip"] = office["network"]["address"].partition("/")[0]
        settings["storage_url"] = f"http://{ip}/" if tls == "external" else url
    if review["talk"]:
        talk = normalize_public(review["talk_settings"])
        settings["talk"] = {"signaling_url": talk.signaling_url, "turn_server": talk.turn_authority}
    if review["harp"]:
        settings["enable_harp"] = True
        # The worker selects and installs AppAPI when HaRP is enabled.
        settings["nextcloud_apps"] = [app for app in review["apps"] if app != "app_api"]
    data = _encoded(settings)
    if len(data) > _WORKER_INPUT_LIMIT:
        raise ValueError("Nextcloud settings.json exceeds 64 KiB; reduce optional app IDs or proxy networks")
    return settings, data


def _push_fragments(spec):
    config = SimpleNamespace(public_url=spec["public_url"], tls_mode=spec["tls_mode"], proxy_networks=spec["proxy_networks"])
    if spec["web_server"] == "nginx":
        from .nginx_routes import render_push, render_push_callback

        data = render_push(config).encode()
        callback = render_push_callback(config).encode()
    else:
        data = client_push.render_proxy(config).encode()
        callback = client_push.callback_proxy().encode()
    files = {f"{spec['web_server']}-push.conf": data, f"{spec['web_server']}-push-callback.conf": callback}
    for name, value in files.items():
        if len(value) > _WORKER_INPUT_LIMIT:
            raise ValueError(f"{name} exceeds 64 KiB; reduce trusted proxy networks")
    return files


def validate_review(review):
    """Reject selections that cannot fit even with the shortest valid apply-time inputs."""
    release = review.get("nextcloud_release", review["nextcloud_family"] + ".0.0")
    spec, _ = _settings(review, release=release, admin_email="a@b.c")
    _push_fragments(spec)


def payload(review, *, release, admin_email, account=False):
    """Produce only the files needed by this application selection, not a package lock."""
    spec, settings = _settings(review, release=release, admin_email=admin_email)
    database, web, tls = spec["database"], spec["web_server"], spec["tls_mode"]
    url = spec["public_url"]
    php = spec["php_package"]
    database_version = review.get("database_version", DEFAULT_DATABASE_VERSIONS[database])
    db = database + database_version.replace(".", "")
    packages = [
        "python3", "redis", php, _WEB_PACKAGES[web], db + "-server", db + "-client",
        *[f"{php}-{name}" for name in _EXTENSIONS],
        f"{php}-pdo_{'pgsql' if database == 'postgresql' else 'mysql'}", f"{php}-redis",
    ]
    if spec.get("nextcloud_edition") != "enterprise":
        packages.insert(0, "gnupg")
    if tls == "acme":
        packages.append("security/py-certbot")
    if "files_antivirus" in review["apps"]:
        packages.append("security/clamav")
    files = _push_fragments(spec) | {
        "settings.json": settings,
        "package-settings": f"{spec['repository']} {database} {database_version}\n".encode("ascii"),
        "nextcloud-packages.txt": ("\n".join(packages) + "\n").encode(),
    }
    sources = [
        "resources/jails/nextcloud.sh", "resources/jails/nextcloud-bootstrap.php", "scripts/pkg-signed-refresh.sh",
    ]
    if "jail_ssh" in review:
        sources.append("resources/jails/ssh.sh")
    if account:
        sources.append("resources/jails/create-user.php")
    if review["branding"]:
        files[_THEME_BACKGROUND] = (PROJECT_ROOT / "assets/branding/nextcloud/background.jpg").read_bytes()
    backend = spec["office_backend"]
    office = backend != "none"
    templates = ["cloud_php_dirs", "newsyslog.conf", "php-fpm.conf", "php.ini",
                 "redis.conf", "www.conf" if office else "www-none.conf", "www-crontab"]
    if database == "mariadb":
        templates += ["my.cnf", "mysql-flush-logs"]
    push_template = PROJECT_ROOT / "resources/templates/nextcloud/client-push.rc"
    files["push.rc"] = client_push.render_service(push_template.read_text(), web_server=web, database=database).encode()
    files["push-log.conf"] = client_push.log_policy().encode()
    if web == "nginx":
        from .nginx_routes import render_office

        files["nginx-office-closed.conf"] = render_office("none", url).encode()
        if office:
            files["nginx-office.conf"] = render_office(
                backend, url, spec["onlyoffice_ip"], trusted_proxy_networks=spec["proxy_networks"],
            ).encode()
        templates += ["nginx.conf", "nginx-app.conf", "nginx-challenge.conf", "nginx-newsyslog.conf",
                      "nginx-external.conf" if tls == "external" else "nginx-https.conf"]
    else:
        files["apache-office-closed.conf"] = apache_office_denials().encode()
        if office:
            files["apache-office.conf"] = render_apache_office(
                backend, url, spec["onlyoffice_ip"], trusted_proxy_networks=spec["proxy_networks"],
            ).encode()
        vhost = "external" if tls == "external" else "https"
        templates += ["httpd.conf", "challenge.conf", f"{vhost}{'' if office else '-none'}.conf"]
    if review["talk"]:
        if web == "nginx":
            from .nginx_routes import render_talk
        else:
            from .talk_proxy import render_proxy as render_talk

        files[f"{web}-talk.conf"] = render_talk(
            normalize_public(review["talk_settings"]), trusted_proxy_networks=spec["proxy_networks"],
        ).encode()
    if review["harp"]:
        from .harp_routes import render_apache
        from .nginx_routes import render_harp

        guest = next(guest for guest in review["guests"] if guest["role"] == "harp")
        address = guest["network"]["address"].partition("/")[0]
        files[f"{web}-harp.conf"] = (render_harp if web == "nginx" else render_apache)(
            address, url, trusted_proxy_networks=spec["proxy_networks"],
        ).encode()
    if tls == "acme":
        templates += ["certbot-cron", "nginx-certbot-deploy" if web == "nginx" else "certbot-deploy"]
    sources.extend("resources/templates/nextcloud/" + name for name in templates)
    files.update({name: (PROJECT_ROOT / name).read_bytes() for name in sources})
    return spec, files


def verify_uninitialized(root, database):
    """Do not initialize over application files or data added after provisioning."""
    target = jail_staging.target(root)
    try:
        target.lstat()
    except FileNotFoundError:
        pass
    else:
        raise ValueError("The jail already has an application staging path; no initialization was replayed")
    root = Path(root)
    for _, destination, seed in nextcloud_storage.targets(database):
        if seed:
            continue
        path = root / destination.lstrip("/")
        if path.resolve(strict=True) != path or next(path.iterdir(), None) is not None:
            raise ValueError(f"Expected an unchanged, empty Nextcloud storage path: {destination}")


def read_tls_input(path, name):
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("TLS inputs must be selected by absolute path")
    require_ancestors(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        unsafe = 0o077 if name == "privkey.pem" else 0o022
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & unsafe
                or not 0 < info.st_size <= _TLS_LIMIT):
            raise ValueError(f"Unsafe permissions or size for the selected TLS {name}")
        data = stream.read(_TLS_LIMIT + 1)
        if len(data) != info.st_size:
            raise ValueError("Selected TLS input changed during inspection")
    return data


def certificate_inputs(review, runner, *, chain="", key="", ca=""):
    """Capture a protected set of reviewed TLS inputs, before native creation."""
    mode = review["tls"]["mode"]
    if (bool(chain) != bool(key)) or (mode == "provided") != bool(chain):
        raise ValueError("Provide both a certificate chain and its private key only for supplied TLS")
    paths = {name: Path(path) for name, path in (
        ("fullchain.pem", chain), ("privkey.pem", key), ("ca.pem", ca),
    ) if path}

    def read_inputs():
        return {name: read_tls_input(path, name) for name, path in paths.items()}

    files = read_inputs()
    if any(b"PRIVATE KEY" in files.get(name, b"") for name in ("ca.pem", "fullchain.pem")):
        raise ValueError("Only the separately selected private key file may contain private key material")
    if "ca.pem" in files:
        try:
            ssl.create_default_context(cadata=files["ca.pem"].decode("ascii"))
        except (UnicodeError, ssl.SSLError):
            raise ValueError("The CA trust bundle is not usable PEM") from None
    if mode == "provided":
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(chain, key, password="")
        except (OSError, ssl.SSLError):
            raise ValueError("The certificate chain and unencrypted private key must match") from None
        command = ["/usr/bin/openssl", "verify", "-purpose", "sslserver", "-verify_hostname", review["hostname"],
                   "-untrusted", chain]
        if ca:
            command.extend(("-CAfile", ca))
        runner.run(*command, chain)
        if files != read_inputs():
            raise ValueError("Selected TLS inputs changed during verification")
    return files


class _ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, url):
        peer = urlsplit(url)
        if peer.scheme != "https" or peer.hostname not in ("github.com", "release-assets.githubusercontent.com"):
            raise ValueError("Client Push asset redirect left official HTTPS release storage")
        return super().redirect_request(request, response, code, message, headers, url)


def _push(run, target, recheck):
    addon = (*nextcloud_worker.OCC, "config:app:get", "notify_push", "installed_version")
    app_version = run(addon, timeout=60).stdout.strip()
    artifact = discovery.push_native_artifact(app_version)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _ReleaseRedirect())
    with opener.open(artifact.url, timeout=60) as response:
        data = response.read(artifact.size + 1)
    client_push.validate_artifact(data, artifact)
    recheck()
    jail_staging.new_file(target / "push-native.json", _encoded({
        "app_version": app_version, "native": asdict(artifact),
    }))
    jail_staging.new_file(target / "notify-push.bin", data)


def validate_certificates(spec, certificates):
    expected_names = {"ca.pem", "fullchain.pem", "privkey.pem"}
    complete_pair = {"fullchain.pem", "privkey.pem"}.issubset(certificates)
    if (certificates.keys() - expected_names or ("privkey.pem" in certificates) != ("fullchain.pem" in certificates)
            or complete_pair != (spec["tls_mode"] == "provided")
            or any(not isinstance(value, bytes) or not 0 < len(value) <= _TLS_LIMIT for value in certificates.values())):
        raise ValueError("Missing or unexpected verified TLS inputs")
    return complete_pair


def install(root, run, recheck, spec, files, *, db_password, admin_password, certificates, account, progress,
            jwt_secret=None, talk_secrets=None, enterprise_archive=None):
    """Mutate only a checked, empty jail; phase failures are not replayed."""
    complete_pair = validate_certificates(spec, certificates)
    if (spec.get("nextcloud_edition") == "enterprise") != (enterprise_archive is not None):
        raise ValueError("The selected Nextcloud edition and local archive do not match")

    def phase(name, call):
        progress(name)
        logs = _PHASE_LOGS.get(name)
        if logs:
            paths = ", ".join(f"/var/db/fledglet/{log}" for log in logs)
            guidance = f"In the retained jail, inspect these root-only logs if present: {paths}."
        else:
            guidance = "Inspect the retained jail and the incomplete attempt before taking further action."
        with nextcloud_worker.worker_failure(name, guidance):
            return call()

    recheck()
    target = phase("stage Nextcloud", lambda: jail_staging.stage(root, files))
    if enterprise_archive is not None:
        recheck()
        phase("stage verified Nextcloud Enterprise archive", lambda: enterprise_archive.stage(target))
    nextcloud_worker.install_base(run, phase, db_password=db_password, admin_password=admin_password)
    phase("stage Client Push", lambda: _push(run, target, recheck))
    if _THEME_BACKGROUND in files:
        phase("apply fledglet theme", lambda: run((*_WORKER, "branding"), timeout=180))
    if certificates:
        recheck()
        tls = target / "tls"
        tls.mkdir(mode=0o700)
        for name, value in certificates.items():
            jail_staging.new_file(tls / name, value)
    phase("publish Nextcloud", lambda: run((*_WORKER, "publish"), timeout=900))
    if complete_pair:
        # Compare against the service-owned copy before removing the transient key.
        phase("retire staged private key", lambda: run(("/bin/sh", "-ec",
            'staged=/root/fledglet/tls/privkey.pem; installed=/usr/local/etc/cloud-tls/privkey.pem; '
            '[ -f "$installed" ] && [ ! -L "$installed" ]; '
            '[ "$(/usr/bin/stat -f "%u:%Lp:%l" "$installed")" = 0:600:1 ]; '
            '/usr/bin/cmp -s "$installed" "$staged"; /bin/rm "$staged"'), timeout=30))
    integration = {}
    if jwt_secret is not None or talk_secrets is not None or spec["office_backend"] == "collabora":
        settings = {"connector": {} if jwt_secret is None else {"jwt_secret": jwt_secret}}
        if talk_secrets is not None:
            settings["talk"] = talk_secrets
        integration["input"] = json.dumps(settings)
    phase("finish Nextcloud and prove integrations", lambda: run((*_WORKER, "finish"), timeout=1800, **integration))
    if account is not None:
        phase("create initial non-admin account", lambda: nextcloud_user.create_user(run, account))
