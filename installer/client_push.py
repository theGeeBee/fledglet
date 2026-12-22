"""Validate the native Client Push artifact and render its service and routes."""

from dataclasses import dataclass
import hashlib
import ipaddress
import re
import struct
from urllib.parse import urlsplit

from .office_config import public_base_url


PIDFILE = "/var/run/cloud-notify-push/supervisor.pid"
LOGFILE = "/var/log/cloud-notify-push/notify_push.log"


@dataclass(frozen=True)
class ArtifactLock:
    version: str
    url: str
    sha256: str
    size: int
    architecture: str


def validate_lock(lock):
    """Validate the official asset identity observed during this installation."""
    if (type(lock) is not ArtifactLock or type(lock.size) is not int
            or not 64 <= lock.size <= 64 * 1024 * 1024
            or not isinstance(lock.version, str)
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", lock.version)
            or lock.url != ("https://github.com/nextcloud/notify_push/releases/download/v"
                            + lock.version + "/notify_push-x86_64-unknown-freebsd")
            or not isinstance(lock.sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", lock.sha256)
            or lock.architecture != "amd64"):
        raise ValueError("Invalid Client Push FreeBSD artifact identity")
    return lock


def validate_pair(app_version, lock):
    """Upstream SelfTest pairs major.minor, not patch (v1.4.2 tagged source)."""
    validate_lock(lock)
    if (not isinstance(app_version, str)
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", app_version)
            or app_version.rsplit(".", 1)[0] != lock.version.rsplit(".", 1)[0]):
        raise ValueError("Client Push app/native major.minor mismatch")
    return lock


def validate_artifact(data, lock):
    """Validate bounded downloaded bytes, without reading paths or executing ELF."""
    validate_lock(lock)
    if type(data) is not bytes or len(data) != lock.size:
        raise ValueError("Client Push artifact size mismatch")
    if hashlib.sha256(data).hexdigest() != lock.sha256:
        raise ValueError("Client Push artifact checksum mismatch")
    # The checksum is authoritative; explicit ELF checks also guard target errors.
    if (data[:8] != b"\x7fELF\x02\x01\x01\x09"
            or struct.unpack_from("<HH", data, 16) != (3, 62)):
        raise ValueError("Client Push requires a FreeBSD amd64 PIE ELF")
    return lock


def public_endpoint(config):
    """Use Config.public_url, preserving the configured public HTTPS port."""
    base = public_base_url(config.public_url)
    host = urlsplit(base).hostname
    if (len(host) > 253 or not all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in host.split("."))):
        raise ValueError("Invalid Client Push public hostname")
    return base + "push"


def apache_forwarded_for():
    """Apache expression requiring one literal, parseable client address."""
    header = "req('X-Forwarded-For')"
    octet = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    literal = rf"^(?:(?:{octet}\.){{3}}{octet}|[0-9A-Fa-f]{{0,4}}:[0-9A-Fa-f:]{{1,39}})$"
    # Reject hostnames and chains before DNS-capable -ipmatch. Apache's
    # subnet parser rejects /0, so cover each address family with two /1s.
    parseable = " || ".join(
        f"({header} -ipmatch '{net}')" for net in ("0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"))
    return f"({header} =~ m#{literal}#) && ({parseable})"


def render_proxy(config):
    """Public vhost fragment with direct/external physical-peer header policy.

    Requires existing proxy/http/wstunnel/headers modules. Keep this scoped to
    /push/: callback /index.php/apps/notify_push must retain daemon-generated XFF.
    CONN_REMOTE_ADDR is the underlying peer even if mod_remoteip is later loaded.
    Host Config supplies canonical networks; the worker supplies the staged
    canonical list. No raw operator or client text is interpolated.
    """
    public_endpoint(config)
    external = config.tls_mode == "external"
    if config.tls_mode not in ("acme", "provided", "external") or (not external and config.proxy_networks):
        raise ValueError("Client Push direct proxy requires direct TLS without external proxies")
    source = '    RequestHeader set X-Forwarded-For "expr=%{CONN_REMOTE_ADDR}"\n'
    if external:
        proxies = config.proxy_networks
        if not isinstance(proxies, (list, tuple)) or not proxies:
            raise ValueError("Explicit trusted external frontend required")
        networks = [ipaddress.IPv4Network(n, strict=True) for n in proxies]
        if (len(set(networks)) != len(networks)
                or any(n.prefixlen == 0 or n.is_loopback or n.is_multicast or n.is_link_local
                       or n.network_address.is_unspecified for n in networks)):
            raise ValueError("Invalid external frontend trust")
        peers = " || ".join(f"%{{CONN_REMOTE_ADDR}} -ipmatch '{n}'" for n in networks)
        source = f'    Require expr "({peers}) && {apache_forwarded_for()}"\n'
    return (
        '# Include only inside the selected Nextcloud application VirtualHost.\n'
        '<Location /push/>\n'
        '    ProxyAddHeaders Off\n'
        '    RequestHeader unset Forwarded\n'
        '    RequestHeader unset X-Real-IP\n'
        + ('' if external else '    RequestHeader unset X-Forwarded-For\n') +
        '    RequestHeader unset X-Client-IP\n'
        '    RequestHeader unset Client-IP\n'
        '    RequestHeader unset True-Client-IP\n'
        '    RequestHeader unset CF-Connecting-IP\n'
        + source +
        '</Location>\n'
        'ProxyPass /push/ws ws://127.0.0.1:7867/ws\n'
        'ProxyPass /push/ http://127.0.0.1:7867/\n'
        'ProxyPassReverse /push/ http://127.0.0.1:7867/\n'
    )


def callback_proxy():
    """Only local daemon auth/self-test callbacks; no arbitrary PHP/HTTP proxy."""
    return '''Listen 127.0.0.1:7868
<VirtualHost 127.0.0.1:7868>
    ServerName 127.0.0.1
    DocumentRoot /usr/local/www/nextcloud
    ProxyRequests Off
    <Directory /usr/local/www/nextcloud>
        Options None
        AllowOverride None
        Require all denied
        AcceptPathInfo On
        <Files index.php>
            Require ip 127.0.0.1
            ProxyFCGIBackendType FPM
            SetEnvIfNoCase Authorization "(.+)" HTTP_AUTHORIZATION=$1
            SetHandler "proxy:unix:/var/run/php-fpm/nextcloud.sock|fcgi://localhost/"
        </Files>
    </Directory>
    <Location />
        Require all denied
    </Location>
    <LocationMatch "^/index\\.php/apps/notify_push/(uid|test/(cookie|remote))$">
        <RequireAll>
            Require ip 127.0.0.1
            Require method GET
        </RequireAll>
    </LocationMatch>
</VirtualHost>
'''


def render_service(template, *, web_server="apache", database="mariadb"):
    """Return fixed rc payload; no user-controlled shell text or environment."""
    if not isinstance(template, str) or "@@" in template or not template.startswith("#!/bin/sh\n"):
        raise ValueError("Expected the reviewed complete Client Push rc template")
    web_rc = {"apache": "apache24", "nginx": "nginx"}.get(web_server)
    db_rc = {"mariadb": "mysql", "postgresql": "postgresql"}.get(database)
    if web_rc is None or db_rc is None:
        raise ValueError("Unknown Client Push web/database service combination")
    if (web_server, database) != ("apache", "mariadb"):
        original = "# REQUIRE: LOGIN mysql redis php_fpm apache24\n"
        if template.count(original) != 1:
            raise ValueError("Unexpected Client Push rc service dependency layout")
        template = template.replace(original, f"# REQUIRE: LOGIN {db_rc} redis php_fpm {web_rc}\n")
    return template


def log_policy():
    """Periodic bounded retention, not a hard instantaneous file-size ceiling.

    Keep the existing logs dataset quota. Install both private directories and
    initial root:wheel0600 log before enabling service. HUP goes to supervisor.
    """
    return f"{LOGFILE} root:wheel 600 3 1024 24 BZ {PIDFILE} 1\n"
