"""Pure office configuration rendering, including Nextcloud's Apache fragment."""

import copy
import ipaddress
from pathlib import Path
import re
from urllib.parse import urlsplit


OFFICE_PREFIXES = ("onlyoffice", "eurooffice", "collabora")
# Docs exposes these named interfaces both with and without a build directory.
DOCUMENT_PRIVATE_PATH = (
    r"(?:[0-9]+[.][0-9]+[.][0-9]+[.|-][A-Za-z0-9_]+/)?"
    r"(?i:admin|internal|info|example)(?:/|$)"
)
_CODE_DENY = (
    r"(?:browser/(?:[^/]+/)?admin(?:\.html)?|cool/(?:adminws|convert-to|insertfile|"
    r"getMetrics|extract-document-structure|transform-document-structure|render-search-result))(?:/|$)"
)


def public_base_url(value):
    if not isinstance(value, str) or re.search(r"[\s\\\x00-\x1f\x7f]", value):
        raise ValueError("The public URL must be a root HTTPS URL")
    url = urlsplit(value)
    if (url.scheme != "https" or not url.hostname or url.username or url.password
            or url.path not in ("", "/") or url.query or url.fragment
            or not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", url.netloc)):
        raise ValueError("The public URL must be a root HTTPS URL without credentials")
    if url.port is not None and not 1 <= url.port <= 65535:
        raise ValueError("Invalid HTTPS port")
    return f"https://{url.netloc}/"


def backend_port(value):
    if not re.fullmatch(r"[0-9]+", str(value)):
        raise ValueError("ONLYOFFICE_NGINX_PORT must be numeric")
    port = int(value)
    if not 1024 <= port <= 65535 or port in (8000, 8125, 8126, 9000):
        raise ValueError("Choose an unprivileged nginx port distinct from DocService/metrics/PHP-FPM")
    return port


def local_config(original, jwt, allow_private):
    config = copy.deepcopy(original)
    coauthoring = config.setdefault("services", {}).setdefault("CoAuthoring", {})
    token = coauthoring.setdefault("token", {})
    token["enable"] = {"browser": True, "request": {"inbox": True, "outbox": True}}
    token.setdefault("browser", {})["secretFromInbox"] = True
    for direction in ("inbox", "outbox"):
        token.setdefault(direction, {}).update({"header": "AuthorizationJWT", "inBody": False})
    secret = coauthoring.setdefault("secret", {})
    for name in ("browser", "inbox", "outbox", "session"):
        secret[name] = {"string": jwt, "file": ""}
    coauthoring.setdefault("requestDefaults", {})["rejectUnauthorized"] = True
    coauthoring.setdefault("request-filtering-agent", {}).update({
        "allowPrivateIPAddress": allow_private, "allowMetaIPAddress": False,
    })
    return config


def nginx_frontend(original, port):
    # Retain the package's static files, secure-link secret and websocket config.
    # Refuse unknown layouts rather than leave an unintended public listener.
    pattern = r"(?m)^\s*listen\s+[^;]+;"
    listeners = re.findall(pattern, original)
    normalized = {" ".join(line.split()) for line in listeners}
    if normalized != {"listen 0.0.0.0:80;", "listen [::]:80 default_server;"} or len(listeners) != 2:
        raise ValueError("Unexpected packaged ds.conf listeners; review the port before proceeding")
    replacement = iter([f"\n  listen 127.0.0.1:{backend_port(port)};", ""])
    return re.sub(pattern, lambda _: next(replacement), original)


def restrict_nginx_internal(original):
    # Apache's loopback address must not grant public users access to /internal
    # or /info. Keep the packaged deny-all directives, including version routes.
    rendered, count = re.subn(r"(?m)^\s*allow\s+127\.0\.0\.1\s*;",
                             "\n  # No localhost exception behind the Apache proxy.", original)
    if count != 2 or len(re.findall(r"\bdeny\s+all\s*;", original)) < 2:
        raise ValueError("Unexpected nginx internal/info restrictions; review the port")
    return rendered


def document_redirect_prefix(backend, address, port):
    """Match origin/self redirects, not external URLs or an existing public mount."""
    host = str(address).replace(".", "[.]")
    return rf"^(?:(?:http:)?//{host}:{port}(?:/|(?=[?#]|$))|/(?!(?:/|{backend}(?:/|[?#]|$))))"


def _apache_document_proxy(backend, base_url, address, *, peer=None):
    base = public_base_url(base_url)
    mount = f"/{backend}"
    # The exact-root rewrite runs before Apache location authorization.
    root_guard = (f'RewriteCond expr "! ({peer})"\nRewriteRule "^{mount}$" "-" [F]\n' if peer else "")
    template = (Path(__file__).resolve().parents[1] / "resources/templates/onlyoffice/proxy.conf").read_text()
    return template.format(
        mount=mount, public=base + backend + "/", authority=urlsplit(base).netloc,
        origin=f"http://{address}:8081", root_guard=root_guard,
        authorization=f'Require expr "{peer}"' if peer else "Require all granted",
        redirect_prefix=document_redirect_prefix(backend, address, 8081), private_path=DOCUMENT_PRIVATE_PATH,
    )


def apache_code_proxy(base_url, address, *, authorization=None):
    # Keep CODE's service_root and its escaped WOPI URL. The later location
    # section denies private endpoints even on an otherwise authorized route.
    base = public_base_url(base_url)
    authority = urlsplit(base).netloc
    backend = f"http://{address}:8081/collabora/"
    redirect = "/collabora/" if authorization is None else base + "collabora/"
    return ('# Included inside the existing NC VirtualHost; CODE service_root=/collabora.\n'
            'AllowEncodedSlashes NoDecode\n'
            f'RedirectMatch 308 ^/collabora$ {redirect}\n'
            f'<Location /collabora/>\n    {authorization or "Require all granted"}\n'
            '    RequestHeader set X-Forwarded-Proto "https"\n'
            f'    RequestHeader set X-Forwarded-Host "{authority}"\n'
            '    RequestHeader unset X-Forwarded-Prefix\n    ProxyAddHeaders Off\n</Location>\n'
            f'ProxyPass /collabora/ {backend} nocanon upgrade=websocket timeout=3600\n'
            f'ProxyPassReverse /collabora/ {backend}\n'
            f'<LocationMatch "(?i)^/collabora/{_CODE_DENY}">\n'
            '    Require all denied\n</LocationMatch>\n')


def apache_office_denials(backend="none"):
    """App-vhost fragment reserving all unselected office namespaces."""
    if backend not in (*OFFICE_PREFIXES, "none"):
        raise ValueError("Unknown office backend")
    unselected = "|".join(name for name in OFFICE_PREFIXES if name != backend)
    return (f'<LocationMatch "^/(?:{unselected})(?:/|$)">\n'
            '    Require all denied\n</LocationMatch>\n')


def render_apache_office(backend, public_url, address=None, *, trusted_proxy_networks=()):
    """Render one fresh app-vhost include for the selected office profile."""
    closed = apache_office_denials(backend)
    if backend == "none":
        return closed

    address = ipaddress.IPv4Address(address)
    if address.is_loopback or address.is_multicast or address.is_reserved or address.packed[0] == 0:
        raise ValueError("Office proxy requires a usable guest address")
    peers = None
    if trusted_proxy_networks:
        from .recipe import trusted_proxy_networks as canonical_peers
        # The app catch-all also admits private callback peers; office proxy
        # routes must admit only the physical peers of the HTTPS frontend.
        peers = " || ".join(
            f"%{{CONN_REMOTE_ADDR}} -ipmatch '{net}'" for net in canonical_peers(list(trusted_proxy_networks)))
    # Fresh adapters use a fixed HTTPS redirect rather than reconstructing
    # the scheme and authority from the possibly HTTP backend request.
    if backend == "collabora":
        authorization = f'Require expr "{peers}"' if peers else "Require all granted"
        return closed + apache_code_proxy(public_url, address, authorization=authorization)
    if peers:
        peers = f"({peers}) && %{{CONN_REMOTE_ADDR}} != '{address}'"
    return closed + _apache_document_proxy(backend, public_url, address, peer=peers)
