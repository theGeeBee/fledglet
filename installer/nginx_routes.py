"""Pure Nginx includes for the Nextcloud frontend's selected integrations."""

import ipaddress
from urllib.parse import urlsplit

from .client_push import public_endpoint
from .office_config import DOCUMENT_PRIVATE_PATH, document_redirect_prefix, public_base_url


_OFFICE_PREFIXES = ("onlyoffice", "eurooffice", "collabora")
_CODE_DENY = (
    r"(?:browser/(?:[^/]+/)?admin(?:\.html)?|cool/(?:adminws|convert-to|insertfile|"
    r"getMetrics|extract-document-structure|transform-document-structure|render-search-result))(?:/|$)"
)
_IDENTITY_HEADERS = (
    "Forwarded", "X-Real-IP", "X-Client-IP", "Client-IP", "True-Client-IP", "CF-Connecting-IP",
)
_PUSH_CALLBACK = r"/index\.php/apps/notify_push/(?:uid|test/(?:cookie|remote))"


def _peer_acl(networks):
    """Authenticate the physical peer; the app listener must not enable realip."""
    peers = [ipaddress.IPv4Network(value) for value in networks]
    if (not peers or len(set(peers)) != len(peers)
            or any(n.prefixlen == 0 or n.is_loopback or n.is_multicast or n.is_link_local
                   or n.network_address.is_unspecified for n in peers)):
        raise ValueError("Nginx routes require explicit external frontend networks")
    return "".join(f"    allow {peer};\n" for peer in peers) + "    deny all;\n"


def _push_peers(config):
    if config.tls_mode == "external":
        return _peer_acl(config.proxy_networks)
    if config.tls_mode in ("acme", "provided") and not config.proxy_networks:
        return ""
    raise ValueError("Nginx routes require direct TLS or an explicitly trusted external frontend")


def _proxy_headers(host, *, upgrade=False, source="", forwarded_host=None):
    # proxy_set_header is inherited only as a group: set every required header
    # here. Other request headers (Authorization[JWT], Talk HMAC/Date/etc.)
    # continue through unchanged.
    omitted = '""'
    text = (
        "    proxy_http_version 1.1;\n"
        f"    proxy_set_header Host {host};\n"
        "    proxy_set_header X-Forwarded-Proto https;\n"
        f"    proxy_set_header X-Forwarded-Host {forwarded_host or omitted};\n"
        '    proxy_set_header X-Forwarded-Prefix "";\n'
        '    proxy_set_header X-Forwarded-Port "";\n'
        '    proxy_set_header CloudFront-Forwarded-Proto "";\n'
        f"    proxy_set_header X-Forwarded-For {source or omitted};\n"
        + "".join(f'    proxy_set_header {header} "";\n' for header in _IDENTITY_HEADERS)
    )
    if not upgrade:
        return text + '    proxy_set_header Upgrade "";\n    proxy_set_header Connection close;\n'
    # The only supported upgrade is WebSocket. Plain HTTP takes the same route
    # where supported without asking the backend to switch protocols.
    return text + (
        '    set $cloud_route_upgrade "";\n'
        '    set $cloud_route_connection close;\n'
        '    if ($http_upgrade ~* "^websocket$") {\n'
        '        set $cloud_route_upgrade websocket;\n'
        '        set $cloud_route_connection upgrade;\n'
        '    }\n'
        '    proxy_set_header Upgrade $cloud_route_upgrade;\n'
        '    proxy_set_header Connection $cloud_route_connection;\n'
    )


def _identity_proxy(public_url, peers, *, upgrade=False):
    external = bool(peers)
    if external:
        # The http-context policy derives this only from a trusted physical
        # peer carrying a single, parseable address. No DNS or XFF chain.
        peers += '    if ($cloud_forwarded_for = "") { return 403; }\n'
    return peers + _proxy_headers(
        "$http_host", upgrade=upgrade,
        forwarded_host=urlsplit(public_base_url(public_url)).netloc,
        source="$cloud_forwarded_for" if external else "$remote_addr",
    )


def _reserved(path):
    return f"location = {path} {{ return 404; }}\nlocation ^~ {path}/ {{ return 404; }}\n"


def render_harp(address, public_url, *, trusted_proxy_networks=()):
    """App server context; only ExApp data traffic, never AppAPI control."""
    from .harp_routes import CONTROL_HEADERS, DENY_MARKER, FRP_APP_PORT, PREFIX as path, PUBLIC_APP, proxy_settings

    upstream, authority, networks = proxy_settings(address, public_url, trusted_proxy_networks=trusted_proxy_networks)
    peers = ""
    if networks:
        peers = "".join(f"    allow {peer};\n" for peer in networks) + (
            '    deny all;\n    if ($cloud_forwarded_for = "") { return 403; }\n')
    return (
        "# Nextcloud application server only; Docker control stays private.\n"
        f'location = {path.rstrip("/")} {{ return 403 "{DENY_MARKER}"; }}\n'
        f"location ^~ {path} {{\n"
        f'    if ($uri !~ "^{PUBLIC_APP}(?:/|$)") {{ return 404; }}\n'
        f'    if ($request_uri !~ "^{PUBLIC_APP}(?:/|[?]|$)") {{ return 404; }}\n'
        + peers
        + _proxy_headers(authority, upgrade=True, forwarded_host=authority,
                         source="$cloud_forwarded_for" if networks else "$remote_addr")
        + "".join(f'    proxy_set_header {header} "";\n' for header in CONTROL_HEADERS)
        + '    set $cloud_harp_key "";\n'
        + '    set $cloud_harp_host "";\n'
        + '    set $cloud_harp_port "";\n'
        + '    set $cloud_harp_target "$http_ex_app_host:$http_ex_app_port";\n'
        + f'    if ($cloud_harp_target ~ "^127[.]0[.]0[.]1:{FRP_APP_PORT}$") {{\n'
        + '        set $cloud_harp_key $http_harp_shared_key;\n'
        + '        set $cloud_harp_host 127.0.0.1;\n'
        + '        set $cloud_harp_port $http_ex_app_port;\n'
        + '    }\n'
        + '    proxy_set_header Harp-Shared-Key $cloud_harp_key;\n'
        + '    proxy_set_header Ex-App-Host $cloud_harp_host;\n'
        + '    proxy_set_header Ex-App-Port $cloud_harp_port;\n'
        + '    proxy_set_header X-Forwarded-Server "";\n'
        + "    proxy_read_timeout 1800s;\n"
        + "    proxy_buffering off;\n"
        # No proxy_pass URI: retain /exapps/ and the original escaped suffix.
        + f"    proxy_pass {upstream};\n"
        + f"    proxy_redirect {upstream}{path} https://{authority}{path};\n"
        + "}\n"
    )


def render_office(backend, public_url, address="", *, trusted_proxy_networks=()):
    """App server context; no incoming Host can change the public authority."""
    base = public_base_url(public_url)
    authority = urlsplit(base).netloc
    if backend not in (*_OFFICE_PREFIXES, "none"):
        raise ValueError("Unknown office backend")
    text = "# Nextcloud application server only; reserve unselected office paths.\n"
    text += "".join(_reserved(f"/{name}") for name in _OFFICE_PREFIXES if name != backend)
    if backend == "none":
        return text
    collabora = backend == "collabora"
    address = ipaddress.IPv4Address(address)
    upstream = f"http://{address}:8081"
    path = f"/{backend}"
    public = base + backend + "/"
    forwarded_host = authority if collabora else authority + path
    peers = _peer_acl(trusted_proxy_networks) if trusted_proxy_networks else ""
    root_guard = ""
    if peers and not collabora:
        # A rewrite-phase redirect must use the existing physical-peer geo;
        # an allow/deny block only runs in the later access phase.
        root_guard = (
            '    if ($cloud_external_peer = 0) { return 403; }\n'
            f'    if ($remote_addr = {address}) {{ return 403; }}\n'
        )
        peers = f"    deny {address};\n" + peers
    text += (
        f"location = {path} {{\n"
        + root_guard +
        f"    return 308 {public}$is_args$args;\n"
        "}\n"
        f"location ^~ {path}/ {{\n"
        + peers
    )
    if collabora:
        # Preserve CODE's service_root and the *original* escaped WOPI segment.
        # The normalized URI above is only for selecting/denying the route.
        text += (f'    if ($uri ~* "^{path}/{_CODE_DENY}") {{ return 403; }}\n'
                 f'    if ($request_uri !~ "^{path}/") {{ return 404; }}\n')
        redirect = f"    proxy_redirect {upstream}{path}/ {public};\n"
    else:
        text += f'    if ($uri ~ "^{path}/{DOCUMENT_PRIVATE_PATH}") {{ return 403; }}\n'
        text += "".join(f'    proxy_set_header X-Forwarded-{name} "";\n' for name in ("Server", "Scheme", "Ssl"))
        prefix = document_redirect_prefix(backend, address, 8081)
        redirect = f'    proxy_redirect "~{prefix}(.*)$" {public}$1;\n'
    return text + _proxy_headers(
        "$proxy_host", upgrade=True, forwarded_host=forwarded_host,
    ) + (
        "    proxy_read_timeout 3600s;\n"
        f"    proxy_pass {upstream}{'' if collabora else '/'};\n"
        + redirect +
        "}\n"
    )


def render_talk(public, *, trusted_proxy_networks=()):
    """App server context; only welcome, authenticated room POST, and /spreed."""
    from .talk import TalkConfig
    from .talk_proxy import PREFIX, ROOM

    if not isinstance(public, TalkConfig):
        raise ValueError("Expected validated Talk public settings")
    peers = _peer_acl(trusted_proxy_networks) if trusted_proxy_networks else ""
    upstream = f"http://{ipaddress.IPv4Address(public.talk_ip)}:8080"
    text = ("# Nextcloud application server only. The daemon validates room HMAC.\n"
            f"location = {PREFIX} {{ return 404; }}\n"
            f"location ^~ {PREFIX}/ {{\n"
            "    return 404;\n")
    for path, method, websocket in (
            ("/spreed", "GET", True), ("/api/v1/welcome", "GET", False),
            (f"/api/v1/room/{ROOM}", "POST", False)):
        room = method == "POST"
        location = f'~ "^{PREFIX}{path}$"' if room else f"= {PREFIX}{path}"
        inner = (
            f"location {location} {{\n"
            f'    if ($request_uri !~ "^{PREFIX}{path}(?:\\?.*)?$") {{ return 404; }}\n'
            f"    if ($request_method != {method}) {{ return 403; }}\n"
        )
        if websocket:
            inner += ('    if ($http_upgrade !~* "^websocket$") { return 403; }\n'
                      '    proxy_read_timeout 3600s;\n')
        inner += _identity_proxy(public.backend_url, peers, upgrade=websocket)
        if room:
            # A regex location cannot use a proxy_pass URI. Rewrite only the
            # already validated path, retaining the original query and body.
            inner += f'    rewrite "^{PREFIX}(/api/v1/room/{ROOM})$" $1 break;\n'
        inner += f"    proxy_pass {upstream}{'' if room else path};\n    proxy_redirect off;\n}}\n"
        text += "".join(f"    {line}\n" for line in inner.splitlines())
    return text + "}\n"


def render_push(config):
    """App server context; the daemon's callback route is not under /push/."""
    public_endpoint(config)
    peers = _push_peers(config)
    headers = _identity_proxy(config.public_url, peers)
    return (
        "# Nextcloud application server only.\n"
        "location = /push { return 404; }\n"
        "location = /push/ws {\n"
        '    if ($request_uri !~ "^/push/ws(?:\\?.*)?$") { return 404; }\n'
        "    if ($request_method != GET) { return 403; }\n"
        '    if ($http_upgrade !~* "^websocket$") { return 403; }\n'
        + _identity_proxy(config.public_url, peers, upgrade=True) +
        "    proxy_read_timeout 3600s;\n"
        "    proxy_pass http://127.0.0.1:7867/ws;\n"
        "}\n"
        "location ^~ /push/ {\n"
        + headers +
        "    proxy_pass http://127.0.0.1:7867/;\n"
        "}\n"
    )


def render_push_callback(config):
    """http context; a fixed loopback-only subset of the NC front controller."""
    public_endpoint(config)
    _push_peers(config)
    return (
        "server {\n"
        "    listen 127.0.0.1:7868;\n"
        "    server_name 127.0.0.1;\n"
        "    root /usr/local/www/nextcloud;\n"
        "    access_log off;\n"
        "    error_log /var/log/nginx/cloud-error.log emerg;\n"
        "    location / { return 404; }\n"
        f'    location ~ "^{_PUSH_CALLBACK}$" {{\n'
        f'        if ($request_uri !~ "^{_PUSH_CALLBACK}(?:\\?.*)?$") {{ return 404; }}\n'
        "        limit_except GET { deny all; }\n"
        "        allow 127.0.0.1;\n"
        "        deny all;\n"
        # Set SCRIPT_NAME/FILENAME explicitly; don't inherit public rewrite,
        # Host/proto or forwarded-for rules. Preserve daemon Authorization,
        # cookies, and its self-test XFF to the exact loopback trusted proxy.
        '        fastcgi_split_path_info "^(/index\\.php)(/apps/notify_push/.*)$";\n'
        "        fastcgi_param SCRIPT_FILENAME /usr/local/www/nextcloud/index.php;\n"
        "        fastcgi_param SCRIPT_NAME /index.php;\n"
        "        fastcgi_param PATH_INFO $fastcgi_path_info;\n"
        "        fastcgi_param DOCUMENT_ROOT $document_root;\n"
        "        fastcgi_param DOCUMENT_URI $document_uri;\n"
        "        fastcgi_param REQUEST_URI $request_uri;\n"
        "        fastcgi_param REQUEST_METHOD $request_method;\n"
        "        fastcgi_param QUERY_STRING $query_string;\n"
        "        fastcgi_param CONTENT_TYPE $content_type;\n"
        "        fastcgi_param CONTENT_LENGTH $content_length;\n"
        "        fastcgi_param SERVER_PROTOCOL $server_protocol;\n"
        "        fastcgi_param REQUEST_SCHEME $scheme;\n"
        "        fastcgi_param SERVER_NAME $server_name;\n"
        "        fastcgi_param SERVER_ADDR $server_addr;\n"
        "        fastcgi_param SERVER_PORT $server_port;\n"
        "        fastcgi_param REMOTE_ADDR $remote_addr;\n"
        "        fastcgi_param REMOTE_PORT $remote_port;\n"
        "        fastcgi_param GATEWAY_INTERFACE CGI/1.1;\n"
        "        fastcgi_param REDIRECT_STATUS 200;\n"
        "        fastcgi_param HTTP_AUTHORIZATION $http_authorization if_not_empty;\n"
        "        fastcgi_param HTTP_X_FORWARDED_FOR $http_x_forwarded_for if_not_empty;\n"
        "        fastcgi_pass unix:/var/run/php-fpm/nextcloud.sock;\n"
        "    }\n"
        "}\n"
    )
