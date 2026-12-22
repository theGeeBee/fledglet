"""Public HaRP data-plane fragments; AppAPI controls the VM directly."""

import ipaddress
from urllib.parse import urlsplit

from .client_push import apache_forwarded_for
from .harp_vm import HTTP_PORT
from .office_config import public_base_url
from .recipe import trusted_proxy_networks as canonical_peers


PREFIX = "/exapps/"
DENY_MARKER = "Nextcloud HaRP public route boundary"
# HaRP v0.4.8 uses the same listener for ExApps and the reserved app_api
# control namespace. Require a literal app ID in both the raw and normalized
# paths, excluding that namespace regardless of case. The suffix belongs to
# the ExApp: do not impose an installer method or subroute allowlist.
PUBLIC_APP = rf"{PREFIX}(?!(?i:app_api)(?![A-Za-z0-9_-]))[A-Za-z0-9_-]+"
# The public side never carries the Docker Engine selector. AppAPI does send
# its authenticated lifecycle requests through ordinary ExApp URLs; HaRP checks
# the shared key on those requests and removes it before forwarding upstream.
# These headers must not be stripped on the allowed ExApp path. The reserved
# app_api control path is denied both before and after URL normalization.
CONTROL_HEADERS = ("Docker-Engine-Port",)
# AppAPI 35 ExAppService::getExAppFreePort allocates 23000–23999;
# HarpService::getExAppHost returns 127.0.0.1 for the managed FRP topology.
# Do not let an authenticated app-path request choose a Docker or agent port.
FRP_APP_PORT = r"23[0-9]{3}"
def proxy_settings(address, public_url, *, trusted_proxy_networks=()):
    """Validate and share only public, configuration-safe interpolation values."""
    authority = urlsplit(public_base_url(public_url)).netloc
    address = ipaddress.IPv4Address(address)
    if address.is_loopback or address.is_multicast or address.is_reserved or address.packed[0] == 0:
        raise ValueError("HaRP proxy requires a usable guest address")
    peers = canonical_peers(list(trusted_proxy_networks)) if trusted_proxy_networks else ()
    return f"http://{address}:{HTTP_PORT}", authority, peers


def render_apache(address, public_url, *, trusted_proxy_networks=()):
    """Apache application VirtualHost only; no control URL or key is proxied."""
    upstream, authority, networks = proxy_settings(address, public_url, trusted_proxy_networks=trusted_proxy_networks)
    authorization = (
        f"%{{REQUEST_URI}} =~ m#^{PUBLIC_APP}(?:/|$)# && "
        rf"%{{THE_REQUEST}} =~ m#^[^ \t]+ {PUBLIC_APP}"
        r"(?:/[^? \t]*)?(?:[?][^ \t]*)? HTTP/[0-9.]+$#"
    )
    source = '    RequestHeader set X-Forwarded-For "expr=%{CONN_REMOTE_ADDR}"\n'
    if networks:
        peers = " || ".join(f"%{{CONN_REMOTE_ADDR}} -ipmatch '{n}'" for n in networks)
        authorization += f" && ({peers}) && {apache_forwarded_for()}"
        source = ""
    stripped = CONTROL_HEADERS + (
        "Forwarded", "X-Real-IP", "X-Client-IP", "Client-IP", "True-Client-IP", "CF-Connecting-IP",
        "X-Forwarded-Port", "X-Forwarded-Prefix", "CloudFront-Forwarded-Proto", "X-Forwarded-Server",
    )
    frp = f"req('Ex-App-Host') == '127.0.0.1' && req('Ex-App-Port') =~ m#^{FRP_APP_PORT}$#"
    return (
        "# Nextcloud application VirtualHost only; Docker control stays private.\n"
        '<LocationMatch "^/exapps(?:/|$)">\n'
        f'    Require expr "{authorization}"\n'
        '    ProxyPreserveHost On\n'
        '    ProxyAddHeaders Off\n'
        + "".join(f"    RequestHeader unset {header}\n" for header in stripped)
        + f'    RequestHeader unset Harp-Shared-Key "expr=!({frp})"\n'
        + f'    RequestHeader unset Ex-App-Port "expr=!({frp})"\n'
        + f'    RequestHeader unset Ex-App-Host "expr=!({frp})"\n'
        + f'    RequestHeader set Ex-App-Port "expr=%{{req:Ex-App-Port}}" "expr={frp}"\n'
        + f'    RequestHeader set Ex-App-Host "127.0.0.1" "expr={frp}"\n'
        + source
        + f'    RequestHeader set Host "{authority}"\n'
        + f'    RequestHeader set X-Forwarded-Host "{authority}"\n'
        + '    RequestHeader set X-Forwarded-Proto "https"\n'
        + '</LocationMatch>\n'
        # A local rejection, not a ping routed to HaRP (and its ban counters).
        + '<LocationMatch "^/exapps$">\n'
        + '    Require all denied\n'
        + f'    ErrorDocument 403 "{DENY_MARKER}"\n'
        + '</LocationMatch>\n'
        + f"ProxyPass {PREFIX} {upstream}{PREFIX} upgrade=websocket timeout=1800\n"
        + f"ProxyPassReverse {PREFIX} {upstream}{PREFIX}\n"
    )
