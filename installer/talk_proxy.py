"""Pure, positive-allowlist Apache routing for signaling 2.1.1, never secrets."""

from .client_push import apache_forwarded_for
from .recipe import trusted_proxy_networks as canonical_peers
from .talk import TalkConfig


PREFIX = "/standalone-signaling"
ROOM = r"[A-Za-z0-9_-]{1,255}"


def render_proxy(public: TalkConfig, *, trusted_proxy_networks=()) -> str:
    """Include only in the selected NC application vhost; no catch-all proxy.

    Raw request-line validation also rejects encoded separators/traversal before
    a normalized Apache path could match. Room POST authentication remains the
    signaling daemon's HMAC contract; this fragment does not supply credentials.
    """
    if not isinstance(public, TalkConfig):
        raise ValueError("Talk proxy requires validated application settings")
    public.__post_init__()

    authorization = (
        f"((%{{REQUEST_METHOD}} == 'GET' && %{{REQUEST_URI}} == '{PREFIX}/api/v1/welcome') || "
        f"(%{{REQUEST_METHOD}} == 'POST' && %{{REQUEST_URI}} =~ m#^{PREFIX}/api/v1/room/{ROOM}$#) || "
        f"(%{{REQUEST_METHOD}} == 'GET' && %{{REQUEST_URI}} == '{PREFIX}/spreed' && "
        "tolower(req('Upgrade')) == 'websocket')) && "
        f"(%{{THE_REQUEST}} =~ m#^[A-Z]+ {PREFIX}/(?:spreed|api/v1/welcome|api/v1/room/{ROOM})"
        r"(?:\?[^ \t]*)? HTTP/[0-9.]+$#)"
    )
    headers = "    RequestHeader unset X-Forwarded-For\n"
    if trusted_proxy_networks:
        networks = canonical_peers(list(trusted_proxy_networks))
        peers = " || ".join(f"%{{CONN_REMOTE_ADDR}} -ipmatch '{n}'" for n in networks)
        authorization += f" && ({peers}) && {apache_forwarded_for()}"
        headers = ""
    else:
        headers += '    RequestHeader set X-Forwarded-For "expr=%{CONN_REMOTE_ADDR}"\n'

    return (
        '# Include only inside the selected Nextcloud application VirtualHost.\n'
        f'<LocationMatch "^{PREFIX}(?:/|$)">\n'
        '    ProxyPreserveHost On\n'
        '    ProxyAddHeaders Off\n'
        '    RequestHeader unset Forwarded\n'
        '    RequestHeader unset X-Real-IP\n'
        '    RequestHeader unset X-Client-IP\n'
        '    RequestHeader unset Client-IP\n'
        '    RequestHeader unset True-Client-IP\n'
        '    RequestHeader unset CF-Connecting-IP\n'
        + headers + f'    Require expr "{authorization}"\n'
        '</LocationMatch>\n'
        # Exact WebSocket rule FIRST. No prefix ProxyPass can reach stats,
        # serverinfo, metrics, debug or the daemon's TURN credentials API.
        # Apache appends the original URI when the target has no backreference.
        # Capture only these fixed allowlisted paths to preserve exact mapping.
        f'ProxyPassMatch "^{PREFIX}/(spreed)$" "ws://{public.talk_ip}:8080/$1"\n'
        f'ProxyPassMatch "^{PREFIX}/(api/v1/welcome)$" "http://{public.talk_ip}:8080/$1"\n'
        f'ProxyPassMatch "^{PREFIX}/api/v1/room/({ROOM})$" "http://{public.talk_ip}:8080/api/v1/room/$1"\n'
    )
