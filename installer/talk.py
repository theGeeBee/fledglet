"""Public Talk settings and the private configure input."""
from __future__ import annotations

from dataclasses import dataclass, fields
import ipaddress
import json
import re
from typing import Mapping
from urllib.parse import urlsplit


class TalkError(ValueError):
    """Deliberately value-free error: callers must not print secret inputs."""


REQUIRED_FEATURES = frozenset({
    "audio-video-permissions", "federation", "incall-all", "hello-v2",
    "switchto", "mcu",
})
SERVICES = ("nats", "janus", "turnserver", "ncs_signaling")
SECRET_KEYS = frozenset({
    "talk_signaling_secret", "talk_turn_secret", "talk_session_hashkey",
    "talk_session_blockkey",
})
CONFIGURE_STDIN_LIMIT = 1024

# Explicit ranges rather than interpreter-dependent is_private alone. IPv6
# peer relay is entirely denied (this profile offers IPv4 only).
DENIED_PEER_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4", "::/0",
))


def _ipv4(value: object, *, unicast: bool = False) -> str:
    if not isinstance(value, str):
        raise TalkError("Talk requires explicit IPv4 addresses.")
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise TalkError("Invalid Talk IPv4 address.") from None
    if unicast and (address.is_loopback or address.is_multicast or address.is_link_local
                    or address.is_reserved or address.packed[0] == 0):
        raise TalkError("Talk requires a usable unicast IPv4 address.")
    return str(address)


@dataclass(frozen=True)
class TalkConfig:
    """Explicit public Talk selection, independent of the guest manager.

    Parent must supply the resolved HTTPS route separately to networking. This
    component never resolves DNS or rewrites backend HTTPS to private HTTP.
    """

    talk_ip: str
    talk_gateway: str
    nextcloud_ip: str
    backend_url: str
    # Media address advertised to clients; it can be private on a LAN or VPN.
    talk_public_ip: str
    talk_turn_port: int = 3478
    talk_media_port_min: int = 20000
    talk_media_port_max: int = 20999
    talk_relay_port_min: int = 30000
    talk_relay_port_max: int = 30999
    office_ip: str = ""
    # Explicit host/public/management endpoints to forbid as relay peers.
    forbidden_peer_ips: tuple[str, ...] = ()
    talk_media_hostname: str = ""
    talk_media_ip: str = ""

    def __post_init__(self) -> None:
        endpoints = [_ipv4(self.talk_ip, unicast=True), _ipv4(self.nextcloud_ip, unicast=True)]
        if self.talk_gateway != "":
            endpoints.append(_ipv4(self.talk_gateway, unicast=True))
        _ipv4(self.talk_public_ip, unicast=True)
        if not isinstance(self.talk_media_hostname, str) or (self.talk_media_hostname and (
                not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
                                 self.talk_media_hostname)
                or re.fullmatch(r"[0-9.]+", self.talk_media_hostname))):
            raise TalkError("Talk media hostname must be a canonical DNS name.")
        if self.talk_media_ip not in ("", self.talk_ip):
            endpoints.append(_ipv4(self.talk_media_ip, unicast=True))
        if not isinstance(self.office_ip, str):
            raise TalkError("Invalid optional office endpoint.")
        if self.office_ip:
            endpoints.append(_ipv4(self.office_ip, unicast=True))
        if len(set(endpoints)) != len(endpoints):
            raise TalkError("Talk endpoint identities overlap.")
        if not isinstance(self.forbidden_peer_ips, tuple):
            raise TalkError("Talk forbidden peers must be an immutable address tuple.")
        for value in self.forbidden_peer_ips:
            _ipv4(value)
        if self.media_bind_ip in self.forbidden_peer_ips:
            raise TalkError("Own Talk peer exception conflicts with a forbidden endpoint.")
        for name in ("talk_turn_port", "talk_media_port_min", "talk_media_port_max",
                     "talk_relay_port_min", "talk_relay_port_max"):
            value = getattr(self, name)
            if type(value) is not int or not 1024 <= value <= 65535:
                raise TalkError("Talk ports must be unprivileged integer ports.")
        ranges = ((self.talk_media_port_min, self.talk_media_port_max),
                  (self.talk_relay_port_min, self.talk_relay_port_max))
        if any(lo > hi for lo, hi in ranges):
            raise TalkError("Talk port range is reversed.")
        if max(ranges[0][0], ranges[1][0]) <= min(ranges[0][1], ranges[1][1]):
            raise TalkError("Talk media and relay ranges overlap.")
        # TCP controls and the UDP/TCP TURN listener must never collide locally.
        if self.talk_turn_port in (4222, 8080, 8188) or any(
            lo <= self.talk_turn_port <= hi for lo, hi in ranges
        ):
            raise TalkError("Talk TURN listener collides with a local service/range.")
        if not isinstance(self.backend_url, str) or not re.fullmatch(
            r"https://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?", self.backend_url
        ):
            raise TalkError("Talk backend must be an explicit canonical HTTPS origin.")
        try:
            url = urlsplit(self.backend_url)
            port = url.port
        except ValueError:
            raise TalkError("Invalid Talk backend HTTPS authority.") from None
        host = url.hostname or ""
        if not host or len(host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p)
                           for p in host.split(".")) or (port is not None and port == 0):
            raise TalkError("Invalid Talk backend hostname or port.")

    @property
    def realm(self) -> str:
        return urlsplit(self.backend_url).hostname or ""

    @property
    def signaling_url(self) -> str:
        return self.backend_url + "/standalone-signaling/"

    @property
    def turn_authority(self) -> str:
        return f"{self.talk_media_hostname or self.talk_public_ip}:{self.talk_turn_port}"

    @property
    def media_bind_ip(self) -> str:
        return self.talk_media_ip or self.talk_ip

    def to_dict(self) -> dict[str, object]:
        """Only explicit media settings belong in the serialized worker frame."""
        return {f.name: getattr(self, f.name) for f in fields(self)
                if f.name not in ("talk_media_hostname", "talk_media_ip") or getattr(self, f.name)}


def normalize_public(values: Mapping[str, object]) -> TalkConfig:
    """Strict public-only schema for the jail worker."""
    if not isinstance(values, Mapping) or set(values) - {f.name for f in fields(TalkConfig)}:
        raise TalkError("Unknown Talk public settings.")
    clean = dict(values)
    if "talk_media_ip" in clean and not clean["talk_media_ip"]:
        raise TalkError("An explicit Talk media binding requires an IPv4 address.")
    if "forbidden_peer_ips" in clean and isinstance(clean["forbidden_peer_ips"], list):
        clean["forbidden_peer_ips"] = tuple(clean["forbidden_peer_ips"])
    try:
        return TalkConfig(**clean)
    except (TypeError, AttributeError):
        raise TalkError("Incomplete or invalid Talk public settings.") from None


@dataclass(frozen=True, repr=False)
class TalkSecrets:
    talk_signaling_secret: str
    talk_turn_secret: str
    talk_session_hashkey: str
    talk_session_blockkey: str

    def __post_init__(self) -> None:
        values = (self.talk_signaling_secret, self.talk_turn_secret, self.talk_session_hashkey)
        if any(not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v) for v in values):
            raise TalkError("Talk shared/session secrets require random 64-hex values.")
        if (not isinstance(self.talk_session_blockkey, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{32}", self.talk_session_blockkey)):
            raise TalkError("Talk encryption key requires exactly 32 URL-safe ASCII bytes.")
        if len(set(values)) != 3:
            raise TalkError("Talk secrets must be distinct.")


def normalize_secrets(values: Mapping[str, object]) -> TalkSecrets:
    """Accept only the phase subset, never the complete host secret bundle."""
    if not isinstance(values, Mapping) or set(values) != SECRET_KEYS:
        raise TalkError("Talk configure requires exactly its four phase-specific secrets.")
    return TalkSecrets(**values)


def configure_stdin(secrets: TalkSecrets) -> str:
    """Encode the four configure secrets for a private text-mode runner."""
    if not isinstance(secrets, TalkSecrets):
        raise TalkError("Validated Talk configure secrets are required.")
    secrets.__post_init__()
    # Field names and validated values are ASCII and fit the worker's bound.
    return json.dumps({key: getattr(secrets, key) for key in sorted(SECRET_KEYS)},
                      separators=(",", ":"))


def runtime_public(public: TalkConfig) -> dict[str, object]:
    """Public settings consumed by the independent Talk jail worker."""
    if not isinstance(public, TalkConfig):
        raise TalkError("Validated Talk public settings are required.")
    public.__post_init__()
    return {"talk": public.to_dict()}


def check_capabilities(features: object, *, janus_connected: bool) -> tuple[str, ...]:
    """No welcome-only readiness. Actual Janus connection evidence is required.

    This checks already-observed facts, not sockets/media/TURN reachability.
    Parent must obtain janus_connected from the reviewed native SFU probe.
    """
    if not isinstance(features, (list, tuple, set, frozenset)) or any(
        not isinstance(v, str) for v in features
    ):
        raise TalkError("Invalid observed Talk capability list.")
    if not REQUIRED_FEATURES.issubset(features):
        raise TalkError("Required Talk signaling/MCU capability is absent.")
    if janus_connected is not True:
        raise TalkError("Talk Janus media gateway is not confirmed connected.")
    return () if "changed-users" in features else ("Optional signaling feature changed-users is absent.",)


def rc_settings() -> dict[str, dict[str, str]]:
    """Public reviewed rc settings; enable remains NO until parent acceptance.

    rc.subr supplies janus_user/chdir; the packaged rc script otherwise runs
    Janus as root. Precreate /var/log/janus.log for cloudjanus and its private
    runtime directory before starting; do not replace the native rc script.
    """
    return {
        "cloud_talk_runtime": {"cloud_talk_runtime_enable": "NO"},
        # FreeBSD's single -s still opens UDP; double -s has no network socket.
        "syslogd": {"syslogd_flags": "-ss"},
        # The packaged daemon supervisor must not retain jail(8)'s stdio.
        # NATS itself logs to the configured native log file.
        "nats": {"nats_enable": "NO", "nats_user": "nats", "nats_group": "nats", "nats_flags": "-f",
                 "nats_options": "-c /usr/local/etc/nats.conf"},
        "janus": {"janus_enable": "NO", "janus_user": "cloudjanus",
                  "janus_chdir": "/var/run/cloud-janus",
                  "janus_config_dir": "/usr/local/etc/janus",
                  "janus_conf": "/usr/local/etc/janus/janus.jcfg"},
        "turnserver": {"turnserver_enable": "NO", "turnserver_user": "_turnserver",
                       "turnserver_group": "_turnserver",
                       "turnserver_config": "/usr/local/etc/turnserver.conf"},
        "ncs_signaling": {"ncs_signaling_enable": "NO",
                          "ncs_signaling_config": "/usr/local/etc/ncs/server.conf"},
    }
