#!/usr/local/bin/python3
"""Fresh Talk jail configuration and local checks, called by talk.sh."""
from __future__ import annotations

import base64
from dataclasses import asdict
import grp
import hashlib
import http.client
import ipaddress
import json
import os
import platform
import pwd
import re
import secrets
import socket
import signal
import ssl
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from string import Template

sys.dont_write_bytecode = True  # Verify never creates payload __pycache__ files.


class InputError(ValueError):
    pass


# Fixed native destinations, with their templates and service groups.
DESTINATIONS = {
    "/usr/local/etc/ncs/server.conf": ("signaling.conf", "signaling"),
    "/usr/local/etc/nats.conf": ("nats.conf", "nats"),
    "/usr/local/etc/janus/janus.jcfg": ("janus.jcfg", "cloudjanus"),
    "/usr/local/etc/janus/janus.transport.websockets.jcfg": ("websockets.jcfg", "cloudjanus"),
    "/usr/local/etc/janus/janus.eventhandler.wsevh.jcfg": ("events.jcfg", "cloudjanus"),
    "/usr/local/etc/janus/janus.plugin.videoroom.jcfg": ("videoroom.jcfg", "cloudjanus"),
    "/usr/local/etc/turnserver.conf": ("turnserver.conf", "_turnserver"),
}
CONFIG_LIMIT = 16384
SERVICE_ORDER = ("nats", "janus", "turnserver", "ncs_signaling")
PAYLOAD = str(Path(__file__).absolute().parents[2])
CA_PAYLOAD_KEY = "tls/ca.pem"
CA_ANCHOR = "/usr/local/share/certs/cloud-talk-ca.pem"
CA_LIMIT = 1048576
ENV = {"PATH": "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin", "LC_ALL": "C"}


def native_command(argv, *, capture=False, timeout=15, umask=-1):
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, env=ENV, timeout=timeout, check=False, umask=umask)
    except (OSError, subprocess.TimeoutExpired):
        raise InputError(f"Native {argv[0]} failed or timed out.") from None
    if result.returncode != 0:
        raise InputError(f"Native {argv[0]} did not succeed.")
    if capture:
        if len(result.stdout) > 1048576:
            raise InputError("Native Talk observation exceeds its bound.")
        return result.stdout.decode("utf-8", errors="strict")
    return None


def service_command(service: str, action: str) -> int:
    """Narrow, bounded native service action; output cannot become a secret log.

    Only parent-guarded callers may use these primitives. In particular no
    shell, inherited secret environment, stdin consumption or automatic enable.
    """
    if service not in SERVICE_ORDER or action not in ("onestart", "onestop", "onestatus"):
        raise InputError("Unsupported Talk service action.")
    try:
        path = "/usr/local/etc/rc.d/" + service
        protected_read(path)  # Missing script exit1 must NOT mean "stopped".
        if not os.stat(path, follow_symlinks=False).st_mode & stat.S_IXUSR:
            raise InputError("Required native Talk rc script is not executable.")
        binary = {"nats": "nats-server", "janus": "janus", "turnserver": "turnserver",
                  "ncs_signaling": "ncs-signaling"}[service]
        info = os.stat("/usr/local/bin/" + binary, follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or not info.st_mode & stat.S_IXUSR):
            raise InputError("Required native Talk executable protection changed.")
        result = subprocess.run(
            ["/usr/sbin/service", service, action],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={"PATH": "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"},
            timeout=15, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise InputError("Talk service command failed or exceeded its deadline.") from None
    return result.returncode


def stop_services(command=service_command) -> None:
    """Attempt every stop in reverse order; positively check each stopped state.

    Failure means caller must keep ingress unpublished and stop the owned jail;
    neither this primitive nor a readiness failure grants permission to proceed.
    """
    failed = False
    for service in reversed(SERVICE_ORDER):
        try:
            command(service, "onestop")
            # rc.subr onestatus: 0 running, 1 not running. Any other status is
            # an uncertain check, not stopped. Stop exit alone is not proof.
            if command(service, "onestatus") != 1:
                failed = True
        except InputError:
            failed = True
    if failed:
        raise InputError("Talk shutdown is unconfirmed; keep ingress closed and stop the owned jail.")


def start_for_probe(probe, command=service_command) -> None:
    """Start in dependency order and stop on failed local observations."""
    if not callable(probe):
        raise InputError("A native Talk observation probe is required.")
    try:
        for service in SERVICE_ORDER:
            if command(service, "onestart") != 0:
                raise InputError(f"Talk service {service} failed to start.")
            deadline = time.monotonic() + 15
            while command(service, "onestatus") != 0:
                if time.monotonic() >= deadline:
                    raise InputError(f"Talk service {service} did not become running before its deadline.")
                time.sleep(0.2)
        if probe() is not True:
            raise InputError("Talk native observations are not ready.")
    except BaseException as error:
        # Even cancellation must attempt every owned service stop. Never emit
        # the probe's exception: it may contain a response/config/credential.
        try:
            stop_services(command)
        except InputError:
            raise InputError("Talk startup/probe failed and shutdown is unconfirmed; stop the owned jail.") from None
        reason = str(error) if type(error) is InputError else "Talk startup or local protocol check failed."
        raise InputError(reason + " Talk services are stopped.") from None


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError("Duplicate Talk JSON key.")
        result[key] = value
    return result


def read_secrets(stream):
    talk = _talk_module()
    limit = talk.CONFIGURE_STDIN_LIMIT
    raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise InputError("Talk configure input exceeds its bound.")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise InputError("Talk configure requires one UTF-8 JSON object.") from None
    try:
        return talk.normalize_secrets(value)
    except talk.TalkError as error:
        raise InputError(str(error)) from None


def _protected_directory(path: str) -> int:
    """Walk from / using descriptors; no symlink or service-writable parent."""
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.strip("/").split("/"):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=directory)
            os.close(directory)
            directory = child
            info = os.fstat(directory)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise InputError("Talk config parent must be root-owned and protected.")
        return directory
    except BaseException:
        os.close(directory)
        raise


def _atomic_config(directory: int, name: str, content: str, gid: int, mode=0o640, *, replace=True) -> None:
    """Per-file atomic, fsynced root:service 0640; NOT a multi-file transaction.

    Caller must stop all four services before replacing any configs and retain
    their disabled/unpublished state on partial failure. No input/exception is
    printed. Reject existing symlinks/special files rather than replacing them.
    """
    try:
        previous = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        previous = None
    if previous is not None and (not stat.S_ISREG(previous.st_mode) or previous.st_nlink != 1
                                 or previous.st_uid != 0 or previous.st_mode & 0o022):
        raise InputError("Unsafe existing Talk configuration file.")
    temporary = ".talk-" + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchown(stream.fileno(), 0, gid)
            stream.write(content.encode("utf-8"))
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        if replace:
            os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        else:
            os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def write_configs(configs: dict[str, str]) -> None:
    """Internal primitive only; not a substitute for stopped-service guards."""
    if os.geteuid() != 0 or set(configs) != set(DESTINATIONS):
        raise InputError("Talk config writer requires root and its fixed config set.")
    # Resolve every required service group before the first config mutation.
    group_names = {group for _, group in DESTINATIONS.values()}
    groups = {group: grp.getgrnam(group).gr_gid for group in group_names}
    descriptors = {}
    try:
        for path in DESTINATIONS:
            parent, _ = path.rsplit("/", 1)
            if parent not in descriptors:
                descriptors[parent] = _protected_directory(parent)
        for path, (_, group) in DESTINATIONS.items():
            parent, name = path.rsplit("/", 1)
            _atomic_config(descriptors[parent], name, configs[path], groups[group])
    finally:
        for directory in descriptors.values():
            os.close(directory)


def protected_read(path, limit=65536, *, private=False, private_mode=None, single_link=False, gid=None):
    parent, name = path.rsplit("/", 1)
    directory = _protected_directory(parent)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                    or info.st_size > limit
                    or (single_link and info.st_nlink != 1)
                    or (gid is not None and info.st_gid != gid)
                    or (private and stat.S_IMODE(info.st_mode) not in (0o400, 0o600))
                    or (private_mode is not None and stat.S_IMODE(info.st_mode) != private_mode)):
                raise InputError("Required Talk input protection changed.")
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise InputError("Required Talk input exceeds its bound.")
            return data
    finally:
        os.close(directory)


def atomic_public(path, content, *, mode=0o640):
    parent, name = path.rsplit("/", 1)
    directory = _protected_directory(parent)
    try:
        _atomic_config(directory, name, content, 0, mode, replace=False)
    finally:
        os.close(directory)


def _talk_module():
    # Fixed root-private payload, not PYTHONPATH or the invoking cwd. -I is used
    # by the shell. Every staged parent/file is protected before import.
    protected_read(PAYLOAD + "/installer/__init__.py")
    protected_read(PAYLOAD + "/installer/talk.py", 131072)
    if PAYLOAD not in sys.path:
        sys.path.insert(0, PAYLOAD)
    from installer import talk
    return talk


def load_public():
    raw = protected_read(PAYLOAD + "/runtime.json", private=True)
    value = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(value, dict) or set(value) != {"talk"}:
        raise InputError("Talk runtime requires its public application settings.")
    talk = _talk_module()
    try:
        public = talk.normalize_public(value["talk"])
    except talk.TalkError as error:
        raise InputError(str(error)) from None
    return public


def native_guard():
    if os.geteuid() != 0 or platform.system() != "FreeBSD" or platform.machine() != "amd64":
        raise InputError("Talk worker requires FreeBSD amd64 jail root.")
    if native_command(["/sbin/sysctl", "-n", "security.jail.jailed"], capture=True).strip() != "1":
        raise InputError("Talk worker refuses execution outside a jail.")
    if native_command(["/sbin/sysctl", "-n", "security.jail.vnet"], capture=True).strip() != "1":
        raise InputError("Talk worker requires its dedicated VNET namespace.")


def validate_certificates(data):
    """Public CERTIFICATE-only PEM bundle; never accept/print private material."""
    begin = b"-----BEGIN CERTIFICATE-----"
    blocks = data.split(b"-----END CERTIFICATE-----")
    if len(blocks) <= 1 or blocks[-1].strip():
        raise InputError("Talk CA input must contain only public PEM certificates.")
    for block in blocks[:-1]:
        marker, _, body = block.strip().partition(b"\n")
        if marker.rstrip() != begin or not re.fullmatch(rb"[A-Za-z0-9+/=\s]+", body):
            raise InputError("Talk CA input must contain only public PEM certificates.")
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=data.decode("ascii"))
    except (ValueError, UnicodeError, ssl.SSLError):
        raise InputError("Invalid public Talk CA X.509 certificate bundle.") from None


def read_ca_payload():
    path = PAYLOAD + "/" + CA_PAYLOAD_KEY
    try:
        data = protected_read(path, CA_LIMIT, private_mode=0o600)
    except FileNotFoundError:
        return None
    validate_certificates(data)
    return data


def install_ca_trust(data):
    """Add the selected public CA to this jail's native trusted roots."""
    if data is None:
        return
    secure_directory("/usr/local/share/certs", 0, 0, 0o755, preserve_existing=True)
    install_owned(CA_ANCHOR, data.decode("ascii"), mode=0o644, limit=CA_LIMIT)
    # Keep the jail's default trust paths. The actual HTTPS callback is checked
    # by integration, using the selected authority and private route.
    native_command(["/usr/sbin/certctl", "rehash"], timeout=60, umask=0o022)


def secure_directory(path, uid, gid, mode, *, preserve_existing=False):
    parent, name = path.rsplit("/", 1)
    descriptor = _protected_directory(parent)
    try:
        try:
            os.mkdir(name, mode, dir_fd=descriptor)
        except FileExistsError:
            if not preserve_existing:
                raise InputError(f"Talk directory already exists: {path}.") from None
            existing = _protected_directory(path)
            os.close(existing)
            return
        child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
        try:
            info = os.fstat(child)
            if info.st_uid not in (0, uid) or info.st_mode & 0o022:
                raise InputError("Talk directory ownership changed.")
            os.fchown(child, uid, gid)
            os.fchmod(child, mode)
        finally:
            os.close(child)
    finally:
        os.close(descriptor)


def service_accounts(*, create=False):
    users = pwd.getpwall()
    groups = grp.getgrall()
    if create:
        for lookup in (pwd.getpwnam, grp.getgrnam):
            try:
                lookup("cloudjanus")
            except KeyError:
                continue
            raise InputError("The dedicated cloudjanus account or group already exists.")
    result = {}
    names = ("nats", "signaling", "_turnserver") if create else ("nats", "signaling", "_turnserver", "cloudjanus")
    for name in names:
        try:
            account, group = pwd.getpwnam(name), grp.getgrnam(name)
        except KeyError:
            raise InputError("A required native package account/group is missing.") from None
        if (account.pw_uid == 0 or group.gr_gid == 0 or account.pw_gid != group.gr_gid
                or account.pw_shell not in ("/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/false")
                or not account.pw_passwd.startswith(("*", "!"))
                or set(os.getgrouplist(name, group.gr_gid)) != {group.gr_gid}
                or set(group.gr_mem) - {name}
                or any(entry.pw_name != name and
                       (entry.pw_gid == group.gr_gid or entry.pw_uid == account.pw_uid) for entry in users)
                or any(entry.gr_name != name and entry.gr_gid == group.gr_gid for entry in groups)):
            raise InputError("A Talk account has unexpected privileges or login access.")
        result[name] = (account.pw_uid, group.gr_gid)
        if name == "cloudjanus" and account.pw_dir != "/var/db/cloud-janus":
            raise InputError("Dedicated Janus home identity changed.")
    if create:
        # Never join a pre-existing group.
        native_command(["/usr/sbin/pw", "groupadd", "-n", "cloudjanus"])
        native_command(["/usr/sbin/pw", "useradd", "-n", "cloudjanus", "-g", "cloudjanus",
                        "-d", "/var/db/cloud-janus", "-s", "/usr/sbin/nologin", "-w", "no"])
        return service_accounts()
    return result


def install_owned(path, content, *, mode=0o640, limit=65536):
    """Create a native file, refusing to overwrite different existing content."""
    try:
        current = protected_read(path, limit)
    except FileNotFoundError:
        atomic_public(path, content, mode=mode)
        return
    info = os.stat(path, follow_symlinks=False)
    if current != content.encode("utf-8") or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != mode:
        raise InputError(f"Refusing to overwrite existing Talk file: {path}.")


def rc_fragment(settings):
    return "".join(f'{key}="{value}"\n' for key, value in settings.items())


def check_install_settings():
    """Before startup verify the settings that constrain the private stack."""
    for service, settings in _talk_module().rc_settings().items():
        for key, expected in settings.items():
            actual = native_command(["/usr/sbin/sysrc", "-n", "-s", service, key], capture=True).strip()
            if actual != expected:
                raise InputError(f"Effective installation setting {key} differs for {service}.")


def log_rotation_text():
    return ("# Native FreeBSD newsyslog: KiB thresholds; bounded retained archives.\n"
            "/var/log/janus.log cloudjanus:cloudjanus 640 5 10240 * JCR /usr/local/libexec/cloud-talk-log-reopen\n"
            "/var/log/turnserver/turnserver.log _turnserver:_turnserver 640 5 10240 * JCR /usr/local/libexec/cloud-talk-log-reopen\n")


def prepare():
    ca = read_ca_payload()
    check_fresh_configs()
    require_stopped()
    # FreeBSD pw useradd also touches and chowns the account's mail spool.
    for path in ("/var/db/cloud-janus", "/var/mail/cloudjanus", "/var/log/janus.log", "/var/log/nats",
                 "/var/log/turnserver", "/var/run/cloud-janus", "/var/run/turnserver"):
        try:
            os.stat(path, follow_symlinks=False)
        except FileNotFoundError:
            continue
        raise InputError(f"Talk runtime path already exists: {path}.")
    accounts = service_accounts(create=True)
    secure_directory("/etc/rc.conf.d", 0, 0, 0o755, preserve_existing=True)
    for service, settings in _talk_module().rc_settings().items():
        install_owned("/etc/rc.conf.d/" + service, rc_fragment(settings))
    install_ca_trust(ca)
    for path, user in (("/var/log/nats", "nats"),
                       ("/var/db/cloud-janus", "cloudjanus")):
        secure_directory(path, *accounts[user], 0o750)
    secure_directory("/var/log/turnserver", 0, accounts["_turnserver"][1], 0o750)
    # Native Janus rc has a fixed file log path. Create both logs exclusively;
    # a hardlink or an existing file must never have its owner changed.
    for path, user in (("/var/log/janus.log", "cloudjanus"), ("/var/log/turnserver/turnserver.log", "_turnserver")):
        parent, name = path.rsplit("/", 1)
        directory = _protected_directory(parent)
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640, dir_fd=directory)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
                    raise InputError("Unsafe native Talk log file.")
                os.fchown(fd, *accounts[user])
                os.fchmod(fd, 0o640)
            finally:
                os.close(fd)
        finally:
            os.close(directory)
    secure_directory("/usr/local/libexec", 0, 0, 0o755, preserve_existing=True)
    secure_directory("/usr/local/etc/newsyslog.conf.d", 0, 0, 0o755, preserve_existing=True)
    for name, path in (
        ("cloud-talk-log-reopen.sh", "/usr/local/libexec/cloud-talk-log-reopen"),
        ("cloud_talk_runtime.rc", "/usr/local/etc/rc.d/cloud_talk_runtime"),
    ):
        script = protected_read(PAYLOAD + "/resources/templates/talk/" + name).decode()
        install_owned(path, script, mode=0o555)
    install_owned("/usr/local/etc/newsyslog.conf.d/cloud-talk.conf", log_rotation_text())
    native_command(["/usr/sbin/service", "cloud_talk_runtime", "onestart"])
    # Double -s retains local syslog without opening its UDP socket.
    native_command(["/usr/sbin/service", "syslogd", "onerestart"])
    check_directories(accounts)


def check_directories(accounts):
    for path, user, root_owned in (("/var/run/cloud-janus", "cloudjanus", False),
                                 ("/var/run/turnserver", "_turnserver", False),
                                 ("/var/log/nats", "nats", False),
                                 ("/var/log/turnserver", "_turnserver", True),
                                 ("/var/db/cloud-janus", "cloudjanus", False)):
        parent, name = path.rsplit("/", 1)
        directory = _protected_directory(parent)
        try:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            try:
                info = os.fstat(child)
                if (info.st_uid != (0 if root_owned else accounts[user][0])
                        or info.st_gid != accounts[user][1] or stat.S_IMODE(info.st_mode) != 0o750):
                    raise InputError("Talk config/runtime/log/home directory protection changed.")
            finally:
                os.close(child)
        finally:
            os.close(directory)


MODULES = {
    "plugins": ({"libjanus_videoroom.so"}, {
        "libjanus_audiobridge.so", "libjanus_duktape.so", "libjanus_echotest.so",
        "libjanus_lua.so", "libjanus_nosip.so", "libjanus_recordplay.so", "libjanus_sip.so",
        "libjanus_streaming.so", "libjanus_textroom.so", "libjanus_videocall.so"}),
    "transports": ({"libjanus_websockets.so"}, {"libjanus_http.so", "libjanus_mqtt.so",
                    "libjanus_nanomsg.so", "libjanus_pfunix.so", "libjanus_rabbitmq.so"}),
    "events": ({"libjanus_wsevh.so"}, {"libjanus_gelfevh.so", "libjanus_mqttevh.so",
               "libjanus_nanomsgevh.so", "libjanus_rabbitmqevh.so", "libjanus_sampleevh.so"}),
    "loggers": (set(), {"libjanus_jsonlog.so"}),
}


def module_inventory():
    for directory, (required, disabled) in MODULES.items():
        path = "/usr/local/libexec/janus/" + directory
        descriptor = _protected_directory(path)
        os.close(descriptor)
        present = {entry.name for entry in os.scandir(path) if entry.name.endswith(".so")}
        if not required <= present or present - required - disabled:
            raise InputError("Required Janus modules missing or unknown modules installed.")
        for name in present:
            target = os.path.realpath(path + "/" + name)
            if os.path.dirname(target) != path:
                raise InputError("Janus module link escapes its native module directory.")
            info = os.stat(target, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise InputError("Janus module protection changed.")


def check_fresh_configs():
    """Only the untouched native package samples may be replaced."""
    for path in DESTINATIONS:
        try:
            current = protected_read(path, 131072, single_link=True)
        except FileNotFoundError:
            continue
        try:
            sample = protected_read(path + ".sample", 131072)
        except FileNotFoundError:
            sample = None
        if current != sample:
            raise InputError(f"Refusing to overwrite existing Talk configuration: {path}.")


def require_stopped():
    for service in SERVICE_ORDER:
        if service_command(service, "onestatus") != 1:
            raise InputError(f"Talk service {service} must be stopped before fresh configuration.")


def render_configs(public, private) -> dict[str, str]:
    """Render the reviewed jail-local templates with validated phase inputs."""
    denied = [f"denied-peer-ip={n.network_address}-{n.broadcast_address}"
              for n in _talk_module().DENIED_PEER_NETWORKS]
    peers = {
        public.talk_public_ip, public.talk_gateway, public.nextcloud_ip,
        public.talk_ip, public.office_ip, *public.forbidden_peer_ips,
    }
    peers.difference_update(("", public.media_bind_ip))
    denied.extend("denied-peer-ip=" + address for address in sorted(peers))
    janus_mapping = turn_mapping = ""
    if public.talk_public_ip != public.media_bind_ip:
        janus_mapping = f'    nat_1_1_mapping = "{public.talk_public_ip}"\n'
        turn_mapping = f"external-ip={public.talk_public_ip}/{public.media_bind_ip}\n"
    values = {
        **public.to_dict(), **asdict(private),
        "media_bind_ip": public.media_bind_ip, "realm": public.realm,
        "denied_peers": "\n".join(denied),
        "janus_mapping": janus_mapping, "turn_mapping": turn_mapping,
    }
    configs = {}
    for path, (template, _) in DESTINATIONS.items():
        text = protected_read(PAYLOAD + "/resources/templates/talk/" + template).decode("utf-8")
        content = Template(text).substitute(values)
        if len(content.encode("utf-8")) > CONFIG_LIMIT:
            raise InputError("Rendered Talk configuration exceeds its bound.")
        configs[path] = content
    return configs


def read_configured():
    """Check that the live files containing Talk settings are protected."""
    for path, (_, group) in DESTINATIONS.items():
        content = protected_read(path, CONFIG_LIMIT, single_link=True, private_mode=0o640,
                                 gid=grp.getgrnam(group).gr_gid)
        if not content:
            raise InputError("Talk configuration file is empty.")


def recv_exact(stream, length, deadline=None):
    if not 0 <= length <= 65536:
        raise InputError("Local Talk protocol response exceeds its bound.")
    result = bytearray()
    deadline = time.monotonic() + 3 if deadline is None else deadline
    while len(result) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise InputError("Local Talk protocol deadline expired.")
        stream.settimeout(remaining)
        part = stream.recv(length - len(result))
        if not part:
            raise InputError("Local Talk protocol connection closed early.")
        result.extend(part)
    return bytes(result)


def nats_probe():
    with socket.create_connection(("127.0.0.1", 4222), timeout=3) as stream:
        stream.settimeout(3)
        greeting = bytearray()
        deadline = time.monotonic() + 3
        while not greeting.endswith(b"\r\n") and len(greeting) <= 16384:
            greeting.extend(recv_exact(stream, 1, deadline))
        if len(greeting) > 16384 or not greeting.startswith(b"INFO "):
            raise InputError("NATS local greeting is invalid.")
        info = json.loads(greeting[5:])
        if info.get("auth_required", False) is not False:
            raise InputError("Loopback NATS unexpectedly requires authentication.")
        stream.sendall(b'CONNECT {"verbose":false,"pedantic":true}\r\nPING\r\n')
        if recv_exact(stream, 6, deadline) != b"PONG\r\n":
            raise InputError("NATS local PING failed.")


def websocket_frame(payload, mask):
    if len(mask) != 4 or len(payload) > 65535:
        raise InputError("Invalid bounded WebSocket probe frame.")
    header = bytes((0x81, 0x80 | len(payload))) if len(payload) < 126 else b"\x81\xfe" + struct.pack("!H", len(payload))
    return header + mask + bytes(value ^ mask[i % 4] for i, value in enumerate(payload))


def janus_probe(public):
    # One read-only Janus info request, no session/create/attach/admin call.
    with socket.create_connection(("127.0.0.1", 8188), timeout=3) as stream:
        stream.settimeout(3)
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        request = ("GET / HTTP/1.1\r\nHost: 127.0.0.1:8188\r\nUpgrade: websocket\r\n"
                   "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                   "Sec-WebSocket-Protocol: janus-protocol\r\nSec-WebSocket-Key: " + key + "\r\n\r\n")
        stream.sendall(request.encode("ascii"))
        header = bytearray()
        deadline = time.monotonic() + 3
        while not header.endswith(b"\r\n\r\n") and len(header) <= 8192:
            header.extend(recv_exact(stream, 1, deadline))
        lines = bytes(header).decode("ascii").split("\r\n")
        headers = {}
        for line in lines[1:]:
            if line:
                name, value = line.split(":", 1)
                name = name.lower()
                if name in headers:
                    raise InputError("Duplicate Janus handshake header.")
                headers[name] = value.strip()
        expected = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        if (len(header) > 8192 or lines[0].split(" ")[:2] != ["HTTP/1.1", "101"]
                or headers.get("sec-websocket-accept") != expected
                or headers.get("sec-websocket-protocol") != "janus-protocol"
                or headers.get("upgrade", "").lower() != "websocket"
                or "upgrade" not in [v.strip() for v in headers.get("connection", "").lower().split(",")]):
            raise InputError("Janus WebSocket upgrade validation failed.")
        transaction = secrets.token_hex(12)
        stream.sendall(websocket_frame(json.dumps({"janus": "info", "transaction": transaction}).encode(), secrets.token_bytes(4)))
        first, second = recv_exact(stream, 2, deadline)
        if first != 0x81 or second & 0x80 or second & 0x7f == 127:
            raise InputError("Unexpected Janus WebSocket probe frame.")
        length = second & 0x7f
        if length == 126:
            length = struct.unpack("!H", recv_exact(stream, 2, deadline))[0]
        info = json.loads(recv_exact(stream, length, deadline))
        if (info.get("janus") != "server_info" or info.get("transaction") != transaction
                or not isinstance(info.get("version_string"), str) or not info["version_string"]
                or info.get("local-ip") != public.media_bind_ip
                or set(info.get("plugins", {})) != {"janus.plugin.videoroom"}
                or set(info.get("transports", {})) != {"janus.transport.websockets"}
                or set(info.get("events", {})) != {"janus.eventhandler.wsevh"}):
            raise InputError("Janus native version/plugin/control evidence failed.")
        return info["version_string"]


def http_json(address, path):
    connection = http.client.HTTPConnection(address, 8080, timeout=3)
    try:
        connection.request("GET", path, headers={"Connection": "close"})
        response = connection.getresponse()
        data = response.read(65537)
        if response.status != 200 or len(data) > 65536:
            raise InputError("Local signaling observation failed or exceeded its bound.")
        return json.loads(data), response.getheader("X-Spreed-Signaling-Features", "")
    finally:
        connection.close()


def signaling_probe(public, janus_version):
    welcome, header = http_json(public.talk_ip, "/api/v1/welcome")
    info, _ = http_json(public.talk_ip, "/api/v1/serverinfo")
    if (not isinstance(welcome.get("version"), str) or not welcome["version"]
            or not isinstance(info.get("version"), str) or not info["version"]
            or welcome["version"].lstrip("v") != info["version"].lstrip("v")):
        raise InputError("Local signaling endpoints report inconsistent versions.")
    sfu = info.get("sfu", {})
    janus = sfu.get("janus", {})
    if (sfu.get("mode") != "janus" or janus.get("connected") is not True
            or janus.get("url") != "ws://127.0.0.1:8188" or janus.get("version") != janus_version
            or not janus.get("videoroom") or info.get("nats", {}).get("connected") is not True):
        raise InputError("Actual signaling Janus/VideoRoom/NATS connection evidence failed.")
    features = [part.strip() for part in header.split(",") if part.strip()]
    if not set(features) <= set(info.get("features", [])):
        raise InputError("Signaling observed capabilities disagree.")
    return _talk_module().check_capabilities(features, janus_connected=True)


def allocate_request(transaction):
    if len(transaction) != 12:
        raise InputError("Invalid TURN probe transaction.")
    # RFC5766 REQUESTED-TRANSPORT UDP; deliberately no username/integrity.
    return struct.pack("!HHI", 0x0003, 8, 0x2112A442) + transaction + b"\x00\x19\x00\x04\x11\x00\x00\x00"


def parse_stun(data, transaction):
    if len(data) < 20:
        raise InputError("Short native TURN challenge.")
    kind, length, cookie = struct.unpack("!HHI", data[:8])
    if (kind & 0xc000 or length % 4 or len(data) != 20 + length
            or cookie != 0x2112A442 or data[8:20] != transaction):
        raise InputError("Invalid bound STUN response header.")
    attributes, offset = {}, 20
    while offset < len(data):
        if offset + 4 > len(data):
            raise InputError("Malformed TURN attribute header.")
        key, size = struct.unpack("!HH", data[offset:offset + 4])
        offset += 4
        end = offset + size
        if end > len(data) or key in attributes:
            raise InputError("Malformed or duplicate TURN challenge attribute.")
        attributes[key] = data[offset:end]
        offset += (size + 3) & ~3
    if offset != len(data):
        raise InputError("Invalid padded STUN attribute bounds.")
    return kind, attributes


def validate_turn_challenge(data, transaction, realm):
    kind, attributes = parse_stun(data, transaction)
    error = attributes.get(0x0009, b"")
    if (kind != 0x0113 or len(error) < 4 or error[:4] != b"\x00\x00\x04\x01"
            or attributes.get(0x0014) != realm.encode("utf-8") or not attributes.get(0x0015)
            or 0x0016 in attributes):
        raise InputError("TURN unauthenticated Allocate was not denied with the expected realm/nonce.")


def turn_probe(public):
    for transport in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        transaction = secrets.token_bytes(12)
        request = allocate_request(transaction)
        with socket.socket(socket.AF_INET, transport) as stream:
            stream.settimeout(3)
            stream.connect((public.media_bind_ip, public.talk_turn_port))
            stream.sendall(request)
            if transport == socket.SOCK_DGRAM:
                response = stream.recv(65537)
            else:
                deadline = time.monotonic() + 3
                header = recv_exact(stream, 20, deadline)
                response = header + recv_exact(stream, struct.unpack("!H", header[2:4])[0], deadline)
            validate_turn_challenge(response, transaction, public.realm)


def parse_sockets(text):
    """FreeBSD15.1 sockstat -46nqw: UID COMMAND PID FD PROTO LOCAL FOREIGN."""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 7:
            raise InputError("Unexpected native sockstat observation format.")
        uid, command, pid, fd, protocol, local, foreign = parts
        if protocol not in ("tcp4", "tcp6", "udp4", "udp6"):
            raise InputError("Unreviewed Internet protocol socket in Talk jail.")
        if not uid.isdigit() or not pid.isdigit() or not fd.isdigit():
            # Kernel-owned retired connected TCP state is not a listening daemon.
            if protocol.startswith("tcp") and foreign != "*:*" and uid == "?" and pid == "?":
                continue
            raise InputError("Unattributed Internet socket in Talk jail.")
        try:
            address, port = local.rsplit(":", 1)
            number = int(port)
        except ValueError:
            raise InputError("Unreviewed native socket address/port format.") from None
        if not 1 <= number <= 65535:
            raise InputError("Unreviewed native socket port.")
        rows.append((int(uid), int(pid), protocol, address.strip("[]"), number, foreign))
    return rows


def check_sockets(public, accounts, text, process):
    """Verify Talk sockets and keep unrelated, relay-reachable UDP services out.

    process(pid) returns observed numeric UID and native executable path.
    No host PF claim. Includes connected UDP, not just sockstat -l listeners.
    """
    names = {"nats": "/usr/local/bin/nats-server", "cloudjanus": "/usr/local/bin/janus",
             "_turnserver": "/usr/local/bin/turnserver", "signaling": "/usr/local/bin/ncs-signaling"}
    uid_names = {value[0]: name for name, value in accounts.items()}
    required = {("nats", "tcp4", "127.0.0.1", 4222),
                ("cloudjanus", "tcp4", "127.0.0.1", 8188),
                ("signaling", "tcp4", public.talk_ip, 8080),
                ("_turnserver", "tcp4", public.media_bind_ip, public.talk_turn_port),
                ("_turnserver", "udp4", public.media_bind_ip, public.talk_turn_port)}
    required_connections = {("signaling", "127.0.0.1:4222"),
                            ("signaling", "127.0.0.1:8188"),
                            ("cloudjanus", public.talk_ip + ":8080")}
    connected = set()
    found, checked = set(), {}
    media_ip = ipaddress.IPv4Address(public.media_bind_ip)
    denied_networks = _talk_module().DENIED_PEER_NETWORKS
    for uid, pid, proto, address, port, foreign in parse_sockets(text):
        name = uid_names.get(uid)
        if name is None:
            if proto.startswith("tcp"):
                # The native TURN configuration disables TCP relaying.
                continue
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                ip = None  # Treat wildcard or unknown addresses conservatively.
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if (ip is not None and not ip.is_unspecified and ip != media_ip
                    and any(ip in network for network in denied_networks)):
                continue
        if name:
            if pid not in checked:
                checked[pid] = process(pid)
            if checked[pid] != (uid, names[name]):
                raise InputError("Talk socket process identity differs from its dedicated account/binary.")
        if proto.startswith("udp"):
            allowed = (name == "cloudjanus" and public.talk_media_port_min <= port <= public.talk_media_port_max
                       or name == "_turnserver" and (port == public.talk_turn_port
                           or public.talk_relay_port_min <= port <= public.talk_relay_port_max))
            if proto != "udp4" or address != public.media_bind_ip or not allowed:
                raise InputError("Unapproved UDP bind invalidates the co-located TURN own-IP boundary.")
            found.add((name, proto, address, port))
        elif foreign == "*:*":
            binding = (name, proto, address, port)
            if binding not in required:
                raise InputError("Unapproved public/wildcard/control TCP listener in Talk jail.")
            found.add(binding)
        elif name:
            connected.add((name, foreign))
    if not required <= found:
        raise InputError("A required native Talk listener is missing.")
    if not required_connections <= connected:
        raise InputError("A required native Talk NATS/Janus/events connection is absent.")


def process_identity(pid):
    # No ps args/environment. procstat binary gives the real executable path,
    # not a spoofable command basename or a secret-bearing argument list.
    value = native_command(["/bin/ps", "-p", str(pid), "-o", "uid="], capture=True).strip()
    binary = native_command(["/usr/bin/procstat", "-h", "-b", str(pid)], capture=True).split()
    if (not value.isdigit() or len(binary) != 4 or binary[0] != str(pid)
            or not binary[2].isdigit() or not binary[3].startswith("/usr/local/bin/")):
        raise InputError("Native Talk process identity is unavailable.")
    info = os.stat(binary[3], follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise InputError("Native Talk executable protection changed.")
    return int(value), binary[3]


def _verify_local(public):
    accounts = service_accounts()
    for service in SERVICE_ORDER:
        if service_command(service, "onestatus") != 0:
            raise InputError("A required native Talk service is not running.")
    text = native_command(["/usr/bin/sockstat", "-46nqw"], capture=True)
    check_sockets(public, accounts, text, process_identity)
    nats_probe()
    janus_version = janus_probe(public)
    warnings = signaling_probe(public, janus_version)
    turn_probe(public)
    return warnings


def verify_local(public):
    # Bound the entire observation set, including a pathological local HTTP
    # peer that trickles data more slowly than per-read socket timeouts.
    def expired(signum, frame):
        raise InputError("Talk local observation deadline expired.")
    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(45)
    try:
        return _verify_local(public)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def configure(public, stream):
    # Consume the private frame once, before any config/service mutation.
    configs = render_configs(public, read_secrets(stream))
    check_install_settings()
    check_directories(service_accounts())
    module_inventory()
    require_stopped()
    check_fresh_configs()
    write_configs(configs)
    read_configured()
    advisory = []

    def probe():
        # Signaling's NATS and Janus connections may settle after rc startup.
        deadline = time.monotonic() + 20
        while True:
            try:
                advisory[:] = verify_local(public)
            except (InputError, OSError, ValueError) as error:
                if time.monotonic() >= deadline:
                    if type(error) is InputError:
                        raise
                    raise InputError("Talk local protocol observations did not become ready.") from None
                time.sleep(0.2)
            else:
                return True

    start_for_probe(probe)
    return tuple(advisory)


def main(argv=None):
    if sys.version_info < (3, 9):
        sys.stderr.write("Talk runtime requires Python 3.9 or newer (subprocess umask support).\n")
        return 1
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0] not in ("prepare", "configure", "verify"):
        sys.stderr.write("Talk runtime: expected prepare|configure|verify.\n")
        return 1
    phase = argv[0]
    os.umask(0o077)
    try:
        native_guard()
        public = load_public()
        if phase == "prepare":
            prepare()
            warnings = ()
        elif phase == "configure":
            warnings = configure(public, sys.stdin.buffer)
        else:
            read_configured()
            warnings = verify_local(public)
        for warning in warnings:
            sys.stdout.write(warning + "\n")
        sys.stdout.write("Talk " + phase + " checks passed (jail-local).\n")
        return 0
    except BaseException as error:
        # Never print raw parse/config/socket/subprocess exceptions or responses.
        # Fixed diagnostic categories contain no input values or command output.
        reason = str(error) if type(error) is InputError else "Input or native observation failure (details suppressed)."
        sys.stderr.write("Talk " + phase + " failed: " + reason + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
