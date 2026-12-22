"""Verify operator key access and retire only the Alpine VM installer key."""

from dataclasses import dataclass
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import shlex
import stat

from .alpine_guest import file_identity, public_key
from .private_files import require_ancestors, require_directory


def _literal_path(path):
    value = str(path)
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", value) or ".." in Path(value).parts:
        raise ValueError("Supply an absolute, literal SSH trust path")
    return value


def key_file_identity(path, *, limit=4096):
    info = Path(path).lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o7077 or info.st_nlink != 1 or not 0 < info.st_size <= limit):
        raise ValueError("Unsafe private VM key file")
    return file_identity(info)


def native_key_pair(runner, directory, role):
    """Generate and verify one fresh Ed25519 pair; never adopt staged keys."""
    if role not in ("admin", "host"):
        raise ValueError("VM key role must be admin or host")
    directory = Path(_literal_path(directory))
    require_ancestors(directory)
    require_directory(directory, private=True)
    private, public = directory / (role + "_ed25519"), directory / (role + "_ed25519.pub")
    try:
        if os.path.lexists(private) or os.path.lexists(public):
            raise ValueError
        result = runner.run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private),
                             input="", hide_output=True, timeout=15)
        info = public.lstat()
        if (result.returncode or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1):
            raise ValueError
        public.chmod(0o600)
        before = (key_file_identity(private), key_file_identity(public))
        expected = public_key(public.read_text().strip())
        result = runner.run("/usr/bin/ssh-keygen", "-y", "-f", str(private),
                            input="", hide_output=True, timeout=15)
        if (result.returncode or public_key(result.stdout.strip()) != expected
                or before != (key_file_identity(private), key_file_identity(public))):
            raise ValueError
        return {"private_path": str(private), "public_path": str(public), "public_key": expected}
    except (OSError, ValueError, RuntimeError, TypeError, UnicodeError):
        raise ValueError("VM key generation/verification failed; retain private state for inspection") from None


def known_hosts_entry(address, host_key):
    address = IPv4Address(address)
    if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_reserved:
        raise ValueError("Expected a VM unicast IPv4 address")
    return f"{address} {public_key(host_key)}\n"


def ssh_arguments(address, *, known_hosts_path, identity_path, administrator=None):
    address = str(IPv4Address(address))
    agent = "none" if administrator is None else administrator.agent_socket
    return ["/usr/bin/ssh", "-F", "/dev/null", "-i", _literal_path(identity_path), "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1", "-o", "IdentitiesOnly=yes",
            "-o", f"IdentityAgent={agent}", "-o", "PubkeyAcceptedAlgorithms=ssh-ed25519",
            "-o", "PreferredAuthentications=publickey", "-o", "StrictHostKeyChecking=yes", "-o",
            "UpdateHostKeys=no", "-o", "HostKeyAlgorithms=ssh-ed25519", "-o",
            f"UserKnownHostsFile={_literal_path(known_hosts_path)}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o",
            "ForwardAgent=no", "-o", "ClearAllForwardings=yes", f"root@{address}"]


def guest_runner(runner, *, address, known_hosts, identity_path, verify_vm, administrator=None):
    """Execute through pinned SSH while the requesting manager checks its live VM."""
    ssh = ssh_arguments(address, known_hosts_path=known_hosts, identity_path=identity_path,
                        administrator=administrator)
    trust = (Path(known_hosts), Path(identity_path))
    for path in trust:
        require_ancestors(path.parent)
    admitted = tuple(key_file_identity(path) for path in trust)
    if administrator is not None and trust[1].read_text() != administrator.key + "\n":
        raise ValueError("VM administrator public selector changed")

    def run(argv, *, input=None, stdin_file=None, timeout=60, check=True):
        if (not argv or isinstance(argv, str) or
                any(not isinstance(arg, str) or "\0" in arg for arg in argv)):
            raise ValueError("Invalid private guest command")
        verify_vm()
        if tuple(key_file_identity(path) for path in trust) != admitted:
            raise ValueError("VM provisioning trust files changed")
        if stdin_file is not None and input is not None:
            raise ValueError("Choose either inline input or a file stream")
        source = ({"stdin_file": stdin_file} if stdin_file is not None
                  else {"input": "" if input is None else input})
        try:
            result = runner.run(*ssh, shlex.join(argv), **source, hide_output=True, check=False, timeout=timeout)
        finally:
            verify_vm()
            if tuple(key_file_identity(path) for path in trust) != admitted:
                raise ValueError("VM provisioning trust files changed")
        if result.returncode == 255 and any(message in (result.stderr or "") for message in (
                "Host key verification failed", "REMOTE HOST IDENTIFICATION HAS CHANGED")):
            raise ValueError("Pinned VM host-key verification failed; do not replace the pin")
        if check and result.returncode:
            raise RuntimeError(f"Private VM command failed (exit {result.returncode}); inspect the selected guest")
        return result

    return run


@dataclass(frozen=True)
class Administrator:
    """The operator's public key and local OpenSSH agent; no private key input."""

    key: str
    agent_socket: str

    def __post_init__(self):
        object.__setattr__(self, "key", public_key(self.key))
        # IdentityAgent is parsed as ssh_config syntax, including token expansion.
        if (not isinstance(self.agent_socket, str)
                or not re.fullmatch(r"/[A-Za-z0-9_./-]+", self.agent_socket)
                or ".." in Path(self.agent_socket).parts):
            raise ValueError("Supply an absolute, literal SSH agent socket path")

    def verify_agent(self, runner):
        socket = Path(self.agent_socket)
        try:
            if not stat.S_ISSOCK(socket.lstat().st_mode):
                raise ValueError("The administrator SSH agent path is not a Unix socket")
        except OSError:
            raise ValueError("The administrator SSH agent socket is unavailable") from None
        result = runner.run("/usr/bin/env", f"SSH_AUTH_SOCK={socket}", "/usr/bin/ssh-add", "-L",
                            input="", timeout=10, hide_output=True, check=False)
        if result.returncode or not any(" ".join(line.split()[:2]) == self.key
                                        for line in result.stdout.splitlines()):
            raise ValueError("Load the selected administrator key in its SSH agent before provisioning")

    def identity_file(self, directory, temporary_key):
        """Create a public-only selector for OpenSSH IdentitiesOnly in private staging."""
        if self.key == public_key(temporary_key):
            raise ValueError("VM administrator and temporary installer keys must differ")
        directory = Path(directory)
        require_ancestors(directory)
        require_directory(directory, private=True)
        target = directory / "administrator.pub"
        with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
            stream.write(self.key + "\n")
        return str(target)


_RETIRE_ACCESS = """import json, os, stat, sys, tempfile
from pathlib import Path

identity = json.load(sys.stdin)
authorized = Path('/root/.ssh/authorized_keys')
issue = Path('/etc/issue')

def contents(path, *, private=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & (0o077 if private else 0o022) or info.st_size > 65536):
            raise ValueError('Unsafe VM provisioning access file')
        return info, stream.read(65537)

def replace(path, info, data):
    fd, pending = tempfile.mkstemp(prefix='.vm-access-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), stat.S_IMODE(info.st_mode))
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        live = path.lstat()
        if (live.st_dev, live.st_ino, live.st_ctime_ns) != (info.st_dev, info.st_ino, info.st_ctime_ns):
            raise ValueError('VM provisioning access file changed')
        os.replace(pending, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(pending):
            os.unlink(pending)

ssh_dir = authorized.parent.lstat()
if not stat.S_ISDIR(ssh_dir.st_mode) or ssh_dir.st_uid != 0 or ssh_dir.st_mode & 0o022:
    raise ValueError('Unsafe VM SSH directory')
key_info, keys = contents(authorized, private=True)
lines = keys.splitlines(keepends=True)
temporary, permanent = (identity[name].encode() for name in ('temporary', 'permanent'))
matches = [line for line in lines if line.rstrip(b'\\r\\n') == temporary]
if len(matches) != 1 or not any(line.rstrip(b'\\r\\n') == permanent for line in lines):
    raise ValueError('Expected distinct temporary and administrator authorizations')
if identity['console_note'] is not None:
    note = identity['console_note'].encode()
    issue_info, banner = contents(issue)
    if banner.count(note) != 1:
        raise ValueError('VM provisioning console marker changed')
    replace(issue, issue_info, banner.replace(note, b'\\n', 1))
replace(authorized, key_info, b''.join(line for line in lines if line != matches[0]))
"""


def retire(temporary_run, administrator_run, *, temporary_key, administrator_key, console_note=None):
    """Prove permanent access before changing authorization, then check both outcomes."""
    temporary, permanent = public_key(temporary_key), public_key(administrator_key)
    if temporary == permanent:
        raise ValueError("VM administrator and temporary installer keys must differ")

    def prove():
        result = administrator_run(("/usr/bin/id", "-u"), timeout=15, check=False)
        if result.returncode != 0 or result.stdout.strip() != "0":
            raise RuntimeError("Permanent administrator login to the pinned VM was not confirmed")

    prove()
    data = {"temporary": temporary, "permanent": permanent, "console_note": console_note}
    # Keep one argument with no literal newline for the standalone SSH transport.
    temporary_run(("/usr/bin/python3", "-I", "-B", "-c", f"exec({_RETIRE_ACCESS!r})"),
                  input=json.dumps(data), timeout=15)
    prove()
    denied = temporary_run(("/bin/true",), timeout=15, check=False)
    if denied.returncode != 255 or not re.fullmatch(
            r"root@[0-9.]+: Permission denied \(publickey\)\.", (denied.stderr or "").strip()):
        raise RuntimeError("Temporary VM SSH access was not confirmed revoked")
