#!/bin/sh
# Fresh account and base sshd setup in a FreeBSD jail; optional pkg repository.
set +x
set +v
set -eu
umask 077
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
[ "$(id -u)" -eq 0 ] && [ "$(uname -s)" = FreeBSD ] \
    && [ "$(sysctl -n security.jail.jailed)" = 1 ] || {
    printf '%s\n' 'SSH worker requires root inside a FreeBSD jail.' >&2
    exit 1
}
# Python reads the program from stdin and the public settings from descriptor 3.
exec 3<&0
exec /usr/bin/limits -B -c 0 /usr/local/bin/python3 -I - "$@" <<'PY'
import base64
import grp
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile


HOME_ROOT = Path('/usr/home')
MAIL_ROOT = Path('/var/mail')
PKG = '/usr/local/sbin/pkg'
PKG_ENV = {'PATH': '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin', 'LC_ALL': 'C'}
CONFIG = Path('/etc/ssh/sshd_config.fledglet')
SSHD = '/usr/sbin/sshd'
DOAS = Path('/usr/local/etc/doas.conf')
DOAS_BIN = '/usr/local/bin/doas'
ZSH = '/usr/local/bin/zsh'
RESERVED = {'root', 'operator', 'www', 'mysql', 'redis', 'nobody', 'sshd', 'toor'}
ZSHRC = '''# Local installer defaults; no downloaded shell framework or plugins.
umask 077
HISTFILE=$HOME/.zsh_history
HISTSIZE=1000
SAVEHIST=1000
setopt HIST_IGNORE_SPACE HIST_IGNORE_DUPS HIST_REDUCE_BLANKS HIST_SAVE_BY_COPY
unsetopt SHARE_HISTORY INC_APPEND_HISTORY
autoload -Uz compinit
compinit
PROMPT='%n@%m:%~%# '
'''


def run(*args, timeout=30, **options):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, timeout=timeout, **options)
    if result.returncode:
        raise RuntimeError(f'{" ".join(args[:2])} failed (exit {result.returncode})')
    return result.stdout.strip()


def sshd_service(action):
    seconds = {'onestatus': 10, 'onestart': 60}[action]
    # Distinguish a stopped service (rc completed with status 1) from a
    # failed timeout invocation. Do not leave installer pipes in the daemon.
    frame = ('/usr/sbin/service "$@"; code=$?; '
             'case "$code:$2" in 0:*) exit 0;; 1:onestatus) exit 42;; *) exit 70;; esac')
    result = subprocess.run(('/usr/bin/timeout', '-f', '-k', '5s', f'{seconds}s',
                             '/bin/sh', '-c', frame, 'service-control', 'sshd', action),
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=seconds + 15)
    if result.returncode == 42 and action == 'onestatus':
        return False
    if result.returncode:
        raise RuntimeError(f'service sshd {action} failed; inspect jail SSH service status')
    return True


def validate(value):
    if not isinstance(value, dict) or set(value) != {'username', 'shell', 'public_key', 'admin'}:
        raise ValueError('Expected username, shell, public_key and admin settings')
    user, shell, key, admin = (value[name] for name in ('username', 'shell', 'public_key', 'admin'))
    if not isinstance(user, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,30}', user) or user in RESERVED:
        raise ValueError('Choose an unused non-system username')
    if shell not in ('sh', 'zsh') or type(admin) is not bool:
        raise ValueError('Expected sh or zsh and a boolean admin selection')
    if not isinstance(key, str) or len(key) > 16384:
        raise ValueError('Expected one plain OpenSSH public key')
    fields = key.strip().split()
    if (len(fields) != 2 or '\n' in key.strip() or fields[0] not in {
            'ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384',
            'ecdsa-sha2-nistp521', 'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com'}):
        raise ValueError('Expected one plain OpenSSH public key')
    blob = base64.b64decode(fields[1], validate=True)
    length = int.from_bytes(blob[:4], 'big')
    if length < 1 or blob[4:4 + length] != fields[0].encode('ascii') or len(blob) <= 4 + length:
        raise ValueError('Invalid public key blob')
    return user, shell, ' '.join(fields) + '\n', admin


def require_absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise ValueError(f'Refusing to overwrite {path}')


def root_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError(f'{path} must be a root-owned directory without group/world write access')


def write_new(path, text):
    # Keep a root-owned file private and never replace a file or symlink.
    with path.open('x') as stream:
        stream.write(text)


def sshd_config(user):
    return f'''# Dedicated jail-only SSH configuration.
Port 22
AddressFamily inet
PermitRootLogin no
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
UsePAM yes
HostbasedAuthentication no
IgnoreRhosts yes
StrictModes yes
AuthorizedKeysFile .ssh/authorized_keys
AllowUsers {user}
DisableForwarding yes
AllowTcpForwarding no
AllowStreamLocalForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
PermitUserEnvironment no
PermitUserRC no
LoginGraceTime 30
MaxAuthTries 3
LogLevel INFO
Subsystem sftp internal-sftp
'''


def check_available(user, home):
    try:
        pwd.getpwnam(user)
    except KeyError:
        pass
    else:
        raise ValueError('Refusing to adopt an existing SSH account')
    if any(group.gr_name == user or user in group.gr_mem for group in grp.getgrall()):
        raise ValueError('The selected SSH username already has a group or group membership')
    # pw useradd also takes ownership of a user's mail spool if it exists.
    for path in (home, MAIL_ROOT / user, CONFIG, DOAS):
        require_absent(path)
    enabled = run('sysrc', '-n', '-s', 'sshd', 'sshd_enable').lower()
    if (enabled not in ('no', 'off', 'false', '0')
            or run('sysrc', '-n', '-s', 'sshd', 'sshd_flags')
            or run('sysrc', '-n', '-s', 'sshd', 'sshd_program') not in ('', SSHD)
            or sshd_service('onestatus')):
        raise ValueError('Refusing to replace an existing SSH service or its startup settings')


def install_packages(repository, packages):
    # Read pkg's effective settings, including the jail's native overrides.
    # -r alone also permits unsigned or disabled repositories.
    settings = run(PKG, '-vv', env=PKG_ENV)
    repos = settings.partition('\nRepositories:\n')[2]
    block = re.search(rf'^  {re.escape(repository)}: \{{[ \t]*\n(.*?)^  \}}[ \t]*$',
                      repos, re.MULTILINE | re.DOTALL)
    if (not block
            or not re.search(r'^    enabled[ \t]*: yes(?: \(overridden by pkg\))?,?$', block[1], re.MULTILINE)
            or not re.search(r'^    signature_type[ \t]*: "(?:FINGERPRINTS|PUBKEY)",?$',
                             block[1], re.MULTILINE)):
        raise ValueError(f'pkg repository {repository} must be enabled and configured for signature verification')
    # Refresh even an up-to-date cache: the previous catalogue may have come
    # from a different source or trust configuration under the same name.
    run(PKG, 'update', '-f', '-r', repository, env=PKG_ENV, timeout=600, umask=0o022)
    # Optional access must not remove application packages to resolve conflicts.
    run(PKG, '-o', 'AUTOREMOVE=false', 'install', '--no-remove', '-y', '-U', '-r', repository, *packages,
        env=PKG_ENV, timeout=600, umask=0o022)


def prepare_packages(shell, admin, repository):
    packages = []
    if shell == 'zsh' and not os.access(ZSH, os.X_OK):
        packages.append('zsh')
    if admin and not os.access(DOAS_BIN, os.X_OK):
        packages.append('doas')
    if packages:
        install_packages(repository, packages)
    if shell == 'zsh' and not os.access(ZSH, os.X_OK):
        raise RuntimeError(f'zsh package did not provide executable {ZSH}')
    return ZSH if shell == 'zsh' else '/bin/sh'


def create_account(user, home, selected, key):
    root_directory(HOME_ROOT.parent)
    try:
        HOME_ROOT.mkdir(mode=0o755)
    except FileExistsError:
        pass
    else:
        HOME_ROOT.chmod(0o755)  # Make only a newly created parent traversable.
    root_directory(HOME_ROOT)
    # Refuse even a home created since the preflight; keep it root-owned until
    # its files have been created and there is a new account to receive them.
    home.mkdir(mode=0o700)
    # Use pw's native defaults instead of inheriting a site's default group
    # or supplementary groups. No password hash usable for authentication.
    require_absent(MAIL_ROOT / user)
    run('pw', 'useradd', '-C', '/dev/null', '-n', user, '-d', str(home), '-s', selected, '-w', 'no')
    try:
        account = pwd.getpwnam(user)
        uid, gid = account.pw_uid, account.pw_gid
        group = grp.getgrgid(gid)
    except KeyError:
        raise RuntimeError('The newly created SSH account or group is missing') from None
    if (uid == 0 or gid == 0 or group.gr_name != user
            or set(os.getgrouplist(user, gid)) != {gid} or account.pw_dir != str(home)
            or account.pw_shell != selected):
        raise RuntimeError('New SSH account did not receive the requested private group, home and shell')
    ssh = home / '.ssh'
    ssh.mkdir(mode=0o700)
    authorized = ssh / 'authorized_keys'
    write_new(authorized, key)
    os.chown(authorized, uid, gid)
    os.chown(ssh, uid, gid)
    if selected == ZSH:
        rc = home / '.zshrc'
        write_new(rc, ZSHRC)
        os.chown(rc, uid, gid)
    os.chown(home, uid, gid)
    return uid, gid


def configure_doas(user, uid, gid):
    root_directory(DOAS.parent.parent)
    root_directory(DOAS.parent)
    with tempfile.NamedTemporaryFile(mode='w') as candidate:
        policy = f'permit nopass {user} as root\n'
        candidate.write(policy)
        candidate.flush()
        run(DOAS_BIN, '-C', candidate.name)
    write_new(DOAS, policy)
    if run(DOAS_BIN, '-n', '/usr/bin/id', '-u', user=uid, group=gid, extra_groups=[]) != '0':
        raise RuntimeError('Requested doas administration did not work')


def main(repository='FreeBSD-ports'):
    if not repository.isprintable():
        raise ValueError('Expected a nonempty pkg repository name without control characters')
    with os.fdopen(3, 'rb') as source:
        text = source.read(32769)
    if len(text) > 32768:
        raise ValueError('SSH input too large')
    user, shell, key, admin = validate(json.loads(text))
    home = HOME_ROOT / user
    check_available(user, home)
    with tempfile.NamedTemporaryFile(mode='w') as candidate:
        candidate.write(key)
        candidate.flush()
        run('ssh-keygen', '-l', '-f', candidate.name)

    root_directory(CONFIG.parent.parent)
    root_directory(CONFIG.parent)
    settings = sshd_config(user)
    run('ssh-keygen', '-A')
    with tempfile.NamedTemporaryFile(mode='w') as candidate:
        candidate.write(settings)
        candidate.flush()
        run(SSHD, '-t', '-f', candidate.name)
    selected = prepare_packages(shell, admin, repository)
    uid, gid = create_account(user, home, selected, key)
    if admin:
        configure_doas(user, uid, gid)
    else:
        require_absent(DOAS)
    write_new(CONFIG, settings)

    flags = '-f ' + str(CONFIG)
    run('sysrc', '-s', 'sshd', 'sshd_flags=' + flags)
    if run('sysrc', '-n', '-s', 'sshd', 'sshd_flags') != flags:
        raise RuntimeError('SSH startup settings did not select the new configuration')
    sshd_service('onestart')
    if not sshd_service('onestatus'):
        raise RuntimeError('The new SSH service is not running')
    run('sysrc', '-s', 'sshd', 'sshd_enable=YES')
    print(json.dumps({'username': user, 'shell': shell, 'admin': admin}))


if __name__ == '__main__':
    try:
        if len(sys.argv) > 2:
            raise ValueError('Expected at most one pkg repository argument')
        main(*sys.argv[1:])
    except (json.JSONDecodeError, UnicodeError):
        raise SystemExit('SSH worker: expected valid JSON on stdin') from None
    except subprocess.TimeoutExpired as exc:
        command = 'service sshd' if exc.cmd[0] == '/usr/bin/timeout' else exc.cmd[0]
        raise SystemExit(f'SSH worker: {command} timed out; inspect the jail before continuing') from None
    except (OSError, ValueError, RuntimeError) as exc:
        raise SystemExit(f'SSH worker: {exc}') from None
PY
