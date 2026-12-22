"""Fresh standalone FreeBSD jail using jail(8), rc and ZFS."""

from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import stat
import time

from . import jail_exec, jail_network, jail_prepare, native_jail_hooks
from .paths import INSTALLER_STATE_DIR, PROJECT_ROOT
from .private_files import read_private, require_ancestors, require_directory
from .zfs_layout import Dataset, jail_dataset


ETC = Path("/etc")
_ENV = {"PATH": "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin", "LC_ALL": "C"}


def _output(runner, *argv, timeout=30):
    return runner.run(*argv, timeout=timeout, env=_ENV).stdout.strip()


def _exists(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _absent(path):
    if _exists(path):
        raise ValueError(f"Native jail target already exists: {path}")


def _new_file(path, contents, *, mode=0o600):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    with os.fdopen(fd, "w", encoding="ascii") as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(contents)


def _overlap(a, b):
    return a == b or a in b.parents or b in a.parents


def _inventory(runner):
    output = _output(runner, "/usr/sbin/jls", "--libxo", "json", "-d",
                     "jid", "name", "path", "dying", "vnet", "host.hostname")
    try:
        # libxo omits the jail member on an empty host.
        rows = json.loads(output)["jail-information"].get("jail", [])
        if not isinstance(rows, list) or not all(
            isinstance(row["name"], str) and row["path"].startswith("/") for row in rows
        ):
            raise ValueError
    except (AttributeError, TypeError, KeyError, ValueError):
        raise ValueError("Could not observe the FreeBSD jail inventory") from None
    return rows


def _guid(output, item):
    line = output("/sbin/zfs", "list", "-Hp", "-o", "name,guid,mountpoint,mounted", item.name)
    name, guid, mountpoint, mounted = line.split("\t")
    if (name, mountpoint, mounted) != (item.name, item.mountpoint, "yes") or not re.fullmatch(r"[1-9][0-9]*", guid):
        raise ValueError(f"Did not establish the selected mounted ZFS filesystem: {item.name}")
    return guid


def _create_dataset(output, item):
    _absent(Path(item.mountpoint))
    properties = [arg for key, value in item.properties.items() for arg in ("-o", f"{key}={value}")]
    output("/sbin/zfs", "create", *properties, item.name)
    guid = _guid(output, item)
    require_directory(Path(item.mountpoint))
    jail_prepare.require_visible(output, [item.mountpoint], [(item.name, item.mountpoint, "zfs")])
    return guid


def _rc(runner, service, key):
    result = runner.run("/usr/sbin/sysrc", "-s", service, "-n", key, timeout=30, env=_ENV, check=False)
    if result.returncode:
        if result.returncode == 1 and result.stderr.strip() == f"sysrc: unknown variable '{key}'":
            return ""
        raise RuntimeError(f"Could not read the effective {service} setting {key}: {result.stderr.strip()}")
    return result.stdout.strip()


def _yes(value):
    return value.lower() in ("yes", "true", "on", "1")


@dataclass(frozen=True)
class Jail:
    runner: object
    name: str
    hostname: str
    system: Dataset
    volumes: tuple
    network: dict
    guid: str = ""
    datasets: dict | None = None

    @property
    def root(self):
        return self.system.mountpoint

    @property
    def conf(self):
        return ETC / f"jail.{self.name}.conf"

    @property
    def fstab(self):
        return ETC / f"jail.{self.name}.fstab"

    @property
    def tag(self):
        return "fledglet-" + self.guid

    @property
    def host_end(self):
        return "fg" + sha256(self.name.encode()).hexdigest()[:12] + "a"

    @property
    def guest_end(self):
        return self.host_end[:-1] + "b"

    def _output(self, *argv, **kwargs):
        return _output(self.runner, *argv, **kwargs)

    def observe(self):
        matches = []
        for row in _inventory(self.runner):
            if row["name"] != self.name and not _overlap(Path(self.root), Path(row["path"])):
                continue
            if (row["name"], row["path"]) != (self.name, self.root):
                raise ValueError("Another native jail uses the selected name or jail root")
            jid, dying, vnet = (row.get(key) for key in ("jid", "dying", "vnet"))
            if (not isinstance(jid, str) or not re.fullmatch(r"[1-9][0-9]*", jid)
                    or dying not in ("true", "false") or vnet != "new"):
                raise ValueError("Unexpected identity or VNET for the selected jail")
            if self.hostname != self.name and dying == "false" and row.get("host.hostname") != self.hostname:
                raise ValueError("The live jail hostname does not match the reviewed hostname")
            matches.append({"jid": int(jid), "name": self.name, "root": self.root, "dying": dying == "true"})
        if len(matches) > 1:
            raise ValueError("Multiple live or dying instances of the selected jail; inspect before continuing")
        return matches[0] if matches else None

    def _projections(self):
        for volume in self.volumes:
            yield (volume.mountpoint + "/contents", self.root + volume.target, "nullfs", volume.mount_flags)

    def verify_storage(self):
        require_ancestors(Path(self.root))
        require_directory(Path(self.root))
        if _guid(self._output, self.system) != self.guid:
            raise ValueError("The selected jail root dataset was replaced")
        root_home = Path(self.root) / "root"
        jail_prepare.directory(root_home, Path(self.root))
        dev = Path(self.root) / "dev"
        jail_prepare.directory(dev, Path(self.root))
        expected = {str(root_home): (self.system.name, self.root, "zfs"), str(dev): ("devfs", str(dev), "devfs")}
        for volume, (source, target, kind, _) in zip(self.volumes, self._projections()):
            require_ancestors(Path(volume.mountpoint))
            if _guid(self._output, volume) != self.datasets[volume.name]:
                raise ValueError(f"The selected storage dataset was replaced: {volume.name}")
            jail_prepare.directory(Path(source), Path(volume.mountpoint))
            jail_prepare.directory(Path(target), Path(self.root))
            jail_prepare.require_backing_directory(Path(source), Path(target))
            expected[source] = (volume.name, volume.mountpoint, "zfs")
            expected[target] = (source, target, kind)
        jail_prepare.require_visible(self._output, expected, list(expected.values()))
        allowed = native_jail_hooks.devices_for(self.network)
        for path in self._output("/usr/bin/find", dev, "-mindepth", "1", "-print").splitlines():
            if not any(fnmatchcase(str(Path(path).relative_to(dev)), device) for device in allowed):
                raise ValueError(f"Unexpected device in the selected jail: {path}")

        # Verify live flags and reject a stacked or nested mount in application
        # storage (except explicitly projected nested volumes).
        expected_options = {target: flags for _, target, _, flags in self._projections()}
        seen = set()
        rows = json.loads(self._output("/sbin/mount", "--libxo", "json", "-p"))["mount"]["fstab"]
        for row in rows:
            path = row["mntpoint"]
            if path in expected_options:
                options = set(row["opts"].split(",")) & {"rw", "ro", "nosuid", "noexec", "union"}
                if path in seen or options != set(expected_options[path].split(",")):
                    raise ValueError(f"Unexpected native mount or mount options at {path}")
                seen.add(path)
            elif any(path.startswith(target + "/") for target in expected_options):
                raise ValueError(f"An unexpected mount covers application storage: {path}")
        if seen != expected_options.keys():
            raise ValueError("Incomplete native jail mount inventory")

    def digest(self):
        return sha256((read_private(self.conf) + "\0" + read_private(self.fstab)).encode()).hexdigest()

    def worker(self, runtime):
        return jail_exec.bind(self.runner, self.observe, runtime)

    def _network(self, runtime):
        bridge = self.network["attachment"]
        host = self._output("/sbin/ifconfig", "-D", self.host_end)
        if (not re.search(rf"^\s*description:\s+{self.tag}$", host, re.M)
                or not jail_network.bridge_has_member(self._output("/sbin/ifconfig", "-n", bridge), self.host_end)):
            raise jail_network.SelectionError("The selected jail epair is not connected to the reviewed bridge")
        run = self.worker(runtime)
        if not jail_network.verify_ipv4(run, self.network, interface=self.guest_end):
            raise jail_network.SelectionError("The selected jail did not receive the reviewed static address or DHCP reservation")
        jail_network.verify_gateway_and_dns(run, self.network, interface=self.guest_end)

    def _start(self):
        if self.observe() is not None:
            raise ValueError("The selected native jail is not stopped")
        self._output("/usr/sbin/jail", "-f", self.conf, "-c", self.name, timeout=300)
        runtime = self.observe()
        if runtime is None or runtime["dying"]:
            raise ValueError("Native jail start did not establish the selected live jail")
        self.verify_storage()
        return runtime

    def restart(self, runtime):
        self.verify_storage()
        if self.observe() != runtime:
            raise ValueError("The selected jail changed before native restart")
        self._output("/usr/sbin/jail", "-f", self.conf, "-r", self.name, timeout=300)
        # Reclaiming the epair does not release all kernel prison references.
        # Wait only for this exact old JID, never for a replacement jail.
        deadline = time.monotonic() + 120
        retiring = runtime | {"dying": True}
        while (current := self.observe()) is not None:
            if current != retiring:
                raise ValueError("The selected jail was not removed or was replaced during native restart")
            if time.monotonic() >= deadline:
                raise ValueError("The previous native jail is still dying; inspect it before restarting")
            time.sleep(1)
        result = self._start()
        self._network(result)
        return result

    def _boot_settings(self):
        def rc(key):
            return _rc(self.runner, "jail", key)

        prefix = "jail_" + re.sub(r"[^a-zA-Z0-9]", "_", self.name) + "_"
        if (rc(prefix + "rootdir") and rc(prefix + "hostname")) or (
            rc(prefix + "conf") not in ("", str(self.conf))
        ):
            raise ValueError(f"Native rc already defines a different configuration for {self.name}")
        if rc(prefix + "program") not in ("", "/usr/sbin/jail") or rc("jail_program") not in ("", "/usr/sbin/jail"):
            raise ValueError("The native jail rc service uses a replacement jail program; configure named startup first")
        enabled, names = _yes(rc("jail_enable")), rc("jail_list").split()
        global_conf = Path(rc("jail_conf"))
        configured = ""
        # Ask jail(8), not an installer parser, about the active configuration.
        if _exists(global_conf):
            configured = self._output("/usr/sbin/jail", "-f", global_conf, "-e", "|")
        if re.search(rf"^name={re.escape(self.name)}(?:\||$)", configured, re.M):
            raise ValueError(f"The global native jail configuration already defines {self.name}")
        if (names[:1] == ["_ALL"] or (not enabled and names)
                or (not names and (re.search(r"^name=", configured, re.M) or (
                    enabled and any(row["name"] != self.name for row in _inventory(self.runner))
                )))):
            raise ValueError("Configure an enabled, explicit native jail_list preserving existing boot selection before Apply")
        # With an existing list the name is reserved before Apply; only
        # enable_boot may append it to the list.
        if self.name in names:
            raise ValueError("The selected name is already in the native jail_list")
        return enabled, names

    def enable_boot(self, runtime):
        enabled, names = self._boot_settings()
        if self.observe() != runtime:
            raise ValueError("The selected jail changed before enabling native startup")
        # Append to the effective rc list; never turn an existing implicit
        # all-jails selection into a one-jail list.
        self._output("/usr/sbin/sysrc", "-s", "jail", f"jail_list+= {self.name}")
        if not enabled:
            self._output("/usr/sbin/sysrc", "-s", "jail", "jail_enable=YES")
        if (_rc(self.runner, "jail", "jail_list").split() != [*names, self.name]
                or not _yes(_rc(self.runner, "jail", "jail_enable"))):
            raise ValueError("The native rc service did not retain the selected jail startup")


def layout(runner, guest, storage, volumes, **identity):
    name = guest["name"]
    parent, mount = storage["dataset_parent"], storage["mount_parent"]
    role = guest.get("role", "nextcloud")
    leaf = "root" if role == "nextcloud" else role + "-root"
    system = jail_dataset(parent, mount, name, leaf, storage, executable=True)
    volumes = tuple(volumes)
    # The payload's actual location is known only on the installation host.
    for item in (system, *volumes):
        if any(_overlap(Path(item.mountpoint), root) for root in (PROJECT_ROOT, INSTALLER_STATE_DIR)):
            raise ValueError(f"Jail storage overlaps disposable installer files: {item.mountpoint}")
    return Jail(runner, name, guest.get("hostname", name), system, volumes, guest["network"], **identity)


def _device_rules(jail):
    # Register a new number without reloading any global devfs policies.
    runner = jail.runner
    loaded = set(jail._output("/sbin/devfs", "rule", "showsets").split())
    rulesets = _rc(runner, "devfs", "devfs_rulesets").split()
    custom = ETC / "devfs.rules"
    if str(custom) not in rulesets or not (
        _yes(_rc(runner, "devfs", "devfs_load_rulesets"))
        or _rc(runner, "devfs", "devfs_system_ruleset")
        or _rc(runner, "devfs", "devfs_set_rulesets")
    ):
        raise ValueError("Native devfs startup must load /etc/devfs.rules for persistent jail device rules")
    for path in map(Path, rulesets):
        if _exists(path):
            loaded.update(re.findall(r"^\s*\[[^=\]\n]+=([0-9]+)\]", path.read_text(), re.M))
    number = next((str(i) for i in range(65535, 99, -1) if str(i) not in loaded), None)
    if number is None:
        raise ValueError("No unused native devfs ruleset number")
    rules = ["100 hide", *(f"{i} path '{device}' unhide" for i, device in enumerate(
        native_jail_hooks.devices_for(jail.network), start=101))]
    text = f"\n[devfsrules_fg{number}={number}]\n" + "".join(f"add {rule}\n" for rule in rules)
    fd = os.open(custom, os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o644)
    with os.fdopen(fd, "w") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or info.st_nlink != 1):
            raise ValueError("Cannot append jail rules to an untrusted native devfs file")
        stream.write(text)
    for rule in rules:
        jail._output("/sbin/devfs", "rule", "-s", number, "add", *shlex.split(rule))
    return number


def prepare(jail, *, release, record_guest, record_dataset, provisioned):
    """Create the selected stopped root and project the caller's application volumes."""
    jail_prepare.require_compatible_kernel(jail._output, release)
    jail._boot_settings()
    for path in (jail.conf, jail.fstab, ETC / "jail.conf.d" / f"{jail.name}.conf"):
        _absent(path)
    if jail.observe() is not None:
        raise ValueError("A live or dying native jail already uses the selected name")
    bridge = jail.network["attachment"]
    if bridge not in jail._output("/sbin/ifconfig", "-g", "bridge").split():
        raise ValueError(f"Select an existing FreeBSD bridge, not {bridge}")
    parent = Path(jail.root).parent
    if parent == Path("/var/jail") and not _exists(parent):
        require_ancestors(parent.parent)
        parent.mkdir(mode=0o755)
    require_ancestors(parent)
    require_directory(parent)
    existing = _inventory(jail.runner)
    for item in (jail.system, *jail.volumes):
        _absent(Path(item.mountpoint))
        if any(_overlap(Path(item.mountpoint), Path(row["path"])) for row in existing):
            raise ValueError(f"The selected ZFS mountpoint overlaps a live jail: {item.mountpoint}")
    guid = _create_dataset(jail._output, jail.system)
    record_guest(native_id=jail.name, dataset=jail.system.name, guid=guid)
    jail._output("/bin/sh", PROJECT_ROOT / "scripts/populate-jail.sh", jail.root, jail.system.name, guid, release,
                 timeout=3600)
    datasets = {}
    jail = replace(jail, guid=guid, datasets=datasets)
    root = Path(jail.root)
    # Inspect before copying any tree or obscuring a guest path. Mounts from
    # another actor do not become part of this jail's application storage.
    mounts = json.loads(jail._output("/sbin/mount", "--libxo", "json", "-p"))["mount"]["fstab"]
    sources = {}
    for volume, (source, target, _, _) in zip(jail.volumes, jail._projections()):
        destination = Path(target)
        if any(Path(row["mntpoint"]) != root and root in Path(row["mntpoint"]).parents
               and _overlap(destination, Path(row["mntpoint"])) for row in mounts):
            raise ValueError(f"An active mount conflicts with jail storage: {destination}")
        boundary, prepared = jail_prepare.destination(destination, root, sources)
        jail_prepare.directory(prepared, boundary, create=not volume.seed)
        if not volume.seed and any(prepared.iterdir()):
            raise ValueError(f"Existing files would be hidden at {prepared}")
        datasets[volume.name] = _create_dataset(jail._output, volume)
        record_dataset(volume.name, datasets[volume.name])
        jail_prepare.stage_volume(jail._output, volume, Path(source), prepared)
        sources[destination] = Path(source)
    rows = [" ".join((*projection, "0", "0")) for projection in jail._projections()]
    if any(len(row) >= 1023 for row in rows):
        raise ValueError("A selected mount path is too long for FreeBSD fstab")
    _new_file(jail.fstab, "\n".join(rows) + "\n")
    interface = "SYNCDHCP" if jail.network["method"] == "dhcp" else f"inet {jail.network['address']}"
    settings = f'hostname="{jail.hostname}"\nifconfig_{jail.guest_end}="{interface}"\n'
    if jail.network["method"] == "static":
        if gateway := jail.network.get("gateway"):
            settings += f'defaultrouter="{gateway}"\n'
        if dns := jail.network.get("dns"):
            _new_file(root / "etc/resolv.conf", "".join(f"nameserver {address}\n" for address in dns), mode=0o644)
    _new_file(root / "etc/rc.conf", settings)
    _new_file(jail.conf, native_jail_hooks.render(jail, _device_rules(jail)))
    runtime = jail._start()
    provisioned(jail.digest())
    jail._network(runtime)
    return jail, runtime


def resume_prepared(jail, *, identity, datasets, native_config_sha256):
    if (identity["native_id"], identity["dataset"]) != (jail.name, jail.system.name) or (
        datasets.keys() != {item.name for item in jail.volumes}
    ):
        raise ValueError("Resume requires the original native jail and ZFS filesystem identities")
    jail = replace(jail, guid=identity["guid"], datasets=datasets)
    require_ancestors(ETC)
    if jail.digest() != native_config_sha256:
        raise ValueError("The selected jail's native configuration changed before Resume")
    runtime = jail.observe()
    if runtime is None or runtime["dying"]:
        raise ValueError("Resume requires the original native jail to be running")
    jail._boot_settings()
    jail.verify_storage()
    jail._network(runtime)
    return jail, runtime
