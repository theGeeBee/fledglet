"""Fresh vm-bhyve creation, pinned provisioning access, and native startup.

The caller supplies the installation attempt lock, private staging directory,
prepared vm-bhyve manager and selected native switch. Apply creates the
dedicated VM dataset; direct callers of create_native_vm prepare it themselves.
Native resources left by a failed operation require inspection before another attempt.
"""

from dataclasses import dataclass
import hashlib
from http.client import HTTPException
import ipaddress
import json
import os
from pathlib import Path
import re
import time
import urllib.request
from uuid import UUID, uuid4

from . import alpine_access, alpine_guest
from .private_files import require_ancestors, require_directory, require_file


_VM = "/usr/local/sbin/vm"


def _native_name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", value):
        raise ValueError("Select a native vm-bhyve name without shell or option syntax")
    return value


def _vm_output(runner, *args):
    return runner.run(_VM, *args, timeout=15).stdout.strip()


def _rows(text, header):
    lines = text.splitlines()
    if not lines or lines[0].split()[:len(header)] != header:
        raise ValueError("Unable to read vm-bhyve inventory")
    return [line.split() for line in lines[1:] if line.strip()]


def _vm_rows(runner, name):
    return [row for row in _rows(_vm_output(runner, "list"), ["NAME", "DATASTORE"]) if row[0] == name]


def _state(row, datastore):
    if len(row) < 8 or row[1] != datastore or row[6] not in ("Yes", "No"):
        raise ValueError("vm-bhyve inventory did not confirm the selected datastore and state")
    state = " ".join(row[8 if row[6] == "Yes" else 7:])
    if not state:
        raise ValueError("vm-bhyve inventory omitted the selected runtime state")
    return state


def _datastores(runner):
    text = _vm_output(runner, "datastore", "list")
    _rows(text, ["NAME", "TYPE", "PATH", "ZFS", "DATASET"])
    stores = []
    for line in text.splitlines()[1:]:
        if line.strip():
            name, kind, value = line.split(maxsplit=2)
            path, _, _ = value.rpartition(" ")
            stores.append((name, kind, Path(path.rstrip()) if path.rstrip() else None))
    return stores


def _mount(runner, dataset):
    if not isinstance(dataset, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.:%/-]*", dataset):
        raise ValueError("Select a native ZFS filesystem dataset")
    row = runner.run("zfs", "list", "-Hp", "-t", "filesystem", "-o", "mountpoint,guid,mounted", dataset,
                     timeout=15).stdout.rstrip("\n").split("\t")
    if len(row) != 3 or row[2] != "yes" or not row[1].isdigit():
        raise ValueError(f"VM dataset {dataset} is not mounted or its native identity is unavailable")
    path = Path(row[0])
    if not path.is_absolute() or path == Path("/") or path.resolve(strict=True) != path:
        raise ValueError(f"VM dataset {dataset} needs a canonical, dedicated mountpoint")
    # vm-bhyve builds the device arguments as a shell word list; bhyve then
    # parses the disk path as part of a comma-delimited device description.
    if re.search(r"""[\s,"'\\`$*?\[\]]""", str(path)):
        raise ValueError("Selected VM mountpoint contains whitespace or syntax unsupported in vm-bhyve disk paths")
    require_ancestors(path)
    mount = runner.run("df", "-P", str(path), timeout=15).stdout.splitlines()
    if len(mount) != 2 or (fields := mount[1].split(maxsplit=5))[:1] != [dataset] or fields[-1] != str(path):
        raise ValueError(f"VM dataset {dataset} is not the covering filesystem at {path}")
    return path, row[1]


def _rc_setting(runner, setting, *, optional=False):
    result = runner.run("sysrc", "-nq", "-s", "vm", setting, check=False, timeout=10)
    if optional and result.returncode == 1 and not (result.stdout or result.stderr):
        return ""
    if result.returncode:
        raise ValueError(f"Could not inspect vm-bhyve {setting}")
    return result.stdout.strip()


def _exclusive_file(path, contents):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
        stream.write(contents)


def _digest(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require_file(info, limit, private=True)
        data = stream.read(limit + 1)
        if (len(data) != info.st_size
                or alpine_guest.file_identity(path.lstat()) != alpine_guest.file_identity(info)):
            raise ValueError(f"VM file changed during inspection: {path.name}")
    return hashlib.sha256(data).hexdigest()


def acquire_guest_image(directory, image):
    """Download only the selected official Alpine artifact into private staging."""
    from .discovery import _HTTPSOnly

    image = alpine_guest.validate_guest_image(image)
    directory = Path(directory)
    require_ancestors(directory)
    require_directory(directory, private=True)
    path = directory / "alpine.qcow2"
    if os.path.lexists(path):
        raise ValueError("Alpine download destination already exists; inspect the retained attempt")
    pending = directory / ".alpine.qcow2.partial"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _HTTPSOnly())
    deadline = time.monotonic() + 300
    expected_size = None
    try:
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream, opener.open(image["url"], timeout=30) as response:
            if response.status != 200:
                raise ValueError("Alpine image retrieval did not complete successfully")
            length = response.headers.get("Content-Length")
            if length is not None:
                if not length.isascii() or not length.isdecimal() or not 0 < int(length) <= 2 * 1024**3:
                    raise ValueError("Invalid Alpine download size")
                expected_size = int(length)
            size = 0
            while chunk := response.read(1024**2):
                size += len(chunk)
                if size > 2 * 1024**3 or time.monotonic() > deadline:
                    raise ValueError("Alpine image download exceeded its bound")
                stream.write(chunk)
        if time.monotonic() > deadline:
            raise ValueError("Alpine image download exceeded its time limit")
        alpine_guest.verify_image(pending, image["sha512"], size=expected_size)
        os.link(pending, path)
        pending.unlink()
    except (HTTPException, OSError, ValueError):
        raise ValueError("Alpine image download or SHA-512 verification failed; inspect private staging") from None
    return path


def _template(*, switch, cpus, memory_mb, disk_gib):
    if any(type(size) is not int or size < 1 for size in (cpus, memory_mb, disk_gib)):
        raise ValueError("VM CPU, memory and disk sizes must be positive integers")
    return (f'loader="uefi"\ncpu="{cpus}"\nmemory="{memory_mb}M"\ncomports="com1"\n'
            f'disk0_type="virtio-blk"\ndisk0_dev="file"\ndisk0_name="disk0.img"\ndisk0_size="{disk_gib}G"\n'
            f'network0_type="virtio-net"\nnetwork0_switch="{_native_name(switch)}"\n')


def _seed(*, name, hostname, timezone, address, gateway, dns, mac, host, temporary, administrator):
    if "/" in address:
        network = alpine_guest.static_network(address=address, gateway=gateway, dns=dns, mac=mac)
    else:
        network = alpine_guest.dhcp_network(mac=mac, dns=dns)
    user = alpine_guest.nocloud_user_data(hostname=hostname, timezone=timezone,
                                         public_keys=[temporary["public_key"], administrator.key], dns=dns)
    user["ssh_keys"] = {"ed25519_private": Path(host["private_path"]).read_text(),
                       "ed25519_public": host["public_key"]}
    return {"user-data": "#cloud-config\n" + json.dumps(user, indent=2) + "\n",
            "meta-data": json.dumps({"instance-id": name, "local-hostname": hostname, "dsmode": "local"}) + "\n",
            "network-config": network}


@dataclass(frozen=True)
class NativeVM:
    """Native IDs and private access paths held by the current installation attempt."""

    name: str
    datastore: str
    dataset: str
    mount: Path
    guid: str
    uuid: str
    config_sha256: str
    disk_identity: tuple
    seed_sha256: str
    address: str
    gateway: str | None
    dns: tuple
    host_key: str
    temporary_key: str
    administrator_key: str
    known_hosts: Path
    temporary_identity: Path
    key_identities: tuple

    @property
    def root(self):
        return self.mount / self.name

    @property
    def config(self):
        return self.root / (self.name + ".conf")


def _disk_identity(disk):
    info = disk.lstat()
    require_file(info, info.st_size, private=True)
    return info.st_dev, info.st_ino, info.st_size


def _native_uuid(runner, config):
    value = runner.run("sysrc", "-nqf", str(config), "uuid", timeout=10).stdout.strip()
    identity = UUID(value)
    if not identity.int or str(identity) != value:
        raise ValueError("vm-bhyve did not return a canonical VM UUID")
    return value


def create_native_vm(runner, image_path, image, *, directory, name, datastore, dataset, switch,
                     cpus, memory_mb, disk_gib, address, gateway=None, dns=(), mac=None,
                     hostname, timezone, administrator, dataset_identity=None):
    """Import one verified disk and create its private NoCloud seed before starting it.

    ``dataset`` is a newly prepared dedicated ZFS filesystem, separate from the
    existing vm-bhyve manager. ``datastore`` must be a new native registration.
    Pass an IPv4 CIDR for static addressing or a bare reserved IPv4 and MAC for
    DHCP. The administrator owns its SSH private key and the selected switch.
    """
    name, datastore = _native_name(name), _native_name(datastore)
    template = _template(switch=switch, cpus=cpus, memory_mb=memory_mb, disk_gib=disk_gib)
    directory = Path(directory)
    require_ancestors(directory)
    require_directory(directory, private=True)
    if administrator is None:
        raise ValueError("Select a separate administrator SSH credential before creating an Alpine VM")
    administrator.verify_agent(runner)
    endpoint = str(ipaddress.IPv4Interface(address).ip)
    if mac is None and "/" not in address:
        raise ValueError("Supply the reserved MAC for Alpine DHCP")
    if mac is None:
        mac = "02:" + ":".join(re.findall("..", uuid4().hex[:10]))
    mac = alpine_guest.mac_address(mac)
    dns = tuple(dns)

    image = alpine_guest.validate_guest_image(image)
    source = Path(image_path)
    source_id = alpine_guest.verify_image(source, image["sha512"])
    info = json.loads(runner.run("qemu-img", "info", "--output=json", "-f", "qcow2", str(source),
                                 timeout=15).stdout)
    if (info.get("format") != "qcow2" or info.get("backing-filename") or info.get("dirty-flag")
            or info.get("format-specific", {}).get("data", {}).get("corrupt")
            or info.get("format-specific", {}).get("data", {}).get("data-file")
            or type(info.get("virtual-size")) is not int or not 0 < info["virtual-size"] <= disk_gib * 1024**3):
        raise ValueError("Alpine image is not a self-contained QCOW2 disk that fits the selected size")

    mount, guid = _mount(runner, dataset)
    if dataset_identity is not None and (mount, guid) != dataset_identity:
        raise ValueError(f"VM dataset {dataset} changed before import")
    root = mount / name
    if os.path.lexists(root) or os.path.lexists(Path("/dev/vmm") / name):
        raise ValueError(f"VM name {name} has existing storage or a bhyve device")
    if name in _rc_setting(runner, "vm_list", optional=True).split() or _vm_rows(runner, name):
        raise ValueError(f"VM name {name} is already registered or selected for startup")
    stores = _datastores(runner)
    if any(label == datastore or (path is not None and path.resolve() == mount) for label, _, path in stores):
        raise ValueError(f"VM datastore name {datastore} or mount {mount} is already registered")
    defaults = [path for label, _, path in stores if label == "default"]
    if len(defaults) != 1 or defaults[0] is None or not defaults[0].is_absolute():
        raise ValueError("vm-bhyve did not identify its default manager directory")
    templates = defaults[0].resolve(strict=True) / ".templates"
    require_ancestors(templates)
    switches = _rows(_vm_output(runner, "switch", "list"), ["NAME", "TYPE", "IFACE"])
    if sum(row[0] == switch for row in switches) != 1:
        raise ValueError(f"Select an existing, unambiguous vm-bhyve switch: {switch}")

    keys = directory / "ssh"
    keys.mkdir(mode=0o700)
    host = alpine_access.native_key_pair(runner, keys, "host")
    host_paths = (Path(host["private_path"]), Path(host["public_path"]))
    host_ids = tuple(alpine_access.key_file_identity(path) for path in host_paths)
    temporary = alpine_access.native_key_pair(runner, keys, "admin")
    seed = _seed(name=name, hostname=hostname, timezone=timezone, address=address, gateway=gateway, dns=dns,
                 mac=mac, host=host, temporary=temporary, administrator=administrator)
    pin = keys / "known_hosts"
    _exclusive_file(pin, alpine_access.known_hosts_entry(endpoint, host["public_key"]))
    temporary_identity = Path(temporary["private_path"])
    key_identities = tuple(alpine_access.key_file_identity(path)
                           for path in (pin, temporary_identity, Path(temporary["public_path"])))

    template_name = f"fledglet-{uuid4().hex}"
    template_path = templates / (template_name + ".conf")
    _exclusive_file(template_path, template)
    template_id = alpine_access.key_file_identity(template_path)
    try:
        _vm_output(runner, "datastore", "add", datastore, str(mount))
        if [(kind, path) for label, kind, path in _datastores(runner) if label == datastore] != [("directory", mount)]:
            raise ValueError("vm-bhyve did not register the selected datastore path")
        if _mount(runner, dataset) != (mount, guid):
            raise ValueError(f"VM dataset {dataset} changed before import")
        if alpine_guest.file_identity(source.lstat()) != source_id:
            raise ValueError("Verified Alpine image changed before import")
        # vm create -C sets up the native CD. It receives no secret user-data;
        # make and seal the private ISO ourselves before allowing the first start.
        runner.run("/bin/sh", "-c", 'umask 077; exec "$@"', "sh", _VM, "create", "-d", datastore,
                   "-t", template_name, "-C", "-i", str(source), name, timeout=600, hide_output=True,
                   progress_label=f"Import Alpine VM {name}")
    finally:
        if alpine_access.key_file_identity(template_path) != template_id:
            raise ValueError("vm-bhyve creation template changed during import; retained for inspection")
        template_path.unlink()
    require_directory(root, private=True)
    cfg, disk = root / (name + ".conf"), root / "disk0.img"
    disk_id = _disk_identity(disk)
    if disk_id[2] != disk_gib * 1024**3:
        raise ValueError("Imported Alpine disk has a different capacity than selected")
    require_file(cfg.lstat(), 65536, private=True)
    runner.run("sysrc", "-f", str(cfg), "network0_mac=" + mac, timeout=10)
    if runner.run("sysrc", "-nqf", str(cfg), "network0_mac", timeout=10).stdout.strip() != mac:
        raise ValueError("Created VM did not retain the selected MAC")
    seed_source = root / ".cloud-init"
    require_directory(seed_source, private=True)
    for filename, contents in seed.items():
        target = seed_source / filename
        if os.path.lexists(target):
            require_file(target.lstat(), 65536, private=True)
            target.unlink()  # vm create -C generated these placeholder files.
        _exclusive_file(target, contents)
    iso = root / "seed.iso"
    if os.path.lexists(iso):
        raise ValueError("VM seed already exists; refusing to replace it")
    runner.run("/bin/sh", "-c", 'umask 077; exec "$@"', "sh", "/usr/sbin/makefs", "-t", "cd9660",
               "-o", "R,L=cidata", str(iso), str(seed_source), timeout=30, hide_output=True)
    # vm-bhyve boots the completed ISO. Its source contains the private host key
    # and is only needed to construct the ISO; do not retain a duplicate copy.
    for filename in seed:
        (seed_source / filename).unlink()
    seed_source.rmdir()
    if tuple(alpine_access.key_file_identity(path) for path in host_paths) != host_ids:
        raise ValueError("VM host key files changed during seed construction")
    for path in host_paths:
        path.unlink()
    target = NativeVM(name, datastore, dataset, mount, guid, _native_uuid(runner, cfg), _digest(cfg, 65536),
                      disk_id, _digest(iso, 16 * 1024**2), address, gateway, dns, host["public_key"],
                      temporary["public_key"], administrator.key, pin, temporary_identity, key_identities)
    if native_vm_identity(runner, target) != "Stopped":
        raise ValueError("New VM has an unexpected native state; inspect before starting it")
    return target


def native_vm_identity(runner, target):
    """Verify the exact live VM, not an arbitrary guest with the same name."""
    if _mount(runner, target.dataset) != (target.mount, target.guid):
        raise ValueError("Selected VM dataset changed during installation")
    require_directory(target.root, private=True)
    if (_disk_identity(target.root / "disk0.img") != target.disk_identity
            or _digest(target.config, 65536) != target.config_sha256
            or _digest(target.root / "seed.iso", 16 * 1024**2) != target.seed_sha256):
        raise ValueError("VM disk, selected dataset, configuration or NoCloud seed changed during installation")
    stores = [(kind, path) for label, kind, path in _datastores(runner) if label == target.datastore]
    rows = _vm_rows(runner, target.name)
    if stores != [("directory", target.mount)] or len(rows) != 1:
        raise ValueError("Cannot identify the exact VM in vm-bhyve inventory")
    return _state(rows[0], target.datastore)


def start_native_vm(runner, target, *, timeout=90):
    """Start the newly created VM and wait for its native runtime, before SSH."""
    if native_vm_identity(runner, target) != "Stopped" or os.path.lexists(Path("/dev/vmm") / target.name):
        raise ValueError("New VM is not in its expected stopped state")
    # vm-bhyve backgrounds its launcher; it must survive an attended SSH TTY.
    runner.run("/usr/bin/nohup", _VM, "start", target.name, timeout=15)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows = _vm_rows(runner, target.name)
        if len(rows) != 1:
            raise ValueError("Selected VM disappeared or became ambiguous during startup")
        state = _state(rows[0], target.datastore)
        if re.fullmatch(r"Running \([1-9][0-9]*\)", state):
            if native_vm_identity(runner, target) != state:
                raise ValueError("Selected VM runtime changed during startup")
            return state
        if state.startswith(("Locked (", "Suspended")):
            raise ValueError("vm-bhyve startup entered an unexpected native state")
        time.sleep(0.5)
    raise RuntimeError(f"VM {target.name} did not reach running state; inspect its vm-bhyve log")


def _guest_runner(runner, target, *, administrator=None, identity=None):
    address = str(ipaddress.IPv4Interface(target.address).ip)
    temporary_paths = (target.temporary_identity, target.temporary_identity.with_suffix(".pub"))
    trust = (target.known_hosts, *temporary_paths)
    if tuple(alpine_access.key_file_identity(path) for path in trust) != target.key_identities:
        raise ValueError("VM SSH trust differs from the original seed")
    state = native_vm_identity(runner, target)
    if not re.fullmatch(r"Running \([1-9][0-9]*\)", state):
        raise ValueError("Selected VM is not running")

    def verify_vm():
        if native_vm_identity(runner, target) != state:
            raise ValueError("Selected VM runtime changed during Alpine provisioning")

    return alpine_access.guest_runner(runner, address=address, known_hosts=target.known_hosts,
                                      identity_path=identity or target.temporary_identity, verify_vm=verify_vm,
                                      administrator=administrator)


def wait_native_guest(runner, target, *, timeout=180):
    """Wait for pinned SSH and observe the guest's selected NoCloud network."""
    run = _guest_runner(runner, target)
    alpine_guest.wait_boot(run, instance_id=target.name, address=target.address,
                           gateway=target.gateway, dns=target.dns, timeout=timeout)
    return run


def prepare_for_apply(runner, *, plan, guest, sizing, directory, image, administrator, record):
    """Create fresh vm-bhyve storage and boot the reviewed Alpine guest."""
    name = _native_name(guest["name"])
    network, storage = guest["network"], plan["storage"]
    dataset = f"{storage['dataset_parent']}/{name}"
    mount = Path(storage["mount_parent"]) / name
    require_ancestors(mount.parent)
    source = acquire_guest_image(directory, image)
    try:
        mount.lstat()
    except FileNotFoundError:
        pass
    else:
        raise ValueError(f"VM mountpoint already exists: {mount}")
    runner.run("/sbin/zfs", "create", "-o", f"mountpoint={mount}", "-o", "compression=lz4", dataset, timeout=30)
    actual_mount, guid = _mount(runner, dataset)
    if actual_mount != mount:
        raise ValueError(f"New VM dataset {dataset} did not mount at {mount}")
    record("vm-dataset", {"dataset": dataset, "guid": guid})
    target = create_native_vm(
        runner, source, image, directory=directory, name=name, datastore=name, dataset=dataset,
        switch=network["attachment"], cpus=sizing["cpus"], memory_mb=sizing["memory_mb"], disk_gib=sizing["disk_gib"],
        address=network["address"], gateway=network.get("gateway"), dns=network.get("dns", ()),
        mac=network.get("mac"), hostname=name.lower().replace("_", "-"), timezone=plan["timezone"],
        administrator=administrator,
        dataset_identity=(mount, guid),
    )
    if (target.mount, target.guid) != (mount, guid):
        raise ValueError(f"VM dataset {dataset} changed before startup")
    record("vm-identity", {"native_id": target.name, "dataset": target.dataset, "guid": target.guid})
    start_native_vm(runner, target)
    return target, wait_native_guest(runner, target)


def handoff_native_guest(runner, target, administrator):
    """Prove permanent login, remove the exact temporary key, and report SSH trust."""
    if administrator.key != target.administrator_key:
        raise ValueError("VM administrator public key differs from the NoCloud seed")
    temporary_run = _guest_runner(runner, target)
    selector = Path(administrator.identity_file(target.known_hosts.parent, target.temporary_key))
    selector_id = alpine_access.key_file_identity(selector)
    administrator_run = _guest_runner(runner, target, administrator=administrator, identity=selector)
    alpine_access.retire(temporary_run, administrator_run, temporary_key=target.temporary_key,
                         administrator_key=administrator.key)
    temporary = (target.temporary_identity, target.temporary_identity.with_suffix(".pub"))
    if (tuple(alpine_access.key_file_identity(path) for path in (target.known_hosts, *temporary))
            != target.key_identities or alpine_access.key_file_identity(selector) != selector_id):
        raise ValueError("VM attempt SSH files changed before handoff cleanup")
    for path in (*temporary, selector):
        path.unlink()
    fd = os.open(target.known_hosts.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return {"address": str(ipaddress.IPv4Interface(target.address).ip), "host_public_key": target.host_key}


def enable_native_startup(runner, target):
    """Append the exact VM to the prepared manager's native boot list."""
    if not native_vm_identity(runner, target).startswith("Running ("):
        raise ValueError("VM must be running to publish native startup")
    if _rc_setting(runner, "vm_enable").upper() not in ("YES", "TRUE", "ON", "1"):
        raise ValueError("Enable the native vm-bhyve rc service before publishing VM startup")
    runner.run("sysrc", "-s", "vm", f"vm_list+= {target.name}", timeout=10)
    if target.name not in _rc_setting(runner, "vm_list").split():
        raise ValueError("vm-bhyve did not retain the VM in its effective native startup list")
