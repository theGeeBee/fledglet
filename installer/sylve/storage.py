"""Create and check application storage projections through Sylve."""

from pathlib import Path

from .. import jail_prepare
from .client import SylveError
from .jails import _api_jail, _mounts, _native, _path, _zfs_mount, observe_runtime


_FILESYSTEMS = "/zfs/datasets/filesystem"


def _mounted_from(path, filesystem, mounts):
    """Reject an intervening/stacked mount before following the path."""
    at_or_below = [
        row[1] for row in mounts
        if row[1] == str(path) or Path(row[1]) in path.parents
    ]
    if (at_or_below.count(str(filesystem)) != 1
            or max(at_or_below, key=len) != str(filesystem)):
        raise SylveError("A storage path is not covered by the expected filesystem.")


def _directory(path, boundary, mounts, *, create=False, missing_ok=False):
    _mounted_from(path, boundary, mounts)
    try:
        return jail_prepare.directory(path, boundary, create=create, missing_ok=missing_ok)
    except FileNotFoundError:
        raise SylveError("The required storage source directory is absent.") from None
    except ValueError as error:
        raise SylveError(str(error)) from None


def _require_visible(paths, expected):
    try:
        jail_prepare.require_visible(_native, paths, expected)
    except ValueError as error:
        raise SylveError(str(error)) from None


def _require_empty(path, boundary, mounts):
    directory = _directory(path, boundary, mounts, missing_ok=True)
    if directory is not None and any(directory.iterdir()):
        raise SylveError(f"Existing data would be hidden by jail storage: {path}.")


def _require_stopped(session, jail):
    profile = _api_jail(session, jail)
    if (observe_runtime(jail) is not None or profile.get("startAtBoot") is not False
            or profile.get("fstab") != ""):
        raise SylveError("Storage creation requires the exact stopped jail with empty fstab and no autostart.")


def _check_properties(dataset, properties):
    wanted = {key: _literal(value) for key, value in properties.items() if key != "mountpoint"}
    lines = _native(
        "/sbin/zfs", "get", "-Hp", "-o", "property,value", ",".join(wanted), dataset,
    ).splitlines()
    observed = [line.split("\t") for line in lines]
    if (any(len(row) != 2 for row in observed)
            or len(observed) != len(wanted) or dict(observed) != wanted):
        raise SylveError(f"ZFS did not apply the requested properties to {dataset}.")


def _literal(value):
    # zfs get -p prints count/size properties in bytes.
    if value[:-1].isdigit() and (unit := value[-1].upper()) in "KMG":
        return str(int(value[:-1]) * 1024 ** ("KMG".index(unit) + 1))
    # OpenZFS displays the first name for these equivalent compression values.
    return {"gzip-6": "gzip", "zstd-fast-1": "zstd-fast"}.get(value, value)


def projections(root, volumes):
    for item in volumes:
        source = Path(item.mountpoint) / "contents"
        target = root / item.target.lstrip("/")
        projection = {"dataset": item.name, "mountpoint": item.mountpoint, "source": str(source),
                      "target": str(target), "flags": item.mount_flags}
        yield item, projection, f"{source} {target} nullfs {item.mount_flags} 0 0\n"


def install_mounts(session, jail, layout, record):
    """Create the caller's application filesystems on the exact stopped Sylve jail."""
    root, parent = _path(jail["root"]), jail["dataset"]
    _require_stopped(session, jail)
    mounts = _mounts()
    _zfs_mount(parent, root, jail["guid"], mounts=mounts)
    root_fs = [(parent, str(root), "zfs")]
    _require_visible([root], root_fs)
    for item, projection, _ in layout:
        try:
            Path(item.mountpoint).lstat()
        except FileNotFoundError:
            pass
        else:
            raise SylveError(f"A planned storage path already exists: {item.mountpoint}.")
        target = Path(projection["target"])
        for _, name, *_ in mounts:
            mounted = Path(name)
            if target == mounted or target in mounted.parents:
                raise SylveError(f"An active mount conflicts with jail storage: {mounted}.")
        if item.seed:
            _directory(target, root, mounts)
        else:
            _require_empty(target, root, mounts)

    installed, sources, backing = [], {}, {}
    for item, projection, _ in layout:
        mountpoint, dataset = Path(item.mountpoint), item.name
        props = item.properties
        del props["mountpoint"]  # Derive it from Sylve's verified root.
        session.request("POST", _FILESYSTEMS, {
            "name": mountpoint.name, "parent": parent, "properties": props,
        }, expected_status=201)
        mounts = _mounts()
        _zfs_mount(parent, root, jail["guid"], mounts=mounts)
        guid = _zfs_mount(dataset, mountpoint, mounts=mounts)
        source, target = Path(projection["source"]), Path(projection["target"])
        entry = projection | {"guid": guid}
        record("jail-dataset", dict(entry))
        _check_properties(dataset, props)
        _mounted_from(source, mountpoint, mounts)
        _require_visible([root, mountpoint], [*root_fs, (dataset, str(mountpoint), "zfs")])
        boundary, prepared = jail_prepare.destination(target, root, sources)
        if boundary != root:
            projected_mount, projected_dataset, projected_guid = backing[boundary]
            _zfs_mount(projected_dataset, projected_mount, projected_guid, mounts=mounts)
            _require_visible([projected_mount], [(projected_dataset, str(projected_mount), "zfs")])
            boundary = projected_mount
        if item.seed:
            _directory(prepared, boundary, mounts)
            if any(prepared in Path(row[1]).parents for row in mounts):
                raise SylveError("Cannot seed a storage tree containing a foreign mount.")
        else:
            _require_empty(prepared, boundary, mounts)
            _directory(prepared, boundary, mounts, create=True)
        jail_prepare.stage_volume(_native, item, source, prepared)
        sources[target] = source
        backing[source] = (mountpoint, dataset, guid)
        installed.append(entry)
    _require_stopped(session, jail)
    contents = "".join(line for _, _, line in layout)
    session.request("PUT", f"/jail/{jail['ctid']}/options/fstab", {"fstab": contents})
    if _api_jail(session, jail).get("fstab") != contents:
        raise SylveError("Sylve did not read back the required jail fstab.")
    return installed


def verify_storage(jail, storage):
    """Verify the reviewed live projections and the pre-handoff staging filesystem."""
    mounts = _mounts()
    root = Path(jail["root"])
    _zfs_mount(jail["dataset"], root, jail["guid"], mounts=mounts)
    _directory(root / "root", root, mounts)
    staging = root / "root/fledglet"
    targets = {entry["target"]: set(entry["flags"].split(",")) for entry in storage}
    trees = {staging, *(Path(entry[key]) for entry in storage for key in ("source", "target"))}
    for _, target, _, options in mounts:
        path = Path(target)
        if target in targets:
            flags = set(options.split(","))
            if flags & {"rw", "ro", "nosuid", "noexec", "union"} != targets[target]:
                raise SylveError("Live Sylve storage projection flags differ from the reviewed fstab.")
        elif trees.intersection((path, *path.parents)):
            raise SylveError("An unexpected live mount is present in the Sylve jail storage.")
    for entry in storage:
        mountpoint = _path(entry["mountpoint"])
        target = _path(entry["target"])
        _zfs_mount(entry["dataset"], mountpoint, entry["guid"], mounts=mounts)
        _directory(_path(entry["source"]), mountpoint, mounts)
        if [row[:3] for row in mounts if row[1] == str(target)] != [[entry["source"], str(target), "nullfs"]]:
            raise SylveError("A required Sylve storage projection is missing or different.")

    _require_visible(
        [root / "root", *(entry["target"] for entry in storage)],
        [(jail["dataset"], str(root), "zfs"),
         *((entry["source"], entry["target"], "nullfs") for entry in storage)],
    )
    for entry in storage:
        source, target = Path(entry["source"]), Path(entry["target"])
        jail_prepare.directory(target, root)
        jail_prepare.require_backing_directory(source, target)
