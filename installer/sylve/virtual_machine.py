"""Create and observe one Sylve VM during an incomplete installation."""

import json
import re
import tempfile
import time
from pathlib import Path
from uuid import UUID

from ..alpine_guest import mac_address
from ..private_files import require_ancestors, require_directory
from . import client
from .client import SylveError


_SEED = ("cloudInitData", "cloudInitMetaData", "cloudInitNetworkConfig")


def _positive(value):
    return type(value) is int and value > 0


def _same_number(value, expected):
    return type(value) is int and value == expected


def _check_rid(rid):
    if not _positive(rid) or rid > 9999:
        raise SylveError("Provide a native Sylve VM RID between 1 and 9999.")


def _uuid(value):
    if not isinstance(value, str):
        return False
    try:
        parsed = UUID(value)
        return parsed.int != 0 and str(parsed) == value
    except ValueError:
        return False


def _object(value):
    return value if isinstance(value, dict) else {}


def _one(rows):
    return _object(rows[0]) if isinstance(rows, list) and len(rows) == 1 else {}


def _one_id(rows):
    return rows[0] if isinstance(rows, list) and len(rows) == 1 and _positive(rows[0]) else None


def create_mac(binary, *, name, address, record):
    """Create the native object used to bind the public seed to the VM NIC."""
    if not isinstance(name, str) or not name:
        raise ValueError("Select a native name for the VM MAC object.")
    address = mac_address(address)
    reply = _object(client.command(binary, "objects", "create", "--name", name,
                                   "--type", "mac", "--value", address))
    identifier = reply.get("id")
    if (reply.get("created") is not True or not _positive(identifier) or reply.get("name") != name
            or str(reply.get("type")).lower() != "mac"):
        raise SylveError("Sylve did not confirm the requested MAC object; inspect before retrying.")
    record("vm-mac", {"id": identifier, "name": name, "address": address})
    return identifier


def _accepted_create(result, vm):
    result = _object(result)
    storage = _one_id(result.get("storageAttachmentIds"))
    nic = _one_id(result.get("networkAttachmentIds"))
    if (result.get("created") is not True or not _same_number(result.get("rid"), vm["rid"])
            or result.get("name") != vm["name"] or not storage or not nic
            or _one_id(result.get("macObjectIds")) != vm["mac_id"]
            or result.get("generatedMacObjectIds") != []):
        raise SylveError("Sylve did not confirm the requested VM and its attachments; do not retry blindly.")
    return storage, nic


def _disk(profile, vm):
    disk = _one(profile.get("storages"))
    dataset = _object(disk.get("dataset"))
    name, guid = dataset.get("name"), dataset.get("guid")
    # Bind the actual reported name in the RID-owned subtree, not a path
    # inferred from the VM display name or an observed zvol filename suffix.
    prefix = f"{vm['pool']}/sylve/virtual-machines/{vm['rid']}/"
    if (not _same_number(disk.get("id"), vm["storage_id"])
            or not _same_number(disk.get("vmId"), profile["id"])
            or disk.get("type") != "zvol" or disk.get("pool") != vm["pool"]
            or disk.get("enable") is not True or disk.get("readOnly") is not False
            or not _same_number(disk.get("size"), vm["disk_bytes"])
            or dataset.get("pool") != vm["pool"] or not isinstance(name, str)
            or not name.startswith(prefix)
            or any(part in ("", ".", "..") for part in name[len(prefix):].split("/"))
            or not isinstance(guid, str) or not re.fullmatch(r"[1-9][0-9]*", guid)):
        raise SylveError("Sylve VM managed disk does not match the accepted attachment and pool.")
    return name, guid


def _bridge(profile, vm):
    nic = _one(profile.get("networks"))
    kind = vm["switch_kind"]
    switch = _object(nic.get("standardSwitch" if kind == "standard" else "manualSwitch"))
    mac = _object(nic.get("macObj"))
    entry = _one(mac.get("entries"))
    bridge = switch.get("bridgeName" if kind == "standard" else "bridge")
    address, mac_type = entry.get("value"), mac.get("type")
    if (not _same_number(nic.get("id"), vm["nic_id"])
            or not _same_number(nic.get("vmId"), profile["id"])
            or nic.get("enable") is not True or nic.get("switchType") != kind
            or not _same_number(nic.get("switchId"), vm["switch_id"])
            or not _same_number(switch.get("id"), vm["switch_id"])
            or switch.get("name") != vm["switch_name"]
            or not isinstance(bridge, str) or not bridge
            or not _same_number(nic.get("macId"), vm["mac_id"])
            or not _same_number(mac.get("id"), vm["mac_id"])
            or not isinstance(mac_type, str) or mac_type.lower() != "mac"
            or not _same_number(entry.get("objectId"), vm["mac_id"])
            or not isinstance(address, str) or address.lower() != vm["mac_address"]):
        raise SylveError("Sylve VM NIC does not match the selected switch and MAC attachment.")
    return bridge


def _observe(binary, session, vm):
    rid = vm["rid"]
    _check_rid(rid)
    profile = _object(client.command(binary, "vms", "get", "--rid", str(rid)))
    if (not _positive(profile.get("id")) or not _same_number(profile.get("rid"), rid)
            or profile.get("name") != vm["name"]):
        raise SylveError("Sylve did not report the expected VM record.")
    if profile.get("serial") is not True or profile.get("vncEnabled") is not False:
        raise SylveError("Sylve VM must have a serial console and no VNC listener.")
    dataset, guid = _disk(profile, vm)
    bridge = _bridge(profile, vm)

    # vms get contains the database's stored GUID. This independent Sylve
    # inventory is a live ZFS observation and detects a replacement at that name.
    volumes = session.request("GET", "/zfs/datasets?type=VOLUME")
    matches = ([row for row in volumes if _object(row).get("name") == dataset]
               if isinstance(volumes, list) else [])
    volume = _one(matches)
    if (volume.get("guid"), volume.get("pool"), volume.get("type")) != (guid, vm["pool"], "VOLUME"):
        raise SylveError("Sylve ZFS inventory did not confirm the VM disk dataset and GUID.")

    # This API describes the native domain, not the VM database record. Its
    # name is the decimal RID; state spellings come from GetLvDomain.
    domain = _object(session.request("GET", f"/vm/{rid}/domain"))
    status, uuid = domain.get("status"), domain.get("uuid")
    state = {"Running": "running", "Shutoff": "stopped"}.get(
        status if isinstance(status, str) else None)
    if (domain.get("name") != str(rid) or not _uuid(uuid) or state is None
            or domain.get("pendingAction")):
        raise SylveError("Sylve did not report the exact VM domain in a stable running or stopped state.")
    return profile, vm | {"id": profile["id"], "dataset": dataset, "guid": guid,
                          "bridge": bridge, "domain_uuid": uuid, "state": state}


def create_vm(binary, session, rid, *, name, pool, switch_kind, switch_id, switch_name, mac_id, mac_address,
              image_uuid, disk_bytes, ram_bytes, cores, seed, directory, record) -> dict:
    """Create one stopped VM with a verified Downloader UUID and vm_seed.render_seed output.

    record(kind, fields) reports accepted native IDs and the verified identity.
    An uncertain submission is not retried.
    """
    _check_rid(rid)
    if (not all(isinstance(value, str) and value and value == value.strip()
                for value in (name, pool, switch_name))
            or switch_kind not in ("manual", "standard")
            or not all(_positive(value) for value in (switch_id, mac_id, disk_bytes, ram_bytes, cores))
            or not isinstance(mac_address, str)
            or not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", mac_address)
            or not _uuid(image_uuid)):
        raise SylveError("Provide the selected VM sizing, switch, MAC and verified Downloader UUID.")
    # Sylve retains these texts in its own metadata. Only the public renderer
    # output is allowed; do not pass through arbitrary native request fields.
    if (not isinstance(seed, dict) or set(seed) != set(_SEED)
            or not all(isinstance(value, str) and value.strip() for value in seed.values())):
        raise SylveError("Provide all three public Sylve cloud-init seed texts.")

    vm = {"rid": rid, "name": name, "pool": pool, "switch_kind": switch_kind,
          "switch_id": switch_id, "switch_name": switch_name,
          "mac_id": mac_id, "mac_address": mac_address.lower(), "image_uuid": image_uuid,
          "disk_bytes": disk_bytes}
    payload = {
        "rid": rid, "name": name, "iso": image_uuid, "storagePool": pool, "storageType": "zvol",
        "storageSize": disk_bytes, "storageEmulationType": "virtio-blk", "switchName": switch_name,
        "switchEmulationType": "virtio", "macId": mac_id, "cpuSockets": 1, "cpuCores": cores,
        "cpuThreads": 1, "ram": ram_bytes, "cloudInit": True, **seed,
        "bootRom": "uefi", "serial": True, "vncEnabled": False, "startAtBoot": False,
        "timeOffset": "utc",
    }
    directory = Path(directory)
    if directory.resolve(strict=True) != directory:
        raise SylveError("The Sylve VM attempt directory must be absolute and unaliased.")
    require_ancestors(directory)
    require_directory(directory, private=True)
    with tempfile.TemporaryDirectory(prefix="nco-sylve-vm-", dir=directory) as tmp:
        path = Path(tmp) / "vm.json"
        with path.open("x", encoding="utf-8") as request:
            path.chmod(0o600)
            json.dump(payload, request)
        result = client.command(binary, "vms", "create", "--file", str(path), timeout=600)
        storage_id, nic_id = _accepted_create(result, vm)
        # Record the exact native accepted fields before any separate readback.
        record("vm-created", {key: result[key] for key in (
            "created", "rid", "name", "storageAttachmentIds", "networkAttachmentIds",
            "macObjectIds", "generatedMacObjectIds",
        )})
    vm.update(storage_id=storage_id, nic_id=nic_id)
    profile, observed = _observe(binary, session, vm)
    if (observed["state"] != "stopped" or profile.get("startAtBoot") is not False
            or profile.get("bootRom") != "uefi"
            or not all(_same_number(profile.get(key), payload[key]) for key in
                       ("cpuSockets", "cpuCores", "cpuThreads", "ram"))
            or any(profile.get(key) != seed[key] for key in _SEED)):
        raise SylveError("Sylve did not read back the stopped VM with the requested sizing and seed.")
    record("vm-identity", dict(observed))
    return observed


def ensure_same(binary, session, vm, *, expected_state=None, boot_order=None) -> dict:
    """Reobserve the saved VM identity; return a fresh dict with its current state."""
    profile, observed = _observe(binary, session, vm)
    if any(observed[key] != vm.get(key) for key in ("id", "dataset", "guid", "bridge", "domain_uuid")):
        raise SylveError("Sylve VM identity changed; inspect it before continuing.")
    if expected_state is not None and observed["state"] != expected_state:
        raise SylveError("Sylve VM is not in the expected state.")
    if boot_order is not None and (profile.get("startAtBoot") is not True
                                   or not _same_number(profile.get("startOrder"), boot_order)):
        raise SylveError("Sylve did not confirm the requested VM autostart.")
    return observed


def lifecycle(binary, session, vm, action, *, record) -> dict:
    """Submit one identity-bound task. The caller verifies guest boot and readiness."""
    if action not in ("start", "reboot"):
        raise SylveError("Unsupported Sylve VM installation task.")
    ensure_same(binary, session, vm, expected_state="stopped" if action == "start" else "running")
    rid = vm["rid"]
    result = _object(client.command(binary, "vms", action, "--rid", str(rid)))
    task = result.get("taskId")
    if (not _positive(task) or not _same_number(result.get("rid"), rid)
            or result.get("action") != action):
        raise SylveError("Sylve did not confirm the exact VM task; inspect before retrying.")
    record("vm-task", {"id": task, "vm_id": vm["id"], "guest_type": "vm", "rid": rid, "action": action})

    deadline = time.monotonic() + 300
    while (remaining := deadline - time.monotonic()) > 0:
        status = _object(client.command(
            binary, "tasks", "get", "--id", str(task), timeout=min(remaining, 30),
        ))
        if (not _same_number(status.get("id"), task) or not _same_number(status.get("guestId"), rid)
                or status.get("guestType") != "vm" or status.get("action") != action):
            raise SylveError(f"Sylve task {task} does not match the requested VM operation.")
        if status.get("status") == "success":
            return ensure_same(binary, session, vm, expected_state="running")
        if status.get("status") not in ("queued", "running"):
            raise SylveError(f"Sylve task {task} did not succeed; inspect it in Sylve.")
        time.sleep(min(max(deadline - time.monotonic(), 0), 1))
    raise SylveError(f"Sylve task {task} is unresolved; inspect it before retrying.")


def enable_boot(binary, session, vm):
    """Enable native autostart only after the caller has verified the workload."""
    ensure_same(binary, session, vm, expected_state="running")
    client.command(binary, "vms", "config", "autostart", "--rid", str(vm["rid"]),
                   "--enabled=true", "--order", "0")
    ensure_same(binary, session, vm, expected_state="running", boot_order=0)
