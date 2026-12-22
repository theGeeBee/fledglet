"""Prepare one Alpine guest through Sylve for an independent checkout worker."""

import ipaddress
import os
import secrets
import time
from pathlib import Path

from .. import alpine_access, alpine_guest
from ..private_files import require_ancestors, require_directory
from . import client, virtual_machine, vm_console, vm_image, vm_seed


def prepare(binary, session, runner, *, node_id, rid, name, pool, attachment, image, disk_bytes,
            ram_bytes, cores, address, gateway, dns, timezone, directory, administrator, record, mac=None):
    """Create one stopped VM on an existing switch with static IPv4 or a DHCP reservation.

    The caller supplies an authenticated local session, an unused private working directory
    and the official image selection. record reports native IDs as they become known.
    """
    virtual_machine._check_rid(rid)
    if not all(type(value) is int and value > 0 for value in (disk_bytes, ram_bytes, cores)):
        raise ValueError("Select positive Sylve VM disk, memory and CPU sizes")
    if administrator is None:
        raise ValueError("Select a separate administrator SSH credential before creating an Alpine VM")
    directory = Path(directory)
    if not directory.is_absolute():
        raise ValueError("Supply the absolute Sylve VM working directory")
    require_ancestors(directory)
    require_directory(directory, private=True)
    if any(directory.iterdir()):
        raise ValueError("The Sylve VM working directory is not empty")
    client.require_local_node(runner, node_id)
    administrator.verify_agent(runner)
    (kind, identifier), bridge = client.selected_switch(binary, attachment)

    nonce = secrets.token_hex(16)
    marker = vm_seed.MARKER_PREFIX + nonce
    instance_id = "sylve-" + nonce
    if mac is None:
        if "/" not in address:
            raise ValueError("Supply the reserved MAC for Alpine DHCP")
        mac = "02:" + secrets.token_bytes(5).hex(":")
    keys = alpine_access.native_key_pair(runner, directory, "admin")
    seed = vm_seed.render_seed(instance_id=instance_id, hostname=name.lower().replace("_", "-"),
                               client_public_key=keys["public_key"],
                               marker=marker, address=address, gateway=gateway, dns=dns, mac=mac,
                               timezone=timezone, administrator_public_key=administrator.key)
    selector = administrator.identity_file(directory, keys["public_key"])
    key_paths = tuple(Path(value) for value in (keys["private_path"], keys["public_path"], selector))
    key_identities = tuple(map(alpine_access.key_file_identity, key_paths))
    medium = vm_image.ensure_download(binary, pool, image, record=record)
    mac_id = virtual_machine.create_mac(binary, name=name + "-mac", address=mac, record=record)
    identity = virtual_machine.create_vm(
        binary, session, rid, name=name, pool=pool, switch_kind=kind, switch_id=identifier,
        switch_name=attachment, mac_id=mac_id, mac_address=mac, image_uuid=medium["uuid"],
        disk_bytes=disk_bytes, ram_bytes=ram_bytes, cores=cores, seed=seed, directory=directory, record=record,
    )
    if identity["bridge"] != bridge:
        raise client.SylveError("The selected VM switch changed during creation.")
    return {"identity": identity, "directory": directory, "instance_id": instance_id, "marker": marker,
            "address": address, "gateway": gateway, "dns": tuple(dns), "keys": keys,
            "administrator": administrator, "key_paths": key_paths, "key_identities": key_identities}


def start(binary, session, runner, slot, *, record):
    """Start the created VM, pin its serial host key and wait for its prepared network."""
    identity, directory = slot["identity"], slot["directory"]
    virtual_machine.lifecycle(binary, session, identity, "start", record=record)

    def verify():
        virtual_machine.ensure_same(binary, session, identity, expected_state="running")

    verify()
    try:
        host_key = vm_console.capture_public_key(binary, identity["rid"], slot["marker"])
    finally:
        verify()
    address = str(ipaddress.IPv4Interface(slot["address"]).ip)
    known_hosts = directory / "known_hosts"
    pin = alpine_access.known_hosts_entry(address, host_key)
    with os.fdopen(os.open(known_hosts, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
        stream.write(pin)
    run = alpine_access.guest_runner(runner, address=address, known_hosts=known_hosts,
                                    identity_path=slot["key_paths"][0], verify_vm=verify)
    administrator_run = alpine_access.guest_runner(
        runner, address=address, known_hosts=known_hosts, identity_path=slot["key_paths"][2],
        verify_vm=verify, administrator=slot["administrator"],
    )
    boot_id = alpine_guest.wait_boot(run, instance_id=slot["instance_id"], address=slot["address"],
                                     gateway=slot["gateway"], dns=slot["dns"])
    return slot | {"run": run, "administrator_run": administrator_run, "host_key": host_key, "boot_id": boot_id}


def prepare_for_apply(binary, session, runner, *, node_id, plan, guest, sizing, directory, image, administrator, record):
    """Allocate and boot a fresh reviewed Alpine guest through Sylve."""
    # Sylve can accept creation even when vms list hides existing VMs because
    # virtualization is disabled. Observe the selected service before allocating.
    settings = session.request("GET", "/system/basic-settings")
    services = settings.get("services") if isinstance(settings, dict) else None
    if not isinstance(services, list):
        raise client.SylveError("Sylve did not report its enabled services.")
    if "virtualization" not in services:
        raise client.SylveError("Enable Virtualization in Sylve and prepare its local libvirt service before VM Apply.")

    name, network = guest["name"], guest["network"]
    vms = client.command(binary, "vms", "list")
    client._check_records(vms, "VM", "rid", "name")
    if any(row["name"] == name for row in vms):
        raise client.SylveError(f"The requested VM name is already in use in Sylve: {name}.")
    jails = client.command(binary, "jails", "list")
    client._check_records(jails, "jail", "ctId")
    available = sorted(set(range(1, 10000)) - {row["rid"] for row in vms} - {row["ctId"] for row in jails})
    if not available:
        raise client.SylveError("No unused VM RID was found in the native Sylve inventory.")
    # Native create arbitrates any concurrent or other guest-type allocation.
    slot = prepare(
        binary, session, runner, node_id=node_id, rid=secrets.choice(available), name=name, pool=plan["pool"],
        attachment=network["attachment"], image=image, disk_bytes=sizing["disk_gib"] * 1024**3,
        ram_bytes=sizing["memory_mb"] * 1024**2, cores=sizing["cpus"], address=network["address"],
        gateway=network.get("gateway"), dns=network.get("dns", ()), mac=network.get("mac"),
        timezone=plan["timezone"], directory=directory, administrator=administrator, record=record,
    )
    return start(binary, session, runner, slot, record=record)


def reboot(binary, session, slot, *, record):
    """Prove a different boot of the same volume and re-observe guest network readiness."""
    virtual_machine.lifecycle(binary, session, slot["identity"], "reboot", record=record)
    deadline = time.monotonic() + 120
    while (remaining := deadline - time.monotonic()) > 0:
        result = slot["run"](("/bin/cat", "/proc/sys/kernel/random/boot_id"),
                             check=False, timeout=min(remaining, 10))
        if result.returncode == 0 and result.stdout.strip() != slot["boot_id"]:
            break
        if result.returncode not in (0, 255):
            raise client.SylveError("Alpine did not confirm a new boot.")
        time.sleep(min(max(deadline - time.monotonic(), 0), 2))
    else:
        raise client.SylveError("Alpine did not report a new boot before the readiness deadline.")
    boot_id = alpine_guest.wait_boot(slot["run"], instance_id=slot["instance_id"], address=slot["address"],
                                    gateway=slot["gateway"], dns=slot["dns"])
    if boot_id == slot["boot_id"]:
        raise client.SylveError("Alpine boot identity did not change.")
    return slot | {"boot_id": boot_id}


def handoff(binary, session, slot):
    """Retire the temporary credential and enable native boot after workload verification."""
    paths, directory = slot["key_paths"], slot["directory"]
    if tuple(map(alpine_access.key_file_identity, paths)) != slot["key_identities"]:
        raise ValueError("Sylve VM provisioning keys changed before handoff")
    note = f"\n{slot['marker']} {alpine_guest.public_key(slot['host_key'])}\n"
    alpine_access.retire(slot["run"], slot["administrator_run"], temporary_key=slot["keys"]["public_key"],
                         administrator_key=slot["administrator"].key, console_note=note)
    if tuple(map(alpine_access.key_file_identity, paths)) != slot["key_identities"]:
        raise ValueError("Sylve VM provisioning keys changed during handoff")
    for path in paths:
        path.unlink()
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    virtual_machine.enable_boot(binary, session, slot["identity"])
