"""Prepare or re-open a selected application jail and hand it over to Sylve."""

import hashlib
import json
import re
import secrets
from pathlib import Path

from .. import jail_exec, jail_network, jail_prepare, nextcloud_storage, office_jail
from . import client, jails, storage
from .client import SylveError


def _selected_guest(review, role):
    for guest in review["guests"]:
        if (guest["role"], guest["manager"], guest["kind"]) == (role, "sylve", "jail"):
            return guest
    raise SylveError(f"The reviewed plan does not select a Sylve {role} jail.")


def _new_ctid(binary, name):
    rows = client.command(binary, "jails", "list")
    client._check_records(rows, "jail", "ctId", "name")
    if any(row["name"] == name for row in rows):
        raise SylveError(f"The requested jail name is already in use in Sylve: {name}.")
    available = sorted(set(range(100, 10000)) - {row["ctId"] for row in rows})
    if not available:
        raise SylveError("No unused jail CTID was found in the native inventory.")
    # Native create arbitrates the cluster-wide ID against all guest types.
    # A rejected or ambiguous native creation is never replayed with another ID.
    return secrets.choice(available)


def _verify_attachment(profile, selected, switch):
    rows = profile.get("networks")
    dhcp = selected["method"] == "dhcp"
    if isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict):
        row = rows[0]
        if (type(row.get("switchId")) is int
                and (row.get("switchType"), row["switchId"]) == switch and row.get("dhcp") is dhcp):
            return row
    raise SylveError("The native jail does not have the reviewed Sylve switch and address method.")


def _storage_layout(jail, database, settings=None):
    root = jails._path(jail["root"])
    args = (jail["name"], jail["dataset"], str(root))
    if jail.get("role") == "talk":
        return ()
    options = {"storage": settings, "native_mount": True}
    volumes = (office_jail.volumes(*args, **options) if jail.get("role") == "office"
               else nextcloud_storage.volumes(database, *args, **options))
    return storage.projections(root, volumes)


def _install_mounts(session, jail, database, record, *, settings=None):
    layout = list(_storage_layout(jail, database, settings))
    return storage.install_mounts(session, jail, layout, record) if layout else []


def _checked_runner(prepared, runner, nic, *, provisioned=None):
    jail = prepared["jail"]
    run = jail_exec.bind(runner, lambda: jails.observe_runtime(jail), prepared["runtime"])
    storage.verify_storage(jail, prepared["storage"])
    release = run(("/bin/freebsd-version", "-u"), timeout=15).stdout.strip()
    if not re.fullmatch(re.escape(prepared["release"]) + r"(?:-p[0-9]+)?", release):
        raise SylveError("The live Sylve jail userland does not match the reviewed FreeBSD release.")
    if provisioned is not None:
        provisioned()
    interface = _live_interface(prepared, runner, nic)
    jails.verify_selected_address(run, prepared["guest"], interface=interface)
    return run


def _live_interface(prepared, runner, nic):
    runtime = prepared["runtime"]
    if runner.output("/usr/sbin/jls", "-j", str(runtime["jid"]), "vnet") != "new":
        raise SylveError("The live Sylve jail does not have its own VNET.")
    network_id = nic.get("id")
    if type(network_id) is not int or network_id <= 0:
        raise SylveError("Sylve did not identify the selected jail attachment.")
    epair = f"{prepared['jail']['kernel_name']}_net{network_id}"
    # Sylve configures VLAN-filtered members separately; check actual bridge
    # membership for both paths without imposing a VLAN or filtering policy.
    bridge_info = runner.output("/sbin/ifconfig", "-n", prepared["bridge"])
    if not jail_network.bridge_has_member(bridge_info, epair + "a"):
        raise SylveError("The live Sylve jail interface is not on the selected bridge.")
    return epair + "b"


def prepare(review, runner, *, binary, session, node_id, release, record, provisioned=None, role="nextcloud"):
    """Create, mount and start the reviewed jail using an authenticated local session.

    The caller supplies node_id from login and calls handoff on exit to revoke
    that session. record(kind, fields) receives confirmed native identities.
    provisioned(native_config_sha256) checkpoints the live jail and storage before network checks.
    """
    guest = _selected_guest(review, role)
    client.require_local_node(runner, node_id)
    jail_prepare.require_compatible_kernel(runner.output, release)
    runner.run("/usr/sbin/service", "sylve", "enabled", timeout=15)
    switch, bridge = client.selected_switch(binary, guest["network"]["attachment"])
    ctid = _new_ctid(binary, guest["name"])
    try:
        bootstrap = jails.ensure_bootstrap(binary, review["pool"], release)
    except SylveError as error:
        raise SylveError(f"Sylve could not prepare the FreeBSD {release} Base bootstrap in {review['pool']}. "
                         f"Check the bootstrap in Sylve before retrying. {error}") from None
    options = "sysvsem = new;" if role == "nextcloud" else ""
    if role == "nextcloud" and review["database"] == "postgresql":
        options += "\nsysvshm = new;"
    try:
        jail = jails.create_selected_jail(binary, session, review, role, ctid, bootstrap,
                                         record=record, options=options)
    except SylveError as error:
        raise SylveError(f"Sylve jail creation for CTID {ctid} was not verified: {error}") from None
    _verify_attachment(jails._api_jail(session, jail), guest["network"], switch)
    projections = _install_mounts(session, jail, review["database"], record, settings=review.get("storage"))
    jail_exec.require_restricted_devfs(runner.output, 61181)
    runtime = jails.lifecycle(binary, jail, "start", record=record)
    prepared = {"root": Path(jail["root"]), "jail": jail, "runtime": runtime,
                "guest": guest, "switch": switch, "bridge": bridge, "release": release, "storage": projections}
    profile = jails._api_jail(session, jail)
    nic = _verify_attachment(profile, guest["network"], switch)

    def checkpoint():
        layout = _storage_layout(jail, review["database"], review.get("storage"))
        _verify_fstab(profile, layout)
        provisioned(_native_config_digest(profile, nic, bridge))

    return prepared | {
        "run": _checked_runner(prepared, runner, nic, provisioned=checkpoint if provisioned is not None else None),
    }


def _verify_fstab(profile, layout):
    if profile.get("fstab") != "".join(line for _, _, line in layout):
        raise SylveError("The persisted Sylve fstab does not match the reviewed storage projections.")


def _native_config_digest(profile, nic, bridge):
    # Keep the jail and selected NIC configuration. Runtime state, switch
    # inventory and administrator-managed VLAN policy do not identify them.
    fields = ("id", "type", "startAtBoot", "inheritIPv4", "inheritIPv6", "cleanEnvironment", "execTimeout",
              "resolvConf", "devfsRuleset", "allowedOptions", "additionalOptions", "jailHooks", "fstab", "storages")
    network_fields = ("id", "jid", "switchId", "switchType", "hostInterface", "dhcp", "slaac",
                      "defaultGateway", "macId", "ipv4Id", "ipv4GwId", "ipv6Id", "ipv6GwId")
    saved = {"jail": {key: profile.get(key) for key in fields},
             "network": {key: nic.get(key) for key in network_fields}, "bridge": bridge}
    for key in ("macObj", "ipv4Obj", "ipv4GwObj", "ipv6Obj", "ipv6GwObj"):
        obj = nic.get(key)
        saved["network"][key] = (
            {field: obj.get(field) for field in ("id", "type", "entries")} if isinstance(obj, dict) else obj
        )
    encoded = json.dumps(saved, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def resume_prepared(review, runner, *, binary, session, node_id, identity, datasets, native_config_sha256, role="nextcloud"):
    """Re-observe only the recorded pre-initialization jail and its projections."""
    guest = _selected_guest(review, role)
    if not isinstance(identity, dict):
        raise SylveError("Resume requires the original Sylve jail receipt.")
    ctid = identity.get("native_id")
    jails._check_ctid(ctid)
    pool, guid = review["pool"], identity.get("guid")
    dataset = f"{pool}/sylve/jails/{ctid}"
    if (identity.get("dataset") != dataset or not isinstance(guid, str)
            or not re.fullmatch(r"[1-9][0-9]*", guid)):
        raise SylveError("Resume requires the original Sylve root dataset and GUID.")
    if not isinstance(native_config_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", native_config_sha256):
        raise SylveError("Resume requires the original Sylve configuration receipt.")

    client.require_local_node(runner, node_id)
    jail_prepare.require_compatible_kernel(runner.output, review["jail_release"])
    runner.run("/usr/sbin/service", "sylve", "enabled", timeout=15)
    profile = session.request("GET", f"/jail/{ctid}")
    jail_id = profile.get("id") if isinstance(profile, dict) else None
    if type(jail_id) is not int or jail_id <= 0:
        raise SylveError("Sylve did not return a jail record ID for the recorded CTID.")
    root = jails._api_root(session, ctid)
    jail = {"ctid": ctid, "id": jail_id, "name": guest["name"], "hostname": guest.get("hostname", guest["name"]),
             "pool": pool, "dataset": dataset, "guid": guid, "root": str(root),
             "kernel_name": jails._kernel_name(ctid)}
    if role != "nextcloud":
        jail["role"] = role
    jails._jail_record(profile, jail)

    layout = list(_storage_layout(jail, review["database"], review.get("storage")))
    expected_names = {item.name for item, _, _ in layout}
    if (not isinstance(datasets, dict) or datasets.keys() != expected_names
            or any(not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]*", value)
                   for value in datasets.values())):
        raise SylveError("Resume requires the complete original Sylve projection dataset receipts.")
    projections = [entry | {"guid": datasets[item.name]} for item, entry, _ in layout]
    selected = guest["network"]
    _verify_fstab(profile, layout)
    jail_exec.require_restricted_devfs(runner.output, 61181)

    switch, bridge = client.selected_switch(binary, selected["attachment"])
    nic = _verify_attachment(profile, selected, switch)
    if _native_config_digest(profile, nic, bridge) != native_config_sha256:
        raise SylveError("The persistent Sylve jail configuration changed after provisioning.")
    runtime = jails.observe_runtime(jail)
    if runtime is None or runtime["dying"]:
        raise SylveError("Resume requires the recorded Sylve jail to be running.")
    prepared = {"root": root, "jail": jail, "runtime": runtime,
                "guest": guest, "switch": switch, "bridge": bridge, "release": review["jail_release"],
                "storage": projections}
    return prepared | {"run": _checked_runner(prepared, runner, nic)}


def restart(prepared, runner, *, binary, session, record):
    """Restart the exact jail and check its mounts and network again."""
    jail = prepared["jail"]
    nic = _verify_attachment(jails._api_jail(session, jail), prepared["guest"]["network"], prepared["switch"])
    jail_exec.require_restricted_devfs(runner.output, 61181)
    runtime = jails.lifecycle(binary, jail, "restart", record=record, expected_runtime=prepared["runtime"])
    restarted = prepared | {"runtime": runtime}
    return restarted | {"run": _checked_runner(restarted, runner, nic)}


def enable_autostart(prepared, *, session):
    """Enable native boot after the caller has confirmed application readiness."""
    jails.enable_boot(session, prepared["jail"], expected_runtime=prepared["runtime"])


def handoff(session):
    """Release the install-time login; Sylve owns the native configuration."""
    session.revoke()
