"""Sylve-native jail creation, start, restart and autostart."""

import json
import re
import subprocess
import tempfile
import time
from pathlib import Path

from .. import jail_network
from . import client
from .client import SylveError


def _native(*argv):
    """Run a bounded FreeBSD observation (or an explicit storage seed copy)."""
    try:
        result = subprocess.run(
            argv, cwd="/", env={"PATH": "/sbin:/bin:/usr/sbin:/usr/bin"},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False,
        )
        if not result.returncode and not result.stderr:
            return result.stdout.decode("utf-8")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    raise SylveError(f"Native {Path(argv[0]).name} did not confirm the requested operation.")


def _path(value):
    if (not isinstance(value, str) or not re.fullmatch(r"/[^\s\\\x00-\x1f\x7f]+", value)
            or "#" in value or str(Path(value)) != value or ".." in Path(value).parts
            or value.startswith("//")):
        raise SylveError("Unsupported or ambiguous native mount path.")
    return Path(value)


def _mounts():
    try:
        inventory = json.loads(_native("/sbin/mount", "--libxo", "json", "-p"))["mount"]["fstab"]
        rows = [[entry[key] for key in ("device", "mntpoint", "fstype", "opts")] for entry in inventory]
        if not isinstance(inventory, list) or not all(
            all(isinstance(value, str) for value in row) and Path(row[1]).is_absolute() for row in rows
        ):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise SylveError("Malformed FreeBSD mount inventory.") from None
    return rows


def _zfs_mount(dataset, mountpoint, guid=None, *, mounts=None):
    output = _native(
        "/sbin/zfs", "list", "-Hp", "-t", "filesystem", "-o", "name,guid,mountpoint,mounted", dataset,
    )
    fields = output.rstrip("\n").split("\t")
    if (len(fields) != 4 or fields[0] != dataset
            or not re.fullmatch(r"[1-9][0-9]*", fields[1])
            or (guid is not None and fields[1] != guid)
            or fields[2:] != [str(mountpoint), "yes"]):
        raise SylveError("ZFS did not report the expected mounted filesystem identity.")
    root = _path(str(mountpoint))
    rows = _mounts() if mounts is None else mounts
    if ([row[:3] for row in rows if row[1] == str(root)] != [[dataset, str(root), "zfs"]]
            or root.resolve(strict=True) != root or not root.is_dir()):
        raise SylveError("The expected filesystem does not cover its actual mountpoint.")
    return fields[1]


def _check_ctid(ctid):
    if type(ctid) is not int or not 1 <= ctid <= 9999:
        raise SylveError("Provide a native Sylve jail CTID between 1 and 9999.")


def _kernel_name(ctid):
    # Sylve jails exec and the lifecycle service use the same base-26 CTID
    # encoding. The managed display name is not the kernel jail name.
    _check_ctid(ctid)
    name = ""
    for _ in range(5):
        ctid, digit = divmod(ctid, 26)
        name = chr(ord("a") + digit) + name
    return name


def _jail_record(value, jail):
    if (not isinstance(value, dict) or type(value.get("ctId")) is not int
            or type(value.get("id")) is not int
            or (value["ctId"], value["id"], value.get("name"), value.get("hostname"))
            != (jail["ctid"], jail["id"], jail["name"], jail["hostname"])):
        raise SylveError("Sylve jail identity changed; inspect native state before continuing.")
    stores = value.get("storages")
    if not isinstance(stores, list) or not all(isinstance(row, dict) for row in stores):
        raise SylveError("Sylve jail root storage metadata is missing.")
    bases = [row for row in stores if row.get("isBase") is True]
    if (len(bases) != 1
            or (bases[0].get("pool"), bases[0].get("guid")) != (jail["pool"], jail["guid"])):
        raise SylveError("Sylve jail root storage identity changed.")
    return value


def _api_root(session, ctid):
    root = session.request("GET", f"/jail/{ctid}/root-mountpoint")
    if not isinstance(root, dict):
        raise SylveError("Sylve did not return the jail root mountpoint.")
    return _path(root.get("mountPoint"))


def _api_jail(session, jail):
    profile = _jail_record(session.request("GET", f"/jail/{jail['ctid']}"), jail)
    if str(_api_root(session, jail["ctid"])) != jail["root"]:
        raise SylveError("Sylve returned a different jail root mountpoint.")
    return profile


def observe_runtime(jail):
    """Return exact live JID/name/root, a dying match, or None after successful inventory."""
    try:
        rows = json.loads(_native(
            "/usr/sbin/jls", "--libxo", "json", "-d", "jid", "name", "path", "host.hostname", "dying",
        ))["jail-information"]["jail"]
    except (ValueError, KeyError, TypeError):
        raise SylveError("Could not parse the FreeBSD jail inventory.") from None
    if not isinstance(rows, list):
        raise SylveError("Malformed FreeBSD jail inventory.")
    expected_name = _kernel_name(jail["ctid"])
    matches = []
    jids = set()
    for row in rows:
        if not isinstance(row, dict) or any(
            not isinstance(row.get(key), str) for key in ("jid", "name", "path", "host.hostname", "dying")
        ):
            raise SylveError("Malformed FreeBSD jail identity.")
        if (not re.fullmatch(r"[1-9][0-9]*", row["jid"])
                or row["dying"] not in ("true", "false") or row["jid"] in jids):
            raise SylveError("Ambiguous FreeBSD jail identity.")
        jids.add(row["jid"])
        if row["name"] == expected_name or row["path"] == jail["root"]:
            if (row["name"], row["path"], row["host.hostname"]) != (
                expected_name, jail["root"], jail["hostname"],
            ):
                raise SylveError("Live jail name, root or hostname does not match the Sylve CTID.")
            matches.append({
                "jid": int(row["jid"]), "name": row["name"], "root": row["path"],
                "dying": row["dying"] == "true",
            })
    live = [row for row in matches if not row["dying"]]
    if len(live) > 1:
        raise SylveError("Multiple live kernel jails match the Sylve jail identity.")
    if live:
        # jls -d also includes the old dying JID after a native restart.
        return live[0]
    if len(matches) > 1:
        raise SylveError("Multiple dying kernel jails match the Sylve jail identity.")
    return matches[0] if matches else None


def ensure_bootstrap(binary, pool, release) -> str:
    """Wait for Sylve's selected FreeBSD Base bootstrap, including safe reuse by Sylve."""
    match = re.fullmatch(r"([0-9]+)\.([0-9]+)(?:-RELEASE(?:-p[0-9]+)?)?", release)
    if match is None:
        raise SylveError("Sylve Base bootstrap requires a FreeBSD major.minor release.")
    major, minor = map(int, match.groups())
    entry = client.command(
        binary, "jails", "bootstrap", "create", "--pool", pool, "--version", f"{major}.{minor}",
        "--type", "base", "--wait", timeout=32 * 60,
    )
    if (not isinstance(entry, dict)
            or (entry.get("pool"), entry.get("major"), entry.get("minor"), entry.get("type"))
            != (pool, major, minor, "base")
            or entry.get("status") != "completed" or entry.get("exists") is not True
            or not isinstance(entry.get("name"), str) or not entry["name"]):
        raise SylveError("Sylve did not confirm the selected Base bootstrap.")
    return entry["name"]


def create_selected_jail(binary, session, review, role, ctid, bootstrap, *, record, options=""):
    """Create on the switch selected in the fledglet plan, without managing the network."""
    _check_ctid(ctid)
    guest = next((guest for guest in review["guests"] if guest["role"] == role), None)
    if guest is None or (guest["manager"], guest["kind"]) != ("sylve", "jail"):
        raise SylveError("The reviewed plan did not select this Sylve jail.")
    net = guest["network"]
    dhcp = net["method"] == "dhcp"
    return _create_stopped(
        binary, session, ctid=ctid, pool=review["pool"], switch=net["attachment"], mac=net.get("mac", ""),
        bootstrap=bootstrap, role=role, name=guest["name"], hostname=guest.get("hostname", guest["name"]),
        address="" if dhcp else net["address"], gateway="" if dhcp else net.get("gateway", ""),
        dns=() if dhcp else net.get("dns", ()), options=options, record=record, dhcp=dhcp,
    )


def verify_selected_address(run, guest, *, interface=None):
    """Use a checked running-jail worker after native start."""
    if not jail_network.verify_ipv4(run, guest["network"], interface=interface):
        raise jail_network.SelectionError(
            f"The {guest['role']} jail did not receive {guest['network']['address']}; "
            "check its selected switch and network settings before continuing."
        )
    jail_network.verify_gateway_and_dns(run, guest["network"], interface=interface)


def _create_stopped(binary, session, *, ctid, pool, switch, mac, bootstrap, role, name,
                    hostname, address, gateway, dns, options, record, dhcp=False):
    payload = {
        "ctId": ctid, "name": name, "hostname": hostname,
        "pool": pool, "bootstrapName": bootstrap, "switchName": switch, "type": "freebsd",
        "ipv4Raw": address, "ipv4GwRaw": gateway,
        "macRaw": mac, "inheritIPv4": False, "inheritIPv6": False, "dhcp": dhcp, "slaac": False,
        "startAtBoot": False, "resourceLimits": False, "cleanEnvironment": True,
        "allowedOptions": ["allow.mount.devfs"], "additionalOptions": options,
        "resolvConf": "".join(f"nameserver {address}\n" for address in dns),
    }
    with tempfile.TemporaryDirectory(prefix="nco-sylve-jail-", dir="/var/tmp") as tmp:
        file = Path(tmp) / "jail.json"
        # TemporaryDirectory is 0700; Sylve reads this file from the local CLI.
        with file.open("x", encoding="utf-8") as request:
            file.chmod(0o600)
            json.dump(payload, request)
        result = client.command(binary, "jails", "create", "--file", str(file), timeout=600)
    if (not isinstance(result, dict) or result.get("created") is not True
            or type(result.get("ctId")) is not int or result["ctId"] != ctid
            or result.get("name") != payload["name"]):
        raise SylveError("Sylve did not confirm the requested jail creation; do not retry blindly.")
    record("jail-created", {"ctid": ctid, "name": payload["name"]})
    profile = client.command(binary, "jails", "get", "--ctid", str(ctid))
    if not isinstance(profile, dict) or type(profile.get("id")) is not int or profile["id"] <= 0:
        raise SylveError("Sylve did not return a jail record ID.")
    stores = profile.get("storages")
    if not isinstance(stores, list) or not all(isinstance(row, dict) for row in stores):
        raise SylveError("Sylve jail root storage metadata is missing.")
    bases = [row for row in stores if row.get("isBase") is True]
    guid = bases[0].get("guid") if len(bases) == 1 else None
    if not isinstance(guid, str) or not re.fullmatch(r"[1-9][0-9]*", guid):
        raise SylveError("Sylve did not return the jail root ZFS GUID.")
    root = _api_root(session, ctid)
    jail = {
        "ctid": ctid, "id": profile["id"], "name": payload["name"], "hostname": payload["hostname"],
        "pool": pool, "dataset": f"{pool}/sylve/jails/{ctid}",
        "guid": guid, "root": str(root), "kernel_name": _kernel_name(ctid),
    }
    if role != "nextcloud":
        jail["role"] = role
    _jail_record(profile, jail)
    if profile.get("startAtBoot") is not False or observe_runtime(jail) is not None:
        raise SylveError("The newly created jail is not stopped with autostart disabled.")
    _zfs_mount(jail["dataset"], root, guid)
    record("jail-identity", dict(jail))
    return jail


def lifecycle(binary, jail, action, *, record, expected_runtime=None) -> dict:
    """Start or restart the installation jail and verify the resulting JID."""
    if action not in ("start", "restart"):
        raise SylveError("Unsupported Sylve jail installation task.")
    ctid = jail["ctid"]
    _jail_record(client.command(binary, "jails", "get", "--ctid", str(ctid)), jail)
    _zfs_mount(jail["dataset"], jail["root"], jail["guid"])
    before = observe_runtime(jail)
    if expected_runtime is not None and before != expected_runtime:
        raise SylveError("The live jail identity changed; no lifecycle task was submitted.")
    if (action == "start" and before is not None
            or action != "start" and (before is None or before["dying"])):
        raise SylveError("Unexpected jail state before the requested lifecycle task.")
    result = client.command(binary, "jails", action, "--ctid", str(ctid))
    task = result.get("taskId") if isinstance(result, dict) else None
    if (type(task) is not int or task <= 0
            or type(result.get("ctId")) is not int or result["ctId"] != ctid
            or result.get("action") != action):
        raise SylveError("Sylve did not return an exact lifecycle task; inspect before retrying.")
    record("jail-task", {"ctid": ctid, "task_id": task, "action": action})
    deadline = time.monotonic() + 300
    while (remaining := deadline - time.monotonic()) > 0:
        status = client.command(binary, "tasks", "get", "--id", str(task), timeout=min(remaining, 30))
        if (not isinstance(status, dict)
                or type(status.get("id")) is not int or type(status.get("guestId")) is not int
                or (status["id"], status["guestId"], status.get("guestType"), status.get("action"))
                != (task, ctid, "jail", action)):
            raise SylveError(f"Sylve task {task} does not match the requested jail operation.")
        if status.get("status") == "success":
            break
        if status.get("status") not in ("queued", "running"):
            raise SylveError(f"Sylve task {task} did not succeed; inspect it in Sylve.")
        time.sleep(min(max(deadline - time.monotonic(), 0), 1))
    else:
        raise SylveError(f"Sylve task {task} is unresolved; inspect it before retrying.")
    _jail_record(client.command(binary, "jails", "get", "--ctid", str(ctid)), jail)
    after = observe_runtime(jail)
    if after is None or after["dying"] or (before is not None and before["jid"] == after["jid"]):
        raise SylveError(f"Sylve {action} task {task} did not establish a new live jail.")
    return after


def enable_boot(session, jail, *, expected_runtime=None):
    """Enable and read back native autostart after the controller verifies the application."""
    profile = _api_jail(session, jail)
    _zfs_mount(jail["dataset"], jail["root"], jail["guid"])
    runtime = observe_runtime(jail)
    if runtime is None or runtime["dying"]:
        raise SylveError("An exact live jail is required before enabling boot.")
    if expected_runtime is not None and runtime != expected_runtime:
        raise SylveError("The live jail identity changed after readiness; autostart was not enabled.")
    order = profile.get("startOrder")
    if type(order) is not int or order < 0:
        raise SylveError("Sylve did not report a usable native boot order.")
    session.request(
        "PUT", f"/jail/{jail['ctid']}/options/boot-order", {"startAtBoot": True, "bootOrder": order},
    )
    after = _jail_record(session.request("GET", f"/jail/{jail['ctid']}"), jail)
    if after.get("startAtBoot") is not True or after.get("startOrder") != order:
        raise SylveError("Sylve did not read back the requested native boot settings.")
