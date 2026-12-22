"""Private fledglet attempt records; neither an inventory nor an ownership registry."""

from copy import deepcopy
from hashlib import sha256
import json
import re
import uuid

from . import nextcloud_fresh
from .private_files import atomic_json, atomic_write, read_private
from .recipe import DEFAULT_ADMIN_USERNAME, decode_json, installation_review


def _record_path(root, attempt_id):
    if not isinstance(attempt_id, str) or not re.fullmatch(r"[a-f0-9]{32}", attempt_id):
        raise ValueError("Invalid fledglet attempt ID")
    return root / ("attempt-" + attempt_id + ".json")


def _read_record(path):
    text = read_private(path)
    try:
        return decode_json(text)
    except (ValueError, RecursionError):
        raise ValueError("Invalid private installation record; no step was replayed") from None


def _digest(record):
    # Unlike Python equality, JSON distinguishes true, 1 and 1.0.
    try:
        return sha256(json.dumps(record, sort_keys=True, allow_nan=False).encode()).hexdigest()
    except (ValueError, RecursionError):
        raise ValueError("Invalid installation record; no step was replayed") from None


class Attempt:
    """Small checkpoint record; callers must hold locked_state throughout use."""

    def __init__(self, path, record):
        self.path = path
        self._record = record

    @classmethod
    def begin(cls, root, approved):
        review = installation_review(approved)
        attempt_id = uuid.uuid4().hex
        path = _record_path(root, attempt_id)
        try:
            path.lstat()
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError("Attempt ID already exists")
        record = {"id": attempt_id, "phase": "provisioning", "plan": review, "guests": {}}
        atomic_json(path, record)
        return cls(path, record)

    @classmethod
    def resume(cls, root, attempt_id):
        """Read a possible continuation; reopen under lock before continuing."""
        path = _record_path(root, attempt_id)
        record = _read_record(path)
        if not isinstance(record, dict) or record.get("id") != attempt_id:
            raise ValueError("Invalid fledglet attempt record")
        pending = record.get("pending_application")
        def digest(value):
            return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)

        if (record.get("phase") != "provisioned" or not isinstance(pending, dict) or not isinstance(pending.get("version"), str)
                or not digest(pending.get("inputs_sha256"))):
            raise ValueError(
                f"Attempt {attempt_id} is not at a safe continuation point. "
                "Inspect the recorded native resources; no step was replayed."
            )
        # Check the whole private record before displaying any saved fields. The
        # application input digest cannot be checked until after private prompts.
        checksum = record.pop("checkpoint_sha256", None)
        if checksum != _digest(record):
            raise ValueError("The reviewed attempt changed or is incompatible; no step was replayed")
        record["checkpoint_sha256"] = checksum
        plan = record.get("plan")
        roles = {"nextcloud"}
        if isinstance(plan, dict):
            if plan.get("office") == "onlyoffice":
                roles.add("office")
            if plan.get("talk") is True:
                roles.add("talk")
        native = pending.get("native_config_sha256")
        config_matches = (isinstance(native, dict) and native.keys() == roles and all(map(digest, native.values()))
                          if len(roles) > 1 else digest(native))
        planned = plan.get("guests") if isinstance(plan, dict) else None
        jail_roles = ({guest.get("role") for guest in planned if guest.get("kind") == "jail"}
                      if isinstance(planned, list) and all(isinstance(guest, dict) for guest in planned) else None)
        if (not isinstance(plan, dict) or type(plan.get("schema_version")) is not int or plan["schema_version"] != 2
                or not isinstance(plan.get("tls"), dict) or "mode" not in plan["tls"]
                or jail_roles != roles
                or not isinstance(record.get("guests"), dict) or record["guests"].keys() != roles
                or not all(isinstance(identity, dict) for identity in record["guests"].values())
                or not isinstance(record.get("datasets", {}), dict) or not config_matches):
            raise ValueError("Incomplete or incompatible installation checkpoint; use the original installer")
        nextcloud_fresh.validate_scope(plan)
        return cls(path, record)

    @property
    def id(self):
        return self._record["id"]

    def reopen(self, root):
        """Under the operation lock, compare the entire checkpoint seen at review."""
        current = Attempt.resume(root, self.id)
        if current.path != self.path or _digest(current._record) != _digest(self._record):
            raise ValueError("The reviewed attempt changed; no step was replayed")
        return current

    @property
    def review(self):
        # Don't allow a frontend or adapter to mutate the approved plan in place.
        return deepcopy(self._record["plan"])

    @property
    def guests(self):
        return {key: identity.copy() for key, identity in self._record["guests"].items()}

    @property
    def datasets(self):
        return self._record.get("datasets", {}).copy()

    @property
    def pending_application(self):
        return self._record["pending_application"].copy()

    def record_dataset(self, dataset, guid):
        if self._record["phase"] != "provisioning" and not (
            self._record["phase"] == "initializing" and self._vm_remaining()
        ):
            raise ValueError("Cannot change a provisioned dataset receipt")
        known = self._record.get("datasets", {})
        if dataset in known or not re.fullmatch(r"[1-9][0-9]*", guid):
            raise ValueError("Incomplete or repeated dataset identity")
        self._save(datasets=known | {dataset: guid})

    def record_pending_jail(self, native_id):
        """Record a confirmed create before obtaining the root dataset identity."""
        if self._record["phase"] != "provisioning" or "pending_jail" in self._record:
            raise ValueError("Cannot replace the newly created native jail receipt")
        self._save(pending_jail=native_id)

    def _vm_remaining(self):
        return any(guest["kind"] == "vm" and guest["role"] not in self._record["guests"]
                   for guest in self._record["plan"]["guests"])

    def record_pending_vm(self, rid):
        if (self._record["phase"] != "initializing" or not self._vm_remaining()
                or "pending_vm" in self._record or not (type(rid) is int and rid > 0)):
            raise ValueError("Cannot replace the newly created Sylve VM receipt")
        self._save(pending_vm=rid)

    def _save(self, **changes):
        if _digest(_read_record(self.path)) != _digest(self._record):
            raise ValueError("Attempt changed since it was opened; no step was replayed")
        record = self._record | changes
        if "guests" in changes:
            record.pop("pending_jail", None)
            if self._record["phase"] == "initializing":
                record.pop("pending_vm", None)
        if changes.get("phase") == "provisioned":
            record["checkpoint_sha256"] = _digest(record)
        elif changes.get("phase") == "initializing":
            record.pop("checkpoint_sha256")
            record.pop("pending_application", None)
        atomic_json(self.path, record)
        self._record = record

    def record_guest(self, role, *, native_id, dataset, guid):
        """Record a native identity actually created, not a planned name or JID."""
        if (not (type(native_id) is int and native_id > 0 or isinstance(native_id, str) and native_id)
                or not isinstance(dataset, str) or not dataset
                or not isinstance(guid, str) or not re.fullmatch(r"[1-9][0-9]*", guid)):
            raise ValueError("Incomplete native guest identity")
        selected = {guest["role"]: guest["kind"] for guest in self._record["plan"]["guests"]}
        guests = self.guests
        phase = "initializing" if selected.get(role) == "vm" else "provisioning"
        if self._record["phase"] != phase or role not in selected or role in guests:
            raise ValueError("Cannot replace or add an unselected guest identity")
        pending = "pending_vm" if phase == "initializing" else "pending_jail"
        if self._record.get(pending, native_id) != native_id:
            raise ValueError("The observed guest identity differs from the created guest")
        guests[role] = {"native_id": native_id, "dataset": dataset, "guid": guid}
        self._save(guests=guests)

    def provisioned(self, *, version, inputs_sha256, native_config_sha256):
        selected = {guest["role"] for guest in self._record["plan"]["guests"] if guest["kind"] == "jail"}
        if self._record["phase"] != "provisioning" or self._record["guests"].keys() != selected:
            raise ValueError("Cannot checkpoint incomplete provisioning")
        self._save(phase="provisioned", pending_application={
            "version": version, "inputs_sha256": inputs_sha256, "native_config_sha256": native_config_sha256,
        })

    def initializing(self):
        """Call before any irreversible application setup; never resume after this."""
        if self._record["phase"] != "provisioned":
            raise ValueError("Cannot start or repeat application initialization")
        self._save(phase="initializing")

    def complete(self, *, url, nextcloud_version, office_version=None, vm_access=None, jail_ssh=None):
        """Record static handoff only after application checks and native boot setup."""
        if self._record["phase"] != "initializing":
            raise ValueError("Cannot record handoff before application initialization")
        jail = self.guests["nextcloud"]["native_id"]
        management = (f"Use Sylve to manage jail CTID {jail}." if self._record["plan"]["manager"] == "sylve"
                      else f"Use jls, jexec and named service jail operations; configuration: /etc/jail.{jail}.conf.")
        extras = {}
        if self._record["plan"].get("nextcloud_edition") == "enterprise":
            extras["nextcloud_subscription"] = "Not activated by fledglet. Use Nextcloud's native Support settings."
        if jail_ssh is not None:
            extras["jail_ssh"] = jail_ssh
        if office_version is not None:
            if not vm_access or "office" not in vm_access:
                identity = self.guests["office"]["native_id"]
                manager = self._record["plan"]["manager"]
                management += (f" Manage ONLYOFFICE through Sylve (CTID {identity})." if manager == "sylve"
                               else f" ONLYOFFICE native configuration: /etc/jail.{identity}.conf.")
            extras["office_version"] = office_version
        for role, access in (vm_access or {}).items():
            identity = self.guests[role]["native_id"]
            manager = self._record["plan"]["manager"]
            workload = ("HaRP" if role == "harp" else
                        {"eurooffice": "Euro-Office", "collabora": "Collabora",
                         "onlyoffice-enterprise": "ONLYOFFICE Docs Enterprise"}[self._record["plan"]["office"]])
            management += (f" Manage {workload} through Sylve (VM RID {identity})." if manager == "sylve"
                           else f" Manage {workload} with vm-bhyve (VM {identity}).")
            extras[f"{role}_ssh"] = access
        if "talk" in self.guests:
            identity = self.guests["talk"]["native_id"]
            management += (f" Manage Talk HPB/TURN through Sylve (CTID {identity})."
                           if self._record["plan"]["manager"] == "sylve"
                           else f" Talk HPB/TURN native configuration: /etc/jail.{identity}.conf.")
        self._save(phase="complete", url=url, nextcloud_version=nextcloud_version, **extras,
                   handoff={
                       "management": management,
                       "maintenance": "Run /usr/local/www/nextcloud/occ as www inside the jail. "
                                      "Maintain updates, TLS, connectivity and backups independently.",
                       "credentials": self.path.with_suffix(".credentials.json").name,
                    })

    def write_handoff(self):
        """Export a static, readable summary without copying credentials."""
        record = self._record
        if record["phase"] != "complete":
            raise ValueError("No completed installation to report")
        handoff = record["handoff"]
        plan = record["plan"]
        lines = ["fledglet installation handoff", "", f"Nextcloud: {record['url']}",
                 f"Installed Nextcloud release: {record['nextcloud_version']}",
                 f"Nextcloud administrator: {plan.get('admin_username', DEFAULT_ADMIN_USERNAME)}"]
        if "office_version" in record:
            lines.append(f"Office ({plan['office']}): {record['office_version']}")
        lines.append(f"Credentials: {handoff['credentials']} (keep a separate private copy).")
        lines.extend(("", "Installed guests:"))
        for guest in plan["guests"]:
            identity = record["guests"][guest["role"]]
            hostname = f" ({guest['hostname']})" if "hostname" in guest else ""
            lines.append(f"  {guest['role']}: {guest['name']}{hostname}, {guest['network']['address']}; "
                         f"native ID: {identity['native_id']}; root dataset: {identity['dataset']}")
        if self.datasets:
            lines.extend(("", "Additional ZFS datasets:", *(f"  {name}" for name in sorted(self.datasets))))
        lines.extend(("", handoff["management"], handoff["maintenance"],
                      f"Full installation record: {self.path.name}",
                      "This file is for reference only. The installation does not depend on it.", ""))
        path = self.path.with_suffix(".handoff.txt")
        atomic_write(path, "\n".join(lines))
        return path
