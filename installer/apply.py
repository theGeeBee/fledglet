"""Attended fledglet installation through native jails or Sylve."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys

from . import alpine_access, alpine_guest, application as apps, docker_guest, eurooffice, jail_network, jail_staging
from . import nextcloud_fresh, nextcloud_storage, nextcloud_user, nextcloud_worker, office_jail, recipe, talk, talk_jail
from .attempt import Attempt
from .branding import welcome
from .native_run import Runner
from .office_archive import Archive as OfficeArchive, OfficeArchiveError
from .paths import INSTALLER_STATE_DIR, PROJECT_ROOT
from .private_files import OperationLockBusy, atomic_json, locked_state, require_ancestors, require_directory
from .terminal_input import read_secret


def _host(runner):
    if os.geteuid() != 0 or os.uname().sysname != "FreeBSD" or os.uname().machine != "amd64":
        raise ValueError("Run on a FreeBSD 15+ amd64 host as root")
    release = runner.output("/bin/freebsd-version", "-u")
    major = release.partition(".")[0]
    if not major.isascii() or not major.isdecimal() or int(major) < 15:
        raise ValueError("FreeBSD 15 or later is required")
    if runner.output("/sbin/sysctl", "-n", "security.jail.jailed") != "0":
        raise ValueError("Run on the FreeBSD host, outside a jail")


def _verify(run, review, spec, certificates, admin_password):
    ca_file = nextcloud_worker.INSTALLED_CA if "ca.pem" in certificates else ""
    expected_apps = list(review["apps"])
    if connector := {"eurooffice": "eurooffice", "collabora": "richdocuments",
                     "onlyoffice-enterprise": "onlyoffice"}.get(review["office"]):
        expected_apps.append(connector)
    nextcloud_worker.verify(run, apps=expected_apps, url=spec["public_url"], ca_file=ca_file)
    with nextcloud_worker.worker_failure(
        "Client Push listener after restart",
        "Inspect /var/log/cloud-notify-push/notify_push.log as root in the retained jail."
    ):
        nextcloud_worker.verify_push_listener(run)
    if "files_antivirus" in review["apps"]:
        for service in ("clamav_clamd", "clamav_freshclam"):
            with nextcloud_worker.worker_failure(f"{service} after restart", "Check ClamAV in the retained jail."):
                run(("/usr/sbin/service", service, "onestatus"), timeout=15)
    nextcloud_worker.verify_dav(run, url=spec["public_url"], ca_file=ca_file,
                                admin_username=spec["admin_username"], admin_password=admin_password)


def _private_inputs(plan, certificates, account):
    """Keep the supplied bytes and account strings independent of frontend edits."""
    if account is not None:
        if not isinstance(account, dict) or set(account) != {"username", "password", "display_name", "email"}:
            raise ValueError("Invalid initial non-admin account details")
        account = nextcloud_user.account(**account)
        if account["username"].casefold() == plan.get("admin_username", recipe.DEFAULT_ADMIN_USERNAME).casefold():
            raise ValueError("The initial non-administrator account must not use the administrator username")
    return certificates.copy(), account


def _application_inputs(plan, version, admin_email, certificates, account, administrator=None, ssh_public_key=None,
                        office_licence=None, enterprise_archive=None, office_archive=None):
    spec, files = nextcloud_fresh.payload(
        plan, release=version, admin_email=admin_email, account=account is not None,
    )
    nextcloud_fresh.validate_certificates(spec, certificates)
    # Bind the original public plan, selected TLS material and generated payload.
    # The generated login passwords are not part of the pre-initialization cut.
    receipt = {
        "plan": plan,
        "files": {name: sha256(value).hexdigest() for name, value in files.items()},
        "tls": {name: sha256(value).hexdigest() for name, value in certificates.items()},
        "account": None if account is None else {key: account[key] for key in ("username", "display_name", "email")},
    }
    if plan.get("nextcloud_edition") == "enterprise":
        from .nextcloud_enterprise import Archive

        if not isinstance(enterprise_archive, Archive):
            raise ValueError("Supply the vendor Nextcloud Enterprise archive and its trusted SHA-256")
        enterprise_archive.verify()
        receipt["nextcloud_archive_sha256"] = enterprise_archive.digest
    elif enterprise_archive is not None:
        raise ValueError("A local Enterprise archive requires nextcloud_edition: enterprise")
    if plan.get(plan["office"], {}).get("image_source") == "archive":
        if not isinstance(office_archive, OfficeArchive):
            raise OfficeArchiveError("Supply the vendor office Docker archive and its independently trusted SHA-256.")
        office_archive.verify()
        receipt["office_archive_sha256"] = office_archive.digest
    elif office_archive is not None:
        raise OfficeArchiveError("A local office archive requires an office image_source of archive.")
    if administrator is not None:
        receipt["administrator_ssh_key"] = administrator.key
    if "jail_ssh" in plan:
        if not ssh_public_key:
            raise ValueError("Supply the selected jail account's OpenSSH public key")
        receipt["jail_ssh_public_key"] = ssh_public_key
    if plan["office"] == "onlyoffice-enterprise":
        from . import onlyoffice_enterprise

        onlyoffice_enterprise.validate_licence(office_licence)
        receipt["office_licence_sha256"] = sha256(office_licence).hexdigest()
    elif plan["office"] == "collabora" and plan["collabora"].get("edition") == "commercial":
        from . import collabora

        support_key = collabora.validate_support_key(office_licence)
        receipt["collabora_support_key_sha256"] = sha256(support_key.encode("ascii")).hexdigest()
    return spec, files, receipt


def _checkpoint_digest(attempt, receipt, native_config_sha256):
    """Bind the application inputs to the resources actually provisioned."""
    bound = receipt | {"id": attempt.id, "guests": attempt.guests, "datasets": attempt.datasets,
                       "native_config": native_config_sha256}
    return sha256(json.dumps(bound, sort_keys=True).encode()).hexdigest()


class ResumeInputChanged(ValueError):
    """The reviewed pre-initialization checkpoint does not match the inputs."""


def install(approved: recipe.ReviewedPlan, *, runner, admin_email, certificates, account,
            authenticate_sylve, progress, state_root=INSTALLER_STATE_DIR, administrator=None, ssh_public_key=None,
            office_licence=None, enterprise_archive=None, office_archive=None):
    """Execute the snapshot reviewed by the frontend, never a recipe or exported JSON."""
    plan = recipe.installation_review(approved)
    certificates, account = _private_inputs(plan, certificates, account)
    _host(runner)
    if any(guest["kind"] == "vm" for guest in plan["guests"]):
        _check_administrator(runner, administrator)
    version = (plan["nextcloud_release"] if plan.get("nextcloud_edition") == "enterprise" else
               nextcloud_fresh.latest_release(plan.get("nextcloud_release"), family=plan["nextcloud_family"]))
    spec, files, receipt = _application_inputs(plan, version, admin_email, certificates, account,
                                              administrator, ssh_public_key, office_licence, enterprise_archive,
                                              office_archive)
    with locked_state(state_root) as root:
        attempt = Attempt.begin(root, approved)
        return _execute(attempt, plan, spec, files, receipt, runner=runner, certificates=certificates, account=account,
                        authenticate_sylve=authenticate_sylve, progress=progress, administrator=administrator,
                        ssh_public_key=ssh_public_key, office_licence=office_licence, enterprise_archive=enterprise_archive,
                        office_archive=office_archive)


def resume(approved: Attempt, *, runner, admin_email, certificates, account,
           authenticate_sylve, progress, state_root=INSTALLER_STATE_DIR, administrator=None, ssh_public_key=None,
           office_licence=None, enterprise_archive=None, office_archive=None):
    """Continue only an approved pre-initialization checkpoint; never provision."""
    if not isinstance(approved, Attempt):
        raise TypeError("Expected a reviewed installation attempt")
    plan = approved.review
    nextcloud_fresh.validate_scope(plan)
    certificates, account = _private_inputs(plan, certificates, account)
    _host(runner)
    if any(guest["kind"] == "vm" for guest in plan["guests"]):
        _check_administrator(runner, administrator)
    with locked_state(state_root) as root:
        attempt = approved.reopen(root)
        plan = attempt.review
        pending = attempt.pending_application
        spec, files, receipt = _application_inputs(plan, pending["version"], admin_email, certificates, account,
                                                  administrator, ssh_public_key, office_licence, enterprise_archive,
                                                  office_archive)
        if _checkpoint_digest(attempt, receipt, pending["native_config_sha256"]) != pending["inputs_sha256"]:
            raise ResumeInputChanged("Expected the original application inputs, certificates, installer payload and "
                                     "provisioned resources; no step was replayed")
        return _execute(attempt, plan, spec, files, receipt, runner=runner, certificates=certificates, account=account,
                        authenticate_sylve=authenticate_sylve, progress=progress,
                        native_config_sha256=pending["native_config_sha256"], administrator=administrator,
                        ssh_public_key=ssh_public_key, office_licence=office_licence, enterprise_archive=enterprise_archive,
                        office_archive=office_archive)


def _check_administrator(runner, administrator):
    if administrator is None:
        raise ValueError("Alpine VMs need a distinct administrator public SSH key and its local SSH agent")
    administrator.verify_agent(runner)


def _execute(attempt, plan, spec, files, receipt, *, runner, certificates, account, authenticate_sylve, progress,
             native_config_sha256=None, administrator=None, ssh_public_key=None, office_licence=None,
             enterprise_archive=None, office_archive=None):
    resuming = native_config_sha256 is not None
    version = spec["nextcloud_release"]
    credentials = attempt.path.with_suffix(".credentials.json")
    progress(f"Attempt {attempt.id}: {attempt.path}")
    db_password, admin_password = secrets.token_hex(32), secrets.token_urlsafe(27)
    selected = {guest["role"]: guest for guest in plan["guests"] if guest["kind"] == "jail"}
    vms = {guest["role"]: guest for guest in plan["guests"] if guest["kind"] == "vm"}
    addresses = [guest["network"]["address"] for guest in plan["guests"]]
    image = None
    multiple_jails = len(selected) > 1
    talk_public = talk.normalize_public(plan["talk_settings"]) if "talk" in selected else None
    direct_tls = spec["tls_mode"] != "external"
    configured = {}
    version_extra = {}
    if plan["office"] == "onlyoffice-enterprise":
        enterprise = plan["onlyoffice-enterprise"]
        version_extra["office_version"] = f"{enterprise['version']}-{enterprise['build']}"

    def verify_ssh(run):
        if "jail_ssh" not in plan:
            return None
        progress("Verify the key-only jail SSH service after restart")
        run(("/usr/sbin/service", "sshd", "onestatus"), timeout=15)
        key = run(("/bin/cat", "/etc/ssh/ssh_host_ed25519_key.pub"), timeout=15).stdout
        return {"address": spec["nextcloud_ip"], "username": plan["jail_ssh"]["username"],
                "host_public_key": alpine_guest.public_key(key.strip())}

    def provisioned(role):
        def checkpoint(config_digest):
            configured[role] = config_digest
            if configured.keys() == selected.keys():
                config = configured if multiple_jails else config_digest
                digest = _checkpoint_digest(attempt, receipt, config)
                attempt.provisioned(version=version, inputs_sha256=digest, native_config_sha256=config)
        return checkpoint

    def apply_office(root, run, recheck):
        progress("Install native ONLYOFFICE Community")
        runtime = office_jail.runtime_from_plan(plan, spec)
        choices = plan["onlyoffice"]
        recheck()
        office_jail.stage(root, runtime, fonts=choices["font_directory"] or None,
                          plugin_selection=",".join(choices["plugins"]), ca_pem=certificates.get("ca.pem"))
        jwt_secret = secrets.token_hex(32)
        with nextcloud_worker.worker_failure(
            "ONLYOFFICE installation", "Inspect the root-only /var/log/onlyoffice-install.* logs in the office jail.",
        ):
            office_jail.install(run, jwt_secret=jwt_secret)
        return jwt_secret

    def verify_office(run, run_nc):
        progress("Verify native ONLYOFFICE and the Nextcloud connector after restart")
        with nextcloud_worker.worker_failure("ONLYOFFICE readiness", "Inspect the selected Docs jail and connector."):
            result = office_jail.verify(run, run_nc, address=spec["onlyoffice_ip"])
            run_nc((*nextcloud_worker.OCC, "onlyoffice:documentserver", "--check"), timeout=90)
        return {"office_version": result["package_version"]}

    def boot_vm(start_vm, role, options, label):
        nonlocal image
        if image is None:
            image = alpine_guest.discover_image()
        directory = attempt.path.with_suffix(f".{role}-vm")
        directory.mkdir(mode=0o700)
        progress(f"Provision the Alpine VM for {label}")
        return start_vm(vms[role], options, directory, image)

    def apply_vm_office(root, recheck, start_vm):
        backend = plan["office"]
        label = {"eurooffice": "Euro-Office", "collabora": "Collabora CODE",
                 "onlyoffice-enterprise": "ONLYOFFICE Docs Enterprise"}[backend]
        options = plan[backend]
        if backend == "collabora" and options.get("edition") == "commercial":
            label = "Collabora Online commercial"
        run, handoff = boot_vm(start_vm, "office", options, label)
        progress("Install native Docker and OpenRC startup")
        subnet = docker_guest.guest_network(run, [*addresses, *docker_guest.ipv4_resolvers(run)],
                                            options.get("docker_subnet"))
        docker_guest.install(run, subnet)
        progress(f"Install the selected {label} image")
        inputs = dict(address=spec["onlyoffice_ip"], nextcloud_address=spec["nextcloud_ip"],
                      public_url=spec["public_url"], direct=direct_tls, ca=certificates.get("ca.pem"),
                      image=options["image"])
        if office_archive is not None:
            inputs["archive"] = office_archive
        integration = {}
        if backend == "eurooffice":
            integration["jwt_secret"] = secrets.token_hex(32)
            eurooffice.install(run, **inputs, **integration)
        elif backend == "collabora":
            from . import collabora

            if options.get("edition") == "commercial":
                inputs["support_key"] = office_licence
            result = collabora.install(run, **inputs)
            if options.get("edition") == "commercial":
                version_extra["office_version"] = result["product_version"]
        else:
            from . import onlyoffice_enterprise

            integration["jwt_secret"] = secrets.token_hex(32)
            if not direct_tls:
                inputs["ca"] = None
            onlyoffice_enterprise.install(run, **inputs, **integration, licence=office_licence,
                                          version=options["version"], build=options["build"])
            finish_access = handoff

            def handoff():
                progress("Verify the ONLYOFFICE Enterprise callback")
                onlyoffice_enterprise.verify_callback(
                    run, nextcloud_address=spec["nextcloud_ip"], public_url=spec["public_url"], direct=direct_tls,
                    custom_ca=inputs["ca"] is not None)
                return finish_access()
        if direct_tls:
            recheck()
            jail_staging.private_hostname(root, spec["public_hostname"], spec["nextcloud_ip"])
        return integration, handoff

    def apply_harp(root, recheck, start_vm):
        from . import harp_vm

        options = plan["harp_settings"]
        callback = options["callback_address"]
        address = vms["harp"]["network"]["address"].partition("/")[0]
        container = harp_vm.HarpContainer(reference=options["image"])
        run, handoff = boot_vm(start_vm, "harp", options, "HaRP")
        # A DHCP reservation may have supplied the resolver instead of the recipe.
        resolvers = docker_guest.ipv4_resolvers(run)
        if not resolvers:
            raise ValueError("Configure an upstream IPv4 resolver for HaRP in network.harp.dns or reserved DHCP")
        progress("Configure HaRP callback DNS and Docker/OpenRC")
        harp_vm.ensure_callback_dns(run, address=address, hostname=spec["public_hostname"],
                                    callback_address=callback, upstream=resolvers[0])
        peers = [*addresses, callback, *resolvers]
        subnet = docker_guest.guest_network(run, peers, options.get("docker_subnet"))
        docker_guest.install(run, subnet, resolver=address)
        bridge = docker_guest.guest_network(run, [*peers, subnet], options.get("frp_subnet"))
        progress("Install HaRP and its dedicated ExApp network")
        key = secrets.token_hex(32)
        ca = certificates.get("ca.pem")
        endpoints = dict(address=address, nextcloud_address=spec["nextcloud_ip"], nextcloud_url=spec["public_url"],
                         callback_address=callback)
        created = harp_vm.install_harp(run, container, **endpoints, bridge_subnet=bridge, shared_key=key,
                                       ca=ca.decode("ascii") if ca else None)
        if direct_tls:
            recheck()
            jail_staging.private_hostname(root, spec["public_hostname"], spec["nextcloud_ip"])
        appapi = dict(address=address, network=container.network, frp_address=f"{container.name}:8782", shared_key=key)

        def register(run_nc):
            progress("Verify the HaRP HTTPS callback and register the AppAPI daemon")
            harp_vm.verify_harp(run, container, created=created, **endpoints, custom_ca=ca is not None)
            apps.appapi(run_nc, register=True, **appapi)

        def verify(run_nc):
            progress("Verify the AppAPI daemon after Nextcloud restart")
            apps.verify_harp(run_nc, **appapi)

        return register, verify, handoff

    def application(root, run, recheck, start_vm, office=None, hpb=None):
        if resuming:
            recheck()
            nextcloud_fresh.verify_uninitialized(root, plan["database"])
        try:
            credentials.lstat()
        except FileNotFoundError:
            pass
        else:
            raise ValueError("This attempt already has a credential handoff file; no initialization was replayed")
        attempt.initializing()
        integration = {"jwt_secret": apply_office(*office)} if office else {}
        handoffs = {}
        verify_harp = None
        if "office" in vms:
            integration, handoffs["office"] = apply_vm_office(root, recheck, start_vm)
        if "harp" in vms:
            register_harp, verify_harp, handoffs["harp"] = apply_harp(root, recheck, start_vm)
        if hpb:
            talk_root, talk_run, talk_recheck = hpb
            progress("Install native Talk HPB/TURN")
            talk_recheck()
            with nextcloud_worker.worker_failure(
                "Talk installation", "Inspect private /var/log/talk-* diagnostics and native service logs in the Talk jail.",
            ):
                integration["talk_secrets"] = talk_jail.install(
                    talk_root, talk_run, talk_public, direct=direct_tls, ca=certificates.get("ca.pem"),
                )
        values = {"admin_username": spec["admin_username"], "admin_password": admin_password,
                  "database_name": spec["db_name"], "database_username": "nextcloud", "database_password": db_password}
        if account is not None:
            values["initial_user"] = {
                "username": account["username"], "password": account["password"], "creation_confirmed": False,
            }
        atomic_json(credentials, values)
        progress(f"Generated credentials (root-only): {credentials}. "
                 "If installation stops, inspect the retained jail before using them. Initialization cannot be resumed.")
        try:
            if enterprise_archive is not None:
                integration["enterprise_archive"] = enterprise_archive
            nextcloud_fresh.install(root, run, recheck, spec, files, db_password=db_password,
                                    admin_password=admin_password, certificates=certificates, account=account,
                                    progress=progress, **integration)
        except BaseException:
            if account is not None:
                progress("Initial non-admin account creation was not confirmed. Inspect Nextcloud before using its password.")
            raise
        if account is not None:
            values["initial_user"]["creation_confirmed"] = True
            atomic_json(credentials, values)
        if "jail_ssh" in plan:
            progress("Set up the selected key-only jail SSH account")
            with nextcloud_worker.worker_failure("Jail SSH installation", "Inspect the native jail's account and sshd."):
                apps.configure_ssh(run, **plan["jail_ssh"], public_key=ssh_public_key)
        if verify_harp is not None:
            register_harp(run)
        if hpb:
            progress("Enable native Talk services in the new jail")
            talk_run((*talk_jail.WORKER, "enable"), timeout=30)
        return verify_harp, handoffs

    def verify_talk(run, run_nc):
        progress("Verify native Talk services, callback and HTTPS signaling")
        installed_ca = nextcloud_worker.INSTALLED_CA if "ca.pem" in certificates else ""
        with nextcloud_worker.worker_failure("Talk readiness", "Inspect the selected Talk and Nextcloud jails."):
            talk_jail.verify(run, run_nc, talk_public, direct=direct_tls, installed_ca=installed_ca)

    if plan["manager"] == "sylve":
        from .sylve import client, fresh

        binary = client.find_cli()
        if binary is None:
            raise ValueError("Sylve was selected but its native CLI is not installed")
        session, node = authenticate_sylve()

        def record(event, data, role="nextcloud"):
            if event == "jail-created":
                attempt.record_pending_jail(data["ctid"])
            elif event == "jail-identity":
                attempt.record_guest(role, native_id=data["ctid"], dataset=data["dataset"], guid=data["guid"])
            elif event == "jail-dataset":
                attempt.record_dataset(data["dataset"], data["guid"])

        def prepare_role(role):
            options = {"role": role} if role != "nextcloud" else {}
            label = {"nextcloud": "Nextcloud", "office": "ONLYOFFICE", "talk": "Talk"}[role]
            if resuming:
                progress(f"Revalidate the provisioned Sylve {label} jail")
                identity = attempt.guests[role]
                datasets = attempt.datasets
                if multiple_jails:
                    datasets = {name: guid for name, guid in datasets.items() if name.startswith(identity["dataset"] + "/")}
                return fresh.resume_prepared(
                    plan, runner, binary=binary, session=session, node_id=node,
                    identity=identity, datasets=datasets, **options,
                    native_config_sha256=native_config_sha256[role] if multiple_jails else native_config_sha256,
                )
            progress(f"Provision {label} jail and storage with Sylve")
            return fresh.prepare(
                plan, runner, binary=binary, session=session, node_id=node, release=plan["jail_release"],
                record=lambda event, data: record(event, data, role), provisioned=provisioned(role), **options,
            )

        def binding(guest):
            def recheck():
                # Check the numeric JID and storage again before writing through its host mount.
                if fresh.jails.observe_runtime(guest["jail"]) != guest["runtime"]:
                    raise ValueError("The Sylve jail changed before application staging")
                fresh.storage.verify_storage(guest["jail"], guest["storage"])
            return guest["root"], guest["run"], recheck

        def start_vm(guest, sizing, directory, image):
            from .sylve import vm_install

            def vm_record(event, data):
                if event == "vm-created":
                    attempt.record_pending_vm(data["rid"])
                elif event == "vm-identity":
                    attempt.record_guest(guest["role"], native_id=data["rid"], dataset=data["dataset"], guid=data["guid"])

            slot = vm_install.prepare_for_apply(binary, session, runner, node_id=node, plan=plan, guest=guest,
                                                sizing=sizing, directory=directory, image=image, administrator=administrator,
                                                record=vm_record)

            def handoff():
                vm_install.handoff(binary, session, slot)
                return {"address": guest["network"]["address"].partition("/")[0], "host_public_key": slot["host_key"]}

            return slot["run"], handoff

        try:
            guest = prepare_role("nextcloud")
            optional = {role: prepare_role(role) for role in ("office", "talk") if role in selected}
            verify_harp, handoffs = application(
                *binding(guest), start_vm, office=binding(optional["office"]) if "office" in optional else None,
                hpb=binding(optional["talk"]) if "talk" in optional else None)
            for role, jail in optional.items():
                optional[role] = fresh.restart(jail, runner, binary=binary, session=session, record=record)
            progress("Restart via Sylve and verify Nextcloud")
            guest = fresh.restart(guest, runner, binary=binary, session=session, record=record)
            _verify(guest["run"], plan, spec, certificates, admin_password)
            ssh_access = verify_ssh(guest["run"])
            extra = version_extra
            if "office" in optional:
                extra = verify_office(optional["office"]["run"], guest["run"])
            if "talk" in optional:
                verify_talk(optional["talk"]["run"], guest["run"])
            if verify_harp is not None:
                verify_harp(guest["run"])
            access = {role: handoff() for role, handoff in handoffs.items()}
            for jail in optional.values():
                fresh.enable_autostart(jail, session=session)
            fresh.enable_autostart(guest, session=session)
            attempt.complete(url=spec["public_url"], nextcloud_version=version, vm_access=access,
                             jail_ssh=ssh_access, **extra)
        finally:
            try:
                fresh.handoff(session)
            except client.SylveError:
                progress("Sylve did not confirm logout. Revoke the installation session through Sylve if needed.")
    else:
        from . import native_jail

        storage = plan["storage"]

        def prepare_role(role):
            guest = selected[role]
            args = (guest["name"], storage["dataset_parent"], storage["mount_parent"])
            options = {"prefix": guest["name"] + "-", "storage": storage}
            if role == "nextcloud":
                volumes = nextcloud_storage.volumes(plan["database"], *args, **options)
            elif role == "office":
                volumes = office_jail.volumes(*args, **options)
            else:
                volumes = ()
            jail = native_jail.layout(runner, guest, storage, volumes)
            label = {"nextcloud": "Nextcloud", "office": "ONLYOFFICE", "talk": "Talk"}[role]
            if resuming:
                progress(f"Revalidate the provisioned native {label} jail")
                datasets = attempt.datasets
                if multiple_jails:
                    datasets = {volume.name: datasets[volume.name] for volume in volumes}
                return native_jail.resume_prepared(
                    jail, identity=attempt.guests[role], datasets=datasets,
                    native_config_sha256=native_config_sha256[role] if multiple_jails else native_config_sha256,
                )
            progress(f"Provision the stopped {label} jail with signed pkgbase and native ZFS storage")
            return native_jail.prepare(
                jail, release=plan["jail_release"], record_guest=lambda **data: attempt.record_guest(role, **data),
                record_dataset=attempt.record_dataset, provisioned=provisioned(role),
            )

        def binding(jail, runtime):
            def recheck():
                if jail.observe() != runtime:
                    raise ValueError("The native jail changed before application staging")
                jail.verify_storage()
            return jail.root, jail.worker(runtime), recheck

        def start_vm(guest, sizing, directory, image):
            from . import vm

            def vm_record(event, data):
                if event == "vm-dataset":
                    attempt.record_dataset(data["dataset"], data["guid"])
                elif event == "vm-identity":
                    attempt.record_guest(guest["role"], **data)

            target, run = vm.prepare_for_apply(runner, plan=plan, guest=guest, sizing=sizing, directory=directory,
                                               image=image, administrator=administrator, record=vm_record)

            def handoff():
                access = vm.handoff_native_guest(runner, target, administrator)
                vm.enable_native_startup(runner, target)
                return access

            return run, handoff

        jail, runtime = prepare_role("nextcloud")
        optional = {role: prepare_role(role) for role in ("office", "talk") if role in selected}
        verify_harp, handoffs = application(
            *binding(jail, runtime), start_vm, office=binding(*optional["office"]) if "office" in optional else None,
            hpb=binding(*optional["talk"]) if "talk" in optional else None)
        for role, (app_jail, app_runtime) in optional.items():
            optional[role] = app_jail, app_jail.restart(app_runtime)
        progress("Restart the named native jail and verify Nextcloud")
        runtime = jail.restart(runtime)
        run = jail.worker(runtime)
        _verify(run, plan, spec, certificates, admin_password)
        ssh_access = verify_ssh(run)
        extra = version_extra
        if "office" in optional:
            docs, docs_runtime = optional["office"]
            extra = verify_office(docs.worker(docs_runtime), run)
        if "talk" in optional:
            hpb, hpb_runtime = optional["talk"]
            verify_talk(hpb.worker(hpb_runtime), run)
        if verify_harp is not None:
            verify_harp(run)
        access = {role: handoff() for role, handoff in handoffs.items()}
        for app_jail, app_runtime in optional.values():
            app_jail.enable_boot(app_runtime)
        jail.enable_boot(runtime)
        attempt.complete(url=spec["public_url"], nextcloud_version=version, vm_access=access,
                         jail_ssh=ssh_access, **extra)

    progress(f"Nextcloud: {spec['public_url']}")
    if enterprise_archive is not None:
        progress("Nextcloud subscription activation is separate. Enter the vendor key in Nextcloud's Support settings.")
    try:
        handoff = attempt.write_handoff()
    except (OSError, ValueError):
        progress("Could not save the text handoff. The completed JSON report is still available.")
        handoff = attempt.path
    progress(f"Static installation report: {handoff}")
    progress(f"Keep a private copy of {credentials} before removing installer state.")
    return attempt.path


def _sylve_login(runner, url, ca, username, password):
    from .sylve.client import SylveSession

    trust = nextcloud_fresh.read_tls_input(ca, "Sylve CA") if ca else None
    if trust and b"PRIVATE KEY" in trust:
        raise ValueError("Select a Sylve CA bundle without private key material")
    addresses = set(re.findall(r"^\s*inet(?:6)?\s+([^%\s]+)(?=\s|$)",
                                runner.output("/sbin/ifconfig", "-a"), re.MULTILINE))
    session = SylveSession(url, cadata=trust.decode("ascii") if trust else None, local_addresses=addresses)
    login = session.authenticate(username, password)
    return session, login.get("nodeId")


_SYLVE_FIELDS = (
    ("sylve_origin", "Local Sylve HTTPS origin", False),
    ("sylve_ca", "Verified Sylve CA file (blank for system trust)", True),
    ("sylve_username", "Sylve username", False),
    ("sylve_password", "Sylve password", False),
)


def _login_from_inputs(runner, values):
    return _sylve_login(runner, *(values.get(key, "").strip() if key != "sylve_password" else values[key]
                                  for key, _, _ in _SYLVE_FIELDS))


def _sylve_session(runner, *, ask=None, secret=None):
    ask = input if ask is None else ask
    secret = read_secret if secret is None else secret
    values = {key: secret(label) if key == "sylve_password" else ask(label + ": ")
              for key, label, _ in _SYLVE_FIELDS}
    return _login_from_inputs(runner, values)


def _prepare_manager(plan, runner, *, phrase=None, progress=print):
    """Offer software setup before collecting application credentials or starting an attempt."""
    from .sylve.client import find_cli

    if find_cli() is not None:
        progress("Sylve is installed and recommended. This recipe selects " + plan["manager"] + ".")
        return True
    if plan["manager"] != "sylve":
        return True

    progress("Sylve is not installed. The optional official tip setup uses pkg and may install "
             "or change dependencies. It leaves Sylve stopped and does not initialize it or reboot.")
    phrase = input if phrase is None else phrase
    if phrase("Install Sylve tip software? Type INSTALL SYLVE: ") != "INSTALL SYLVE":
        progress("No changes made. Install Sylve yourself or select standalone in the recipe.")
        return False
    _host(runner)
    with locked_state(INSTALLER_STATE_DIR):
        subprocess.run(["/bin/sh", PROJECT_ROOT / "scripts/install-sylve-tip.sh"],
                       stdin=subprocess.DEVNULL, check=True, cwd="/")
    progress("No Nextcloud installation attempt was started. Complete native Sylve first-run setup, "
             "then rerun install with this same recipe.")
    return False


def _read_administrator(path):
    sock = os.environ.get("SSH_AUTH_SOCK")
    if not sock:
        raise ValueError("Load a separate administrator key in an OpenSSH agent before selecting an Alpine VM")
    key = _read_public_key(path, limit=1024)
    return alpine_access.Administrator(key, sock)


def _read_public_key(value, *, limit):
    path = Path(value.strip())
    if not path.is_absolute():
        raise ValueError("Supply an absolute SSH public key path")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), encoding="ascii") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Select an OpenSSH public key file")
        text = stream.read(limit + 1).strip()
    fields = text.split()
    if "\n" in text or len(text) > limit or len(fields) < 2 or not fields[0].startswith(("ssh-", "ecdsa-", "sk-")):
        raise ValueError("Select a single OpenSSH public key")
    return " ".join(fields[:2])


def _application_fields(plan):
    if any(guest["kind"] == "vm" for guest in plan["guests"]):
        yield "administrator_key", "Absolute administrator SSH public key path", False
    if plan["office"] == "onlyoffice-enterprise":
        yield "office_licence", "Absolute ONLYOFFICE Enterprise licence path", False
    elif plan["office"] == "collabora" and plan["collabora"].get("edition") == "commercial":
        yield "office_licence", "Absolute Collabora support-key file path", False
    if plan.get(plan["office"], {}).get("image_source") == "archive":
        yield "office_archive", "Absolute vendor office Docker archive path", False
        yield "office_archive_sha256", "Independently trusted vendor office archive SHA-256", False
    if "jail_ssh" in plan:
        yield "jail_key", "Absolute jail SSH account public key path", False
    if plan.get("nextcloud_edition") == "enterprise":
        yield "enterprise_archive", "Absolute vendor Nextcloud archive path", False
        yield "enterprise_sha256", "Independently trusted vendor archive SHA-256", False
    yield "admin_email", "Nextcloud admin email", False
    if plan["tls"]["mode"] == "provided":
        yield "tls_chain", "Absolute TLS certificate chain path", False
        yield "tls_key", "Absolute TLS private key path", False
    yield "tls_ca", "Absolute application CA bundle path (optional)", True
    yield "initial_username", "Initial non-admin username (blank to skip)", True
    yield "initial_display_name", "Initial user's display name (optional)", True
    yield "initial_email", "Initial user's email (optional)", True


def _apply_options(plan, runner, values, authenticate_sylve, progress):
    def value(key):
        return values.get(key, "").strip()

    options = dict(runner=runner, admin_email=value("admin_email"),
                   authenticate_sylve=authenticate_sylve, progress=progress)
    if "administrator_key" in values:
        options["administrator"] = _read_administrator(value("administrator_key"))
    if "office_licence" in values:
        if plan["office"] == "onlyoffice-enterprise":
            from .onlyoffice_enterprise import read_licence
        else:
            from .collabora import read_support_key as read_licence
        options["office_licence"] = read_licence(value("office_licence"))
    if "office_archive" in values:
        options["office_archive"] = OfficeArchive(Path(value("office_archive")), value("office_archive_sha256"))
    if "jail_key" in values:
        options["ssh_public_key"] = _read_public_key(value("jail_key"), limit=16384)
    if "enterprise_archive" in values:
        from .nextcloud_enterprise import Archive

        archive = Archive(Path(value("enterprise_archive")), value("enterprise_sha256"))
        options["enterprise_archive"] = archive
        progress("Selected Nextcloud Enterprise archive SHA-256: " + archive.digest)
    options["certificates"] = nextcloud_fresh.certificate_inputs(
        plan, runner, chain=value("tls_chain"), key=value("tls_key"), ca=value("tls_ca"))
    username = value("initial_username")
    options["account"] = (nextcloud_user.account(username, secrets.token_urlsafe(27),
                                                values.get("initial_display_name", ""),
                                                values.get("initial_email", "")) if username else None)
    return options


def browser_fields(plan):
    nextcloud_fresh.validate_scope(plan)
    fields = (*_application_fields(plan), *(_SYLVE_FIELDS if plan["manager"] == "sylve" else ()))
    return [{"name": key, "label": label, "optional": optional, "secret": key == "sylve_password"}
            for key, label, optional in fields]


def review_resume(attempt_id, *, runner=None):
    _host(runner if runner is not None else Runner())
    require_ancestors(INSTALLER_STATE_DIR)
    require_directory(INSTALLER_STATE_DIR, private=True)
    return Attempt.resume(INSTALLER_STATE_DIR, attempt_id)


class BrowserApplyError(ValueError):
    """Fixed, safe guidance for the local browser; never native output."""


def browser_inputs(fields, inputs):
    keys = {field["name"] for field in fields}
    if not isinstance(inputs, dict) or inputs.keys() - keys or any(
        not isinstance(value, str) or "\0" in value or len(value) > 4096 for value in inputs.values()
    ):
        raise BrowserApplyError("Use only the displayed private inputs.")
    if any(not (inputs.get(field["name"], "") if field["secret"] else inputs.get(field["name"], "").strip())
           for field in fields if not field["optional"]):
        raise BrowserApplyError("Complete the required private inputs before Apply.")
    return inputs.copy()


def execute_browser(approved, inputs, *, resuming, progress):
    """Execute the browser's explicitly approved snapshot through native Apply."""
    plan = approved.review
    inputs = browser_inputs(browser_fields(plan), inputs)
    from .sylve.client import SylveError, find_cli

    if plan["manager"] == "sylve" and find_cli() is None:
        raise BrowserApplyError("Set up Sylve natively or use the terminal's optional Sylve setup before Apply.")

    def emit(message):
        if message.startswith("Attempt "):
            progress(message.partition(":")[0])
        elif message.startswith("Generated credentials"):
            progress("Generated credentials are in the protected native handoff.")
        elif not message.startswith(("Static installation report:", "Keep a private copy of")):
            progress(message)

    runner = Runner(heartbeat=emit)

    def login():
        try:
            return _login_from_inputs(runner, inputs)
        except (OSError, ValueError, SylveError):
            raise BrowserApplyError("Sylve login failed. Check the local HTTPS origin, CA and credentials.") from None

    try:
        options = _apply_options(plan, runner, inputs, login, emit)
    except OfficeArchiveError as error:
        raise BrowserApplyError(str(error)) from None
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        raise BrowserApplyError(
            "Private input validation failed. Check required paths, file permissions, vendor material, email and TLS."
        ) from None
    try:
        return (resume if resuming else install)(approved, **options)
    except OperationLockBusy:
        raise BrowserApplyError("Another installer operation already holds the host lock.") from None
    except (nextcloud_worker.WorkerFailure, jail_network.SelectionError, ResumeInputChanged, OfficeArchiveError) as error:
        raise BrowserApplyError(str(error)) from None


def review_summary(plan):
    manager = "Sylve" if plan["manager"] == "sylve" else "Native FreeBSD"
    tls = {"acme": "Let's Encrypt", "provided": "Use my certificate", "external": "Use a reverse proxy"}
    version = plan.get("nextcloud_release") or plan.get("nextcloud_family", recipe.DEFAULT_NEXTCLOUD_FAMILY) + ".x"
    database = plan["database"]
    lines = [
        f"https://{plan['hostname']}/ — {tls[plan['tls']['mode']]}",
        f"Nextcloud {version} ({plan.get('nextcloud_edition', 'community')}); "
        f"PHP {plan.get('php_version', recipe.DEFAULT_PHP_VERSION)}; "
        f"{database} {plan.get('database_version', recipe.DEFAULT_DATABASE_VERSIONS[database])}; {plan['web_server']}",
        f"Administrator: {plan.get('admin_username', recipe.DEFAULT_ADMIN_USERNAME)}",
        f"Manager: {manager}; ZFS pool: {plan['pool']}; jail base: FreeBSD {plan['jail_release']}",
    ]
    for guest in plan["guests"]:
        network = guest["network"]
        hostname = f" ({guest['hostname']})" if "hostname" in guest else ""
        lines.append(f"{guest['role']}: {guest['kind']} {guest['name']}{hostname}, "
                     f"{network['address']} ({network['method']}) on {network['attachment']!r}")
    lines.extend((f"Office: {plan['office']}; apps: {', '.join(plan['apps']) or 'none'}",
                  "", "Required connectivity (network and firewall policy remain administrator-owned):"))
    connectivity = plan["nextcloud_connectivity"]
    for rule in (*connectivity["ingress"], *connectivity["guest_egress"],
                 *(rule for role in ("office", "talk", "harp") for rule in plan.get(f"{role}_connectivity", ()))):
        lines.append("  - " + rule)
    return "\n".join(lines)


def attend(approved, *, resuming=False, runner=None, ui=None):
    """Review and authorize the same install; return None to a cancelling TUI."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ValueError("An interactive terminal is required to review and approve installation")
    runner = Runner() if runner is None else runner
    plan = approved.review
    nextcloud_fresh.validate_scope(plan)
    review_text = review_summary(plan)
    if ui is None:
        welcome()
        print("Review installation settings\n" + review_text)
        ask, progress = input, print
        manager_prompt = {}
        sylve_prompt = {}
    else:
        ui.details("Review installation settings", review_text)
        ask = lambda prompt: ui.input(prompt.rstrip(": "))
        progress = ui.message
        manager_prompt = dict(phrase=lambda prompt: ui.read_phrase(prompt.rstrip(": ")), progress=progress)
        sylve_prompt = dict(ask=ask, secret=ui.secret)
    if resuming:
        progress("Resume will revalidate the existing jails. Re-enter the original email, certificate and account selections.")
    elif not _prepare_manager(plan, runner, **manager_prompt):
        return 0
    if plan["office"] == "onlyoffice" and not plan["onlyoffice"]["accept_microsoft_fonts"]:
        progress("If the signed ONLYOFFICE package requires webfonts, installation needs explicit Microsoft EULA "
                 "consent in onlyoffice.accept_microsoft_fonts. See https://corefonts.sourceforge.net/eula.htm.")
    values = {}
    for key, label, _ in _application_fields(plan):
        if key in ("initial_display_name", "initial_email") and not values["initial_username"].strip():
            continue
        values[key] = ask(label + ": ")
    options = _apply_options(plan, runner, values, lambda: _sylve_session(runner, **sylve_prompt), progress)
    question = "Resume installation" if resuming else "Start installation"
    if plan["tls"]["mode"] == "acme":
        question += " and accept the Let's Encrypt subscriber agreement"
    show_plan = "Show the full installation plan as JSON?"
    if ui is None:
        if input(f"\n{show_plan} [y/N]: ").strip().lower() in ("y", "yes"):
            print(json.dumps(plan, indent=2))
        accepted = input(f"\n{question}? [y/N]: ").strip().lower() in ("y", "yes")
    else:
        if ui.confirm(show_plan):
            ui.details("Installation plan (JSON)", json.dumps(plan, indent=2))
        accepted = ui.authorize_apply(question + "?")
    if not accepted:
        progress("No changes made.")
        return 0 if ui is None else None
    action = resume if resuming else install
    action(approved, **options)
    return 0


def main(argv=None, *, resuming=False):
    parser = argparse.ArgumentParser(prog="fledglet " + ("resume" if resuming else "install"), description=__doc__)
    if resuming:
        parser.add_argument("attempt")
    else:
        parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args(argv)
    runner = Runner()
    try:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise ValueError("An interactive terminal is required to review and approve installation")
        if resuming:
            approved = review_resume(args.attempt, runner=runner)
        else:
            with args.config.open("rb") as stream:
                approved = recipe.ReviewedPlan(recipe.parse(stream))
        return attend(approved, resuming=resuming, runner=runner)
    except (OSError, EOFError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Installation stopped: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInstallation interrupted; inspect the attempt before taking further action.", file=sys.stderr)
        return 1
