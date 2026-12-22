"""Build or load a public fledglet installation recipe in the terminal."""

import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from . import apply, nextcloud_fresh, office_jail, recipe
from .sylve.client import find_cli
from .ui import MenuCancelled, TerminalClosed, TerminalUI


_OFFICE = {
    "onlyoffice": ("onlyoffice", None, "ONLYOFFICE Docs Community (jail)"),
    "onlyoffice-enterprise": ("onlyoffice-enterprise", None, "ONLYOFFICE Docs Enterprise (licence)"),
    "eurooffice": ("eurooffice", "community", "Euro-Office Community"),
    "eurooffice-production": ("eurooffice", "production", "Nextcloud Office production"),
    "collabora": ("collabora", "code", "Collabora Online CODE"),
    "collabora-commercial": ("collabora", "commercial", "Collabora Online commercial (support key)"),
    "none": ("none", None, "No office suite"),
}
_VM_OFFICE = ("eurooffice", "collabora", "onlyoffice-enterprise")
_ROLES = {"nextcloud": "Nextcloud", "office": "Office", "talk": "Talk HPB", "harp": "HaRP"}
_APPS = (
    ("calendar", "Calendar"), ("contacts", "Contacts"), ("deck", "Deck"),
    ("files_antivirus", "ClamAV integration"), ("mail", "Nextcloud Mail"),
    ("notes", "Notes"), ("snappymail", "SnappyMail"), ("spreed", "Talk app"),
    ("tasks", "Tasks"),
)
_TUNING_FIELDS = (
    ("php_memory_mb", "PHP memory per request (MiB)"),
    ("php_children", "Total PHP-FPM workers"),
    ("db_buffer_mb", "Database buffers (MiB)"),
    ("redis_memory_mb", "Redis memory (MiB)"),
    ("upload_max_mb", "PHP multipart upload (MiB)"),
)
_DEFAULTS = recipe.select_components({})


def _words(text):
    return text.replace(",", " ").split()


def _form(ui, title, values, fields, *, text=""):
    return ui.form(title, [(key, label, values.get(key, "")) for key, label in fields], text=text)


def _optional_group(ui, title, source, key, fields, *, text=""):
    current = source.get(key, {})
    edited = _form(ui, title, current, fields, text=text)
    values = {field: value for field, value in (current | edited).items() if value}
    if values:
        source[key] = values
    else:
        source.pop(key, None)


def _manager(ui, source):
    sylve = find_cli() is not None
    manager = ui.menu(
        "Deployment manager", [("standalone", "Standalone FreeBSD"),
                               ("sylve", "Sylve" + (" (installed, recommended)" if sylve else ""))],
        source.get("manager", "sylve" if sylve else "standalone"),
        text="Use native FreeBSD tools or let Sylve create the selected guests.",
    )
    if source.get("manager") != manager:
        # A switch name is not necessarily a FreeBSD bridge name (or vice versa).
        for network in source["network"].values():
            network.pop("attachment", None)
    if manager == "sylve":
        storage = source.get("storage", {})
        for key in ("dataset_parent", "mount_parent"):
            storage.pop(key, None)
        _forget_storage(source, ("root", "office-root", "talk-root"))
    source["manager"] = manager


def _identity(ui, source):
    source.update(_form(ui, "Nextcloud site", source, (("hostname", "Public DNS name"),),
                        text="Enter the HTTPS hostname users will use."))


def _office(ui, source):
    choices = [(key, label) for key, (backend, _, label) in _OFFICE.items()
               if nextcloud_fresh.applicable({"office": backend, "talk": False, "harp": False})]
    current = source.get("office", _DEFAULTS["settings"]["office"])
    edition = source.get(current, {}).get("edition", {"eurooffice": "community", "collabora": "code"}.get(current))
    default = next((key for key, (backend, build, _) in _OFFICE.items()
                    if (backend, build) == (current, edition) and key in dict(choices)), "none")
    key = ui.menu("Office suite", choices, default,
                  text="Only Docs Community uses a jail. Other suites use an Alpine VM. "
                       "Vendor material is supplied privately at Apply.")
    selected, selected_edition, _ = _OFFICE[key]
    if selected == "none" or (selected in _VM_OFFICE) != (current in _VM_OFFICE):
        source["network"].pop("office", None)
    if current != selected:
        source.pop(current, None)
        if current == "onlyoffice":
            _forget_storage(source, ("office-root", *office_jail.STORAGE))
    source["office"] = selected
    if selected_edition is not None and (current, edition) != (selected, selected_edition):
        options = source.setdefault(selected, {})
        options.pop("image", None)
        options["edition"] = selected_edition


def _fonts(ui, source):
    choices = source.get("onlyoffice", {})
    current = "accept" if choices.get("accept_microsoft_fonts", False) else "skip"
    answer = ui.menu(
        "ONLYOFFICE font licence",
        [("skip", "Do not consent"), ("accept", "Accept the Microsoft webfonts EULA")], current,
        text="The signed Docs package may require Microsoft webfonts. "
             "Read the licence at https://corefonts.sourceforge.net/eula.htm.",
    )
    choices["accept_microsoft_fonts"] = answer == "accept"
    source["onlyoffice"] = choices


def _forget_storage(source, leaves):
    storage = source.get("storage", {})
    for key in ("quota_gib", "names", "properties"):
        for leaf in leaves:
            storage.get(key, {}).pop(leaf, None)


def _workloads(ui, source):
    choices = [("talk", "Talk high-performance backend and TURN"), ("harp", "HaRP for AppAPI and ExApps")]
    choices = [(key, label) for key, label in choices
               if nextcloud_fresh.applicable({"office": source["office"], "talk": key == "talk", "harp": key == "harp"})]
    enabled = ui.checklist(
        "Additional workloads", choices, [key for key, _ in choices if source.get(key)],
        text="Optional dedicated guests. The Talk app can also run without its own backend.",
    ) if choices else ()
    for role in ("talk", "harp"):
        source[role] = role in enabled
        if not source[role]:
            source["network"].pop(role, None)
            source.pop(f"{role}_settings", None)
    if not source["talk"]:
        _forget_storage(source, ("talk-root",))


def _tls(ui, source):
    current = source.get("tls", {})
    mode = ui.menu("HTTPS", [("acme", "Let's Encrypt (HTTP-01)"), ("provided", "Use a supplied certificate"),
                            ("external", "Use an existing HTTPS reverse proxy")],
                   current.get("mode", _DEFAULTS["tls_mode"]))
    settings = {"mode": mode}
    if mode == "external":
        proxies = {"trusted_proxies": ", ".join(current.get("trusted_proxies", ()))}
        values = _form(ui, "External HTTPS proxy", proxies, (("trusted_proxies", "Proxy sources"),),
                       text="Enter the proxy IPv4 addresses or CIDRs, separated by commas.")
        settings["trusted_proxies"] = _words(values["trusted_proxies"])
    source["tls"] = settings


def _network(ui, source, role, kind):
    networks = source["network"]
    shared = networks.get("defaults", {})
    # Suggest the first jail's answers only for other jails. In particular,
    # vm-bhyve switch names and FreeBSD bridge names are independent.
    suggested = networks.get("nextcloud", {}) if role != "nextcloud" and kind == "jail" else {}
    current = shared | networks.get(role, {key: suggested[key] for key in ("attachment", "method", "gateway", "dns")
                                          if key in suggested})
    title = f"{_ROLES[role]} network"
    method = ui.menu(title, [("static", "Static IPv4"), ("dhcp", "Reserved DHCP address")],
                     current.get("method", "static"))
    if source["manager"] == "sylve":
        attachment = "Sylve switch"
    elif kind == "vm":
        attachment = "vm-bhyve switch"
    else:
        attachment = "FreeBSD bridge"
    values = current | {"dns": ", ".join(current.get("dns", ()))}
    if method != current.get("method", "static"):
        values.pop("address", None)
    fields = (("attachment", attachment),
              ("address", "IPv4 with prefix" if method == "static" else "Reserved IPv4"),
              ("gateway", "Gateway (optional)"), ("dns", "DNS resolvers (optional)"),
              ("mac", "Reservation MAC" if method == "dhcp" else "MAC (optional)"))
    text = "Use an existing attachment. Separate IPv4 resolvers with commas."
    if method == "dhcp":
        text += " The DHCP server must reserve the selected address for this MAC."
    options = _form(ui, title, values, fields, text=text)
    if options["dns"]:
        options["dns"] = _words(options["dns"])
    result = {"method": method, "attachment": options.pop("attachment")} | {
        key: value for key, value in options.items() if value}
    if "hostname" in current:
        result["hostname"] = current["hostname"]
    if "dns" in shared and not options["dns"]:
        result["dns"] = []
    if "gateway" in shared and not options["gateway"]:
        # A missing gateway normally inherits. Preserve other roles before
        # clearing it for this guest; the schema has no null gateway override.
        gateway = shared.pop("gateway")
        for other in recipe.select_components(source)["roles"].keys() - {role}:
            networks.setdefault(other, {}).setdefault("gateway", gateway)
    networks[role] = result


def _talk_media(ui, source):
    _optional_group(ui, "Talk client endpoints", source, "talk_settings",
                    (("media_address", "Advertised media IPv4"), ("turn_hostname", "TURN DNS name")),
                    text="Leave blank to advertise the Talk jail IPv4. If clients reach media through an edge router, "
                         "use the reachable IPv4 and preserve the media and relay ports.")


def _harp_callback(ui, source):
    _optional_group(ui, "HaRP HTTPS callback", source, "harp_settings",
                    (("callback_address", "HTTPS proxy IPv4"),),
                    text="Enter the HTTPS proxy address reachable from the HaRP VM.")


def _setup(ui, source):
    """Run the short path in order; Cancel returns to the preceding screen."""
    index = 0
    while True:
        steps = [_manager, _identity, _office]
        # The remaining screens are determined by the current selections.
        if source.get("office") == "onlyoffice":
            steps.append(_fonts)
        steps.extend((_workloads, _tls))
        intent = {key: source[key] for key in ("manager", "office", "talk", "harp") if key in source}
        for role, spec in recipe.select_components(intent)["roles"].items():
            steps.append(lambda ui, source, role=role, kind=spec["kind"]: _network(ui, source, role, kind))
        if source.get("talk"):
            steps.append(_talk_media)
        if source.get("harp") and source.get("tls", {}).get("mode") == "external":
            steps.append(_harp_callback)
        if index == len(steps):
            return True
        try:
            steps[index](ui, source)
        except MenuCancelled:
            if index == 0:
                return False
            index -= 1
        else:
            index += 1


def _nextcloud(ui, source):
    settings = _DEFAULTS["settings"] | source
    web = ui.menu("Web server", [("apache", "Apache"), ("nginx", "Nginx")], settings["web_server"])
    database = ui.menu("Database", [("mariadb", "MariaDB"), ("postgresql", "PostgreSQL")], settings["database"])
    enabled = [key for key in ("branding", "external_storage") if settings[key]]
    enabled = ui.checklist("Nextcloud site features", [("branding", "fledglet theme (colours and background)"),
                                                     ("external_storage", "Administrator-only external storage")],
                           enabled)
    versions = {"php_version": recipe.DEFAULT_PHP_VERSION, "database_version": recipe.DEFAULT_DATABASE_VERSIONS[database]}
    versions.update({key: source[key] for key in versions if key in source and
                     (key != "database_version" or database == settings["database"])})
    values = _form(ui, "Nextcloud software and region", {"admin_username": recipe.DEFAULT_ADMIN_USERNAME} | source | versions,
                   (("admin_username", "Administrator username"), ("php_version", "PHP version (major.minor)"),
                    ("database_version", "MariaDB version (major.minor)" if database == "mariadb" else "PostgreSQL major"),
                    ("timezone", "IANA timezone"), ("phone_region", "Country code")),
                   text="PHP and database packages use the signed FreeBSD latest repository. Leave blanks for defaults.")
    source.update(web_server=web, database=database, **{key: key in enabled for key in ("branding", "external_storage")})
    for key, value in values.items():
        if value:
            source[key] = value
        else:
            source.pop(key, None)


def _tuning(ui, source):
    settings = source.get("tuning", {}) | {"locale": source.get("locale", "")}
    fields = (*_TUNING_FIELDS, ("locale", "Default locale (e.g. de_DE)"))
    values = _form(ui, "Nextcloud resources and locale", settings, fields,
                   text="Leave fields blank for defaults. Workers include any office callback pool.")
    if tuning := _whole_numbers(values, recipe.TUNING_DEFAULTS, "Nextcloud resource"):
        source["tuning"] = tuning
    else:
        source.pop("tuning", None)
    if locale := values["locale"]:
        source["locale"] = locale
    else:
        source.pop("locale", None)


def _apps(ui, source):
    requested = source.get("apps", recipe.DEFAULT_APPS)
    choices = _APPS if not source.get("talk") else tuple(item for item in _APPS if item[0] != "spreed")
    known = dict(_APPS)
    selected = ui.checklist("Optional Nextcloud apps", choices, [key for key in requested if key in dict(choices)],
                            text="Select at most one mail app." +
                                 (" Talk is selected with HPB/TURN." if source.get("talk") else ""))
    existing = {"apps": ", ".join(key for key in requested if key not in known)}
    extra = _form(ui, "Additional Nextcloud apps", existing, (("apps", "App IDs"),),
                  text="Optional app IDs, separated by commas.")
    if source.get("talk") and "spreed" in requested:
        selected.append("spreed")
    source["apps"] = selected + _words(extra["apps"])


def _placement(ui, source):
    fields = (("instance", "Instance name"), ("pool", "ZFS pool"), ("jail_release", "FreeBSD jail release"))
    networks = source["network"]
    jails = {role: networks.get(role, {}).get("hostname", "") for role, spec in
             recipe.select_components(source)["roles"].items() if spec["kind"] == "jail"}
    values = _form(ui, "Guest placement", source | jails, (*fields, *((role, f"{_ROLES[role]} jail hostname") for role in jails)),
                   text="Leave blank to use the defaults, including the generated jail names.")
    for role in jails:
        if hostname := values.pop(role):
            networks.setdefault(role, {})["hostname"] = hostname
        elif role in networks:
            networks[role].pop("hostname", None)
    for key, value in values.items():
        if value:
            source[key] = value
        else:
            source.pop(key, None)


def _nextcloud_edition(ui, source):
    edition = ui.menu("Nextcloud Server edition",
                      [("community", "Community (signed public release)"),
                       ("enterprise", "Enterprise (administrator-supplied archive)")],
                      source.get("nextcloud_edition", "community"))
    if edition == "enterprise":
        release = _form(ui, "Nextcloud Server release", source, (("nextcloud_release", "Exact vendor release"),),
                        text="Enter the archive version. The local path and trusted SHA-256 are asked at installation.")
        if release["nextcloud_release"]:
            source.update(release)
        else:
            source.pop("nextcloud_release", None)
        source.pop("nextcloud_family", None)
    else:
        pinned = source.get("nextcloud_release", "")
        family = source.get("nextcloud_family") or pinned.partition(".")[0] or recipe.DEFAULT_NEXTCLOUD_FAMILY
        current = pinned if source.get("nextcloud_edition", "community") == "community" else ""
        selected = _form(ui, "Nextcloud Server version", {"version": current or family},
                         (("version", "Major or exact release"),),
                         text="Enter a major for its newest signed stable release, or an exact signed release.")
        version = selected["version"] or family
        source["nextcloud_family"], separator, _ = version.partition(".")
        if separator:
            source["nextcloud_release"] = version
        else:
            source.pop("nextcloud_release", None)
    source["nextcloud_edition"] = edition


def _storage(ui, source):
    current = source.get("storage", {})
    values = current.copy()
    if source["manager"] == "standalone":
        paths = _form(ui, "Standalone jail storage", current,
                      (("dataset_parent", "ZFS dataset parent"), ("mount_parent", "Host mount parent")),
                      text="Use an existing dataset in the chosen pool and an absolute mount path, or leave blank.")
        for key, value in paths.items():
            if value:
                values[key] = value
            else:
                values.pop(key, None)
    leaves = _storage_leaves(source)
    quotas = _form(ui, "Jail storage quotas", current.get("quota_gib", {}),
                   [(leaf, leaf) for leaf in leaves], text="Optional positive GiB limits; blank means no quota.")
    if quotas := _whole_numbers(quotas, leaves, "Quota"):
        values["quota_gib"] = quotas
    else:
        values.pop("quota_gib", None)
    if values:
        source["storage"] = values
    else:
        source.pop("storage", None)


def _storage_leaves(source):
    database = source.get("database", _DEFAULTS["settings"]["database"])
    office = source.get("office", _DEFAULTS["settings"]["office"])
    return [leaf for group in recipe.storage_leaves(database, office, source.get("talk"),
                                                   source["manager"]).values() for leaf in group]


def _dataset(ui, source):
    leaf = ui.menu("Select a jail dataset", [(key, key) for key in _storage_leaves(source)])
    current = source.get("storage", {})
    values = {"name": current.get("names", {}).get(leaf, "")} | current.get("properties", {}).get(leaf, {})
    edited = _form(ui, f"Jail dataset: {leaf}", values,
                   (("name", "Dataset name"), ("compression", "Compression (e.g. zstd)"),
                    ("recordsize", "Record size (e.g. 32K)"), ("atime", "Access time (on or off)")),
                   text="Leave fields blank for defaults. This does not change application paths.")
    names = current.get("names", {}).copy()
    props = current.get("properties", {}).copy()
    if name := edited.pop("name"):
        names[leaf] = name
    else:
        names.pop(leaf, None)
    if settings := {key: value for key, value in edited.items() if value}:
        props[leaf] = settings
    else:
        props.pop(leaf, None)
    if storage := {key: value for key, value in (current | {"names": names, "properties": props}).items() if value}:
        source["storage"] = storage
    else:
        source.pop("storage", None)


def _office_options(ui, source):
    current = source.get("onlyoffice", {})
    profile = ui.menu("ONLYOFFICE fonts", [("comprehensive", "Comprehensive"), ("standard", "Standard")],
                      current.get("font_profile", "comprehensive"))
    values = current | {"plugins": ", ".join(current.get("plugins", ()))}
    details = _form(ui, "ONLYOFFICE extras", values, (("font_directory", "Local font directory"),
                                                    ("plugins", "Plugin slugs")),
                    text="Optional absolute font directory and comma-separated packaged plugin slugs.")
    source["onlyoffice"] = current | {
        "font_profile": profile, "font_directory": details["font_directory"], "plugins": _words(details["plugins"]),
    }


def _whole_numbers(values, keys, label):
    numbers = {}
    for key in keys:
        if values.get(key):
            try:
                numbers[key] = int(values[key])
            except ValueError:
                raise recipe.RecipeError(f"{label} {key}: enter a whole number") from None
    return numbers


def _vm_settings(ui, title, current, extra=(), *, numbers=(), text="", archive=False):
    resources = (("cpus", "VM vCPUs"), ("memory_mb", "VM memory (MiB)"), ("disk_gib", "VM disk (GiB)"))
    fields = (*resources, ("image", "Vendor repository:tag" if archive else "Container image digest"),
              ("docker_subnet", "Docker IPv4 subnet"), *extra)
    image_help = ("Enter the official tag from the archive. Supply the protected archive and trusted SHA-256 at Apply."
                  if archive else "Blank uses defaults. Use an official digest and IPv4 CIDR for overrides.")
    values = _form(ui, title, current, fields,
                   text=image_help + text)
    return {key: value for key, value in values.items() if value} | _whole_numbers(
        values, (*(key for key, _ in resources), *numbers), "VM setting")


def _office_vm(ui, source):
    backend = source["office"]
    label = {"eurooffice": "Euro-Office", "collabora": "Collabora", "onlyoffice-enterprise": "ONLYOFFICE Enterprise"}[backend]
    current = source.get(backend, {})
    previous = current.get("image_source", "registry")
    image_source = ui.menu("Office image source", [("registry", "Official registry digest"),
                                                  ("archive", "Local vendor Docker archive")], previous)
    if image_source != previous:
        current = {key: value for key, value in current.items() if key != "image"}
    enterprise = backend == "onlyoffice-enterprise"
    settings = _vm_settings(ui, f"{label} VM settings", current,
                            (("version", "Vendor package version"), ("build", "Vendor build number")) if enterprise else (),
                            numbers=("build",) if enterprise else (),
                            text=" A custom Enterprise image needs its version and build." if enterprise else "",
                            archive=image_source == "archive")
    if image_source == "archive":
        settings["image_source"] = image_source
    if "edition" in current:
        settings["edition"] = current["edition"]
    source[backend] = settings


def _harp_settings(ui, source):
    source["harp_settings"] = _vm_settings(
        ui, "HaRP VM settings", source.get("harp_settings", {}),
        (("frp_subnet", "ExApp bridge subnet"), ("callback_address", "HTTPS callback IPv4")),
        text=" An external HTTPS proxy requires its callback address.")


def _talk_ports(ui, source):
    current = source.get("talk_settings", {})
    fields = (("turn_port", "TURN listener"), ("media_port_min", "Media range start"),
              ("media_port_max", "Media range end"), ("relay_port_min", "Relay range start"),
              ("relay_port_max", "Relay range end"))
    values = _form(ui, "Talk ports and relay peers",
                   current | {"forbidden_peer_ips": ", ".join(current.get("forbidden_peer_ips", ()))},
                   (*fields, ("forbidden_peer_ips", "Denied relay IPv4s")),
                   text="Blank uses defaults. Separate extra denied peer addresses with commas.")
    ports = _whole_numbers(values, (key for key, _ in fields), "Talk port")
    source["talk_settings"] = {key: value for key, value in current.items() if key not in values} | ports
    if values["forbidden_peer_ips"]:
        source["talk_settings"]["forbidden_peer_ips"] = _words(values["forbidden_peer_ips"])


def _jail_ssh(ui, source):
    current = source.get("jail_ssh", {})
    access = ui.menu("Nextcloud jail SSH",
                     [("off", "No SSH account"), ("user", "Key-only unprivileged account"),
                      ("admin", "Key-only account with jail-local root via doas")],
                     ("admin" if current.get("admin") else "user") if current else "off")
    if access == "off":
        source.pop("jail_ssh", None)
        return
    username = _form(ui, "Jail SSH username", current, (("username", "SSH username"),))["username"]
    shell = ui.menu("Jail SSH shell", [("sh", "FreeBSD sh"), ("zsh", "Zsh")], current.get("shell", "sh"))
    source["jail_ssh"] = {"username": username, "shell": shell, "admin": access == "admin"}


def _advanced(ui, source):
    office = source.get("office", _DEFAULTS["settings"]["office"])
    choices = {"nextcloud": ("Nextcloud settings", _nextcloud), "apps": ("Nextcloud apps", _apps),
               "tuning": ("Nextcloud resources and locale", _tuning),
               "edition": ("Nextcloud Server edition and release", _nextcloud_edition),
               "ssh": ("Nextcloud jail SSH", _jail_ssh),
               "placement": ("Instance, pool and jail release", _placement),
               "storage": ("Jail storage and quotas", _storage),
               "dataset": ("Dataset name and properties", _dataset)}
    if office == "onlyoffice":
        choices["office"] = ("ONLYOFFICE fonts and plugins", _office_options)
        choices["fonts"] = ("ONLYOFFICE font licence", _fonts)
    if office in _VM_OFFICE:
        choices[office] = ("Office VM resources, image and build", _office_vm)
    if source.get("talk"):
        choices["talk"] = ("Talk ports and relay peers", _talk_ports)
    if source.get("harp"):
        choices["harp"] = ("HaRP VM and callback", _harp_settings)
    while True:
        try:
            action = ui.menu("Advanced settings", [(key, name) for key, (name, _) in choices.items()] +
                             [("back", "Back to recipe")])
        except MenuCancelled:
            return
        if action == "back":
            return
        try:
            choices[action][1](ui, source)
        except MenuCancelled:
            pass
        except recipe.RecipeError as error:
            _recipe_error(ui, error)


def _file(ui, title):
    name = _form(ui, title, {}, (("path", "Recipe file path"),))["path"]
    if not name:
        raise recipe.RecipeError("Enter a recipe file path")
    try:
        return Path(name).expanduser()
    except RuntimeError as error:
        raise recipe.RecipeError(str(error)) from None


def _save(ui, source):
    data = (json.dumps(source, indent=2) + "\n").encode("utf-8")
    if len(data) > recipe.MAX_RECIPE_BYTES:
        raise recipe.RecipeError("Recipe exceeds 64 KiB")
    path = _file(ui, "Save public JSON recipe")
    # Publish only a complete file, exclusively: an existing file or symlink
    # at the selected name must never be replaced.
    with tempfile.NamedTemporaryFile(dir=path.parent) as stream:
        stream.write(data)
        stream.flush()
        os.link(stream.name, path)
    ui.message(f"Saved public recipe to {str(path)!r}.")


def _load(ui):
    path = _file(ui, "Load public JSON recipe")
    # A mistaken FIFO path must not block opening the recipe.
    with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NONBLOCK)) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise recipe.RecipeError("Select a regular JSON recipe file")
        return recipe.parse(stream)


def _review(source):
    approved = recipe.ReviewedPlan(source)
    if approved.review["eligibility"] != "installable":
        raise recipe.RecipeError(nextcloud_fresh.SCOPE)
    return approved


def _ready(ui, source):
    choices = [("install", "Review plan and continue"), ("save", "Save public JSON recipe"),
               ("edit", "Edit guided settings"), ("advanced", "Advanced settings"), ("back", "Back to start")]
    while True:
        try:
            action = ui.menu("Installation recipe", choices, "install",
                             text="Save a reusable recipe or continue to the installation review.")
        except MenuCancelled:
            return None
        try:
            if action == "back":
                return None
            if action == "edit":
                draft = deepcopy(source)
                if _setup(ui, draft):
                    source = draft
                continue
            if action == "advanced":
                _advanced(ui, source)
                continue
            approved = _review(source)
            if action == "save":
                _save(ui, source)
                continue
        except MenuCancelled:
            continue
        except (OSError, ValueError) as error:
            _recipe_error(ui, error)
            continue
        try:
            status = apply.attend(approved, ui=ui)
            if status is not None:
                return status
        except MenuCancelled:
            continue
        except TerminalClosed:
            return 0
        except KeyboardInterrupt:
            ui.message("Installation interrupted. If an attempt was started, inspect it before continuing.",
                       file=sys.stderr)
            return 130


def _recipe_error(ui, error):
    if isinstance(error, FileExistsError):
        message = "That file already exists. Choose a new path."
    else:
        message = (error.strerror or str(error)) if isinstance(error, OSError) else str(error)
    ui.message(f"Error: {message}", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="fledglet", description=__doc__)
    parser.add_argument("--plain", action="store_true", help="use numbered terminal prompts")
    args = parser.parse_args(argv)
    ui = TerminalUI(plain=args.plain)
    try:
        ui.welcome()
        while True:
            action = ui.menu("fledglet installer", [("new", "New installation recipe"),
                                                    ("load", "Load public JSON recipe"),
                                                    ("resume", "Resume a provisioned attempt"), ("exit", "Exit")], "new",
                             text="Cancel or Esc goes back during guided setup.")
            if action == "exit":
                return 0
            if action == "resume":
                if not (sys.stdin.isatty() and sys.stdout.isatty()):
                    raise ValueError("An interactive terminal is required to review and approve installation")
                try:
                    attempt = apply.review_resume(ui.input("Provisioned attempt ID"))
                except MenuCancelled:
                    continue
                except (OSError, ValueError, RuntimeError) as error:
                    _recipe_error(ui, error)
                    continue
                try:
                    result = apply.attend(attempt, resuming=True, ui=ui)
                except MenuCancelled:
                    continue
                except KeyboardInterrupt:
                    ui.message("Installation interrupted. If an attempt was started, inspect it before continuing.",
                               file=sys.stderr)
                    return 130
                if result is not None:
                    return result
                continue
            try:
                if action == "load":
                    source = _load(ui)
                    _review(source)
                else:
                    source = {"schema_version": 2, "network": {}}
                    if not _setup(ui, source):
                        continue
            except MenuCancelled:
                continue
            except (OSError, ValueError) as error:
                _recipe_error(ui, error)
                continue
            result = _ready(ui, source)
            if result is not None:
                return result
    except (MenuCancelled, TerminalClosed):
        return 0
    except KeyboardInterrupt:
        ui.message("Installer interrupted.", file=sys.stderr)
        return 130
    except (OSError, EOFError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        ui.message(f"Installation stopped: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
