"""Host-independent recipe validation and review for fresh fledglet installations."""

from copy import deepcopy
import ipaddress
import json
from pathlib import Path
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import nextcloud_storage
from .nextcloud_user import USERNAME
from .paths import INSTALLER_STATE_DIR, RESOURCES


MAX_RECIPE_BYTES = 64 * 1024
NETWORK_FIELDS = {"attachment", "method", "address", "gateway", "dns", "mac"}
ROOT_FIELDS = {
    "schema_version", "manager", "instance", "pool", "hostname", "web_server",
    "database", "office", "talk", "harp", "network", "tls", "jail_release",
    "apps", "external_storage", "branding", "timezone", "phone_region", "locale", "tuning", "storage", "onlyoffice", "eurooffice",
    "collabora", "onlyoffice-enterprise", "talk_settings", "harp_settings", "nextcloud_release", "nextcloud_edition", "jail_ssh",
    "nextcloud_family", "php_version", "database_version", "admin_username",
}
DNS_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
MAJOR = r"[1-9][0-9]{0,3}"
MAJOR_MINOR = rf"{MAJOR}\.(?:0|{MAJOR})"
NEXTCLOUD_RELEASE = rf"{MAJOR}\.[0-9]+\.[0-9]+"
DEFAULT_NEXTCLOUD_FAMILY = "35"
DEFAULT_PHP_VERSION = "8.5"
DEFAULT_DATABASE_VERSIONS = {"mariadb": "12.3", "postgresql": "18"}
DEFAULT_ADMIN_USERNAME = "admin"
NATIVE_NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]*"
ZFS_PART = r"[A-Za-z0-9_][A-Za-z0-9_.:-]*"
PATH_PART = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"
DEFAULT_APPS = ("calendar", "contacts", "deck", "files_antivirus", "mail", "notes", "spreed", "tasks")
TUNING_DEFAULTS = {
    "php_memory_mb": 512, "php_children": 3, "db_buffer_mb": 768, "redis_memory_mb": 128, "upload_max_mb": 1024,
}
LOCALE = r"[a-z]{2,3}(?:_[A-Z][a-z]{3})?(?:_(?:[A-Z]{2}|[0-9]{3}))?"
MANAGED_APPS = {
    "none", "notify_push", "onlyoffice", "documentserver_community", "eurooffice", "richdocuments", "richdocumentscode",
    "richdocumentscode_arm64", "app_api", "files_external",
}


class RecipeError(ValueError):
    """Invalid or unsupported recipe input, without echoing user values."""


def _object(value, allowed, label):
    if not isinstance(value, dict) or value.keys() - allowed:
        raise RecipeError(f"{label}: expected an object with supported fields only")
    return value


def _text(value, pattern, label):
    if not isinstance(value, str) or not re.fullmatch(pattern, value, re.ASCII):
        raise RecipeError(f"{label}: invalid or missing value")
    return value


def _choice(value, choices, label):
    if value not in choices:
        raise RecipeError(f"{label}: expected one of {', '.join(choices)}")
    return value


def _bool(value, label):
    if type(value) is not bool:
        raise RecipeError(f"{label}: expected true or false")
    return value


def _address(value, label, *, cidr=False):
    try:
        if not isinstance(value, str) or cidr != ("/" in value):
            raise ValueError
        if cidr:
            if not re.fullmatch(r"[0-9.]+/[0-9]{1,2}", value, re.ASCII):
                raise ValueError
            result = ipaddress.IPv4Interface(value)
            ip = result.ip
            if result.network.prefixlen < 31 and ip in (
                result.network.network_address, result.network.broadcast_address,
            ):
                raise ValueError
        else:
            result = ip = ipaddress.IPv4Address(value)
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback or int(ip) == 0xffffffff:
            raise ValueError
    except ValueError:
        form = "IPv4 address with prefix length" if cidr else "IPv4 address"
        raise RecipeError(f"{label}: expected a usable {form}") from None
    return str(result)


def _network(settings, label, manager, *, defaults=False):
    # Sylve switch display names are JSON values, not FreeBSD interface names.
    attachment_pattern = r"[^\x00-\x1f\x7f]+" if manager == "sylve" else NATIVE_NAME
    result = {}
    if "attachment" in settings or not defaults:
        attachment = _text(settings.get("attachment"), attachment_pattern, f"{label}.attachment")
        if manager == "sylve":
            attachment = _text(attachment.strip(), attachment_pattern, f"{label}.attachment")
        result["attachment"] = attachment
    if "method" in settings or not defaults:
        result["method"] = _choice(settings.get("method", "static"), ("static", "dhcp"), f"{label}.method")
    if not defaults:
        result["address"] = _address(settings.get("address"), f"{label}.address", cidr=result["method"] == "static")
    if "gateway" in settings:
        result["gateway"] = _address(settings["gateway"], f"{label}.gateway")
    if "dns" in settings:
        if not isinstance(settings["dns"], list):
            raise RecipeError(f"{label}.dns: expected a list of resolver addresses")
        result["dns"] = [_address(value, f"{label}.dns") for value in settings["dns"]]
    if not defaults and ("mac" in settings or result["method"] == "dhcp"):
        mac = _text(settings.get("mac"), r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}", f"{label}.mac").lower()
        if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
            raise RecipeError(f"{label}.mac: expected a unicast interface address")
        result["mac"] = mac
    return result


def _tls(settings, mode):
    if mode != "external":
        if "trusted_proxies" in settings:
            raise RecipeError("tls.trusted_proxies applies only to external HTTPS proxies")
        return {"mode": mode}
    proxies = trusted_proxy_networks(settings.get("trusted_proxies"))
    if any(":" in value for value in proxies) or len(set(proxies)) != len(proxies):
        raise RecipeError("tls.trusted_proxies: the Nextcloud backend requires distinct IPv4 proxy networks")
    return {"mode": mode, "trusted_proxies": proxies}


def trusted_proxy_networks(proxies):
    """Canonical HTTPS ingress peers, never an unrestricted trust set."""
    if not isinstance(proxies, list) or not proxies:
        raise RecipeError("tls.trusted_proxies: identify the HTTPS proxy sources")
    try:
        if any(not isinstance(value, str) or "%" in value for value in proxies):
            raise ValueError
        networks = [ipaddress.ip_network(value) for value in proxies]
        if any(network.prefixlen == 0 for family in (4, 6)
               for network in ipaddress.collapse_addresses(ip for ip in networks if ip.version == family)):
            raise ValueError
    except ValueError:
        raise RecipeError("tls.trusted_proxies: expected specific proxy IP addresses or CIDRs") from None
    return [str(network) for network in networks]


def _apps(value):
    if not isinstance(value, list):
        raise RecipeError("apps: expected a list of Nextcloud app IDs")
    selected = [_text(app, r"[a-z][a-z0-9_]{0,63}", "apps") for app in value]
    apps = set(selected)
    if len(apps) != len(selected) or apps & MANAGED_APPS:
        raise RecipeError("apps: select distinct optional apps; use the workload setting for managed apps")
    if {"mail", "snappymail"} <= apps:
        raise RecipeError("apps: select either Nextcloud Mail or SnappyMail")
    return apps


# Fresh copies per selected role. Sharing preparation never means sharing a guest.
_JAIL = {
    "kind": "jail", "prepare": "freebsd-jail", "runtime": (),
    "placement": ("network", "jail-storage"),
}
_DOCKER_VM = {
    "kind": "vm", "prepare": "alpine", "runtime": ("docker-openrc",),
    "placement": ("network", "vm-resources", "permanent-ssh", "docker-subnet"),
}
_OFFICE = {
    "onlyoffice": _JAIL | {
        "integration": "onlyoffice", "groups": ("runtime-mounts", "fonts-consent", "plugins"),
    },
    "eurooffice": _DOCKER_VM | {"integration": "eurooffice", "groups": ("image", "data-volumes")},
    "collabora": _DOCKER_VM | {"integration": "richdocuments", "groups": ("image", "wopi-peer")},
    "onlyoffice-enterprise": _DOCKER_VM | {"integration": "onlyoffice", "groups": ("image", "licence-file")},
}
_TLS_GROUP = {"acme": "acme-consent", "provided": "certificate-key", "external": "trusted_proxies"}


def select_components(draft):
    """Review current intent only. Never feed derived apps back into a draft.

    Roles describe requirements, not commands or their order. Eligibility is
    workload scope only; plan() still has to validate the complete recipe.
    """
    from . import nextcloud_fresh

    draft = _object(draft, ROOT_FIELDS, "recipe")
    manager = _choice(draft["manager"], ("standalone", "sylve"), "manager") if "manager" in draft else None
    web = _choice(draft.get("web_server", "apache"), ("apache", "nginx"), "web_server")
    database = _choice(draft.get("database", "mariadb"), ("mariadb", "postgresql"), "database")
    office = _choice(draft.get("office", "onlyoffice"), (*_OFFICE, "none"), "office")
    talk = _bool(draft.get("talk", False), "talk")
    harp = _bool(draft.get("harp", False), "harp")
    tls = _object(draft.get("tls", {}), {"mode", "trusted_proxies"}, "tls")
    mode = _choice(tls.get("mode", "acme"), tuple(_TLS_GROUP), "tls.mode")
    branding = _bool(draft.get("branding", True), "branding")
    external = _bool(draft.get("external_storage", False), "external_storage")
    requested = _apps(draft.get("apps", list(DEFAULT_APPS)))

    roles = {"nextcloud": _JAIL | {"suffix": "nc", "workload": "nextcloud", "integration": "notify_push"}}
    worker_apps = requested.copy()
    if external:
        worker_apps.add("files_external")
    if office != "none":
        roles["office"] = _OFFICE[office] | {"suffix": "oo", "workload": office}
    if talk:
        roles["talk"] = _JAIL | {
            "suffix": "tk", "workload": "talk-hpb", "integration": "spreed",
            "groups": ("public-media", "relay-peers"),
        }
        worker_apps.add(roles["talk"]["integration"])
    plan_apps = worker_apps.copy()
    if harp:
        roles["harp"] = _DOCKER_VM | {
            "suffix": "hp", "workload": "harp", "integration": "app_api",
            "groups": ("image", "callback-dns", "frp-bridge", "control-trust"),
        }
        # Schema 2 includes AppAPI in apps, but PHP adds it, Push and office itself.
        plan_apps.add(roles["harp"]["integration"])

    groups = [_TLS_GROUP[mode]]
    if manager:
        groups.append("storage" if manager == "standalone" else "sylve-login")
    for role in roles.values():
        role["manager"] = manager
        if manager == "standalone":
            role["manager"] = "jail" if role["kind"] == "jail" else "vm-bhyve"

    settings = {"web_server": web, "database": database, "office": office, "talk": talk, "harp": harp,
                "apps": sorted(plan_apps), "external_storage": external, "branding": branding}
    return {
        "settings": settings, "roles": roles, "groups": groups, "tls_mode": mode,
        "defaulted": [key for key in settings if key not in draft] + ([] if "mode" in tls else ["tls.mode"]),
        "requested_apps": sorted(requested), "worker_apps": sorted(worker_apps),
        "expected_apps": sorted(worker_apps | {role["integration"] for role in roles.values()}),
        "applicable": nextcloud_fresh.applicable(settings),
    }


def _nextcloud_connectivity(guest, tls, external_storage, office=None):
    ip = guest["network"]["address"].partition("/")[0]
    if tls["mode"] == "external":
        peers = tls["trusted_proxies"]
        ingress = [f"HTTPS proxy ({', '.join(peers)}) -> {ip} TCP 80.",
                   "Proxy must preserve Host and WebSocket upgrades, set X-Forwarded-Proto to https, "
                   "and replace X-Forwarded-For with one valid client IP."]
        if office:
            peer = office["network"]["address"].partition("/")[0]
            ingress.append(f"Also allow the selected office callback peer ({peer}) -> {ip} TCP 80; "
                           "it is not a trusted proxy. Restrict HTTP to these sources.")
        else:
            ingress.append("Restrict backend HTTP to the declared proxy sources.")
    else:
        ingress = [f"HTTPS clients -> {ip} TCP 443 (including any edge forwarding)."]
        if tls["mode"] == "acme":
            ingress.append(f"ACME HTTP-01 validators -> {ip} TCP 80.")
    egress = ["Selected DNS resolvers (UDP and TCP 53) and HTTPS (TCP 443) for signed packages, "
              "Nextcloud releases and the app store."]
    if external_storage:
        egress.append("Only administrator-selected external storage: SFTP (TCP 22) or HTTP(S) (TCP 80/443).")
    return {"ingress": ingress, "guest_egress": egress}


def _regional_settings(recipe):
    timezone = _text(recipe.get("timezone", "UTC"), r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*", "timezone")
    if timezone != "UTC":
        try:
            ZoneInfo(timezone)  # Includes IANA aliases on a planning workstation with tzdata.
        except ZoneInfoNotFoundError:
            if timezone not in json.loads((RESOURCES / "timezones.json").read_text())["timezones"]:
                raise RecipeError("timezone: select an IANA timezone") from None
    phone_region = _text(recipe.get("phone_region", ""), r"(?:[A-Za-z]{2})?", "phone_region").upper()
    if phone_region and not any(phone_region == code for code, _ in json.loads(
        (RESOURCES / "countries.json").read_text()
    )["countries"]):
        raise RecipeError("phone_region: select an ISO country code, or leave it blank")
    return timezone, phone_region


def _tuning(settings, office):
    settings = _object(settings, TUNING_DEFAULTS.keys(), "tuning")
    values = TUNING_DEFAULTS | settings
    # These are the native worker's input ranges, not a host capacity estimate.
    ranges = {"php_memory_mb": (1, 32768), "php_children": (2 if office == "none" else 3, 512),
              "db_buffer_mb": (128, 1048576), "redis_memory_mb": (32, 32768), "upload_max_mb": (1, 1048576)}
    for key, (minimum, maximum) in ranges.items():
        if type(values[key]) is not int or not minimum <= values[key] <= maximum:
            raise RecipeError(f"tuning.{key}: expected a whole number from {minimum} to {maximum}")
    return values


def _onlyoffice_options(value):
    from . import plugins

    field = "onlyoffice"
    value = _object(value, {"font_profile", "accept_microsoft_fonts", "font_directory", "plugins"}, field)
    chosen = value.get("plugins", [])
    if not isinstance(chosen, list) or not all(isinstance(slug, str) and re.fullmatch(r"[a-z0-9_-]+", slug)
                                               for slug in chosen):
        raise RecipeError("onlyoffice.plugins: supply an array of plugin slugs")
    try:
        plugins.select(",".join(chosen))
    except ValueError as error:
        raise RecipeError(f"onlyoffice.plugins: {error}") from None
    directory = value.get("font_directory", "")
    if not isinstance(directory, str) or (directory and (
            not Path(directory).is_absolute() or ".." in Path(directory).parts or not directory.isprintable())):
        raise RecipeError("onlyoffice.font_directory: select an absolute local path")
    return {
        "font_profile": _choice(value.get("font_profile", "comprehensive"), ("standard", "comprehensive"),
                                "onlyoffice.font_profile"),
        "accept_microsoft_fonts": _bool(value.get("accept_microsoft_fonts", False), "onlyoffice.accept_microsoft_fonts"),
        "font_directory": directory,
        "plugins": chosen.copy(),
    }


def _vm_options(value, field, *, defaults, repository, extra=(), office=False):
    if office:
        extra = (*extra, "image_source")
    value = _object(value, {"cpus", "memory_mb", "disk_gib", "image", "docker_subnet", *extra}, field)
    result = defaults | value
    for key in ("cpus", "memory_mb", "disk_gib"):
        if type(result[key]) is not int or result[key] <= 0:
            raise RecipeError(f"{field}.{key}: expected a positive integer")
    archive = office and _choice(value.get("image_source", "registry"), ("registry", "archive"),
                                 f"{field}.image_source") == "archive"
    image = value.get("image") if archive else result["image"]
    separator = ":" if archive else "@"
    short_repository = repository.removeprefix("docker.io/")
    if short_repository != repository and isinstance(image, str) and image.startswith(short_repository + separator):
        image = "docker.io/" + image
    suffix = r":[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}" if archive else r"@sha256:[a-f0-9]{64}"
    result["image"] = _text(image, re.escape(repository) + suffix, f"{field}.image")
    for key in ("docker_subnet", "frp_subnet"):
        if key not in value:
            continue
        try:
            subnet = value[key]
            if not isinstance(subnet, str) or "/" not in subnet:
                raise ValueError
            result[key] = str(ipaddress.IPv4Network(subnet))
        except ValueError:
            raise RecipeError(f"{field}.{key}: expected an IPv4 subnet in CIDR notation") from None
    return result


def _office_vm_options(office, value):
    resources = {"cpus": 2, "memory_mb": 4096, "disk_gib": 16}
    if office == "eurooffice":
        from .eurooffice import IMAGE, PRODUCTION_IMAGE

        if not isinstance(value, dict):
            raise RecipeError("eurooffice: expected an object")
        edition = _choice(value.get("edition", "community"), ("community", "production"), "eurooffice.edition")
        if edition == "production":
            IMAGE = PRODUCTION_IMAGE
        extra, defaults = ("edition",), {"edition": edition}
    elif office == "collabora":
        from .collabora import COMMERCIAL_IMAGE, IMAGE

        if not isinstance(value, dict):
            raise RecipeError("collabora: expected an object")
        edition = _choice(value.get("edition", "code"), ("code", "commercial"), "collabora.edition")
        if edition == "commercial":
            IMAGE = COMMERCIAL_IMAGE
        extra, defaults = ("edition",), {"edition": edition}
    else:
        from .onlyoffice_enterprise import BUILD, IMAGE, VERSION, validate_build

        resources["disk_gib"] = 48
        options = _vm_options(value, office, defaults=resources | {"image": IMAGE, "version": VERSION, "build": BUILD},
                              repository=IMAGE.partition("@")[0], extra=("version", "build"), office=True)
        try:
            validate_build(options["version"], options["build"])
        except ValueError as error:
            raise RecipeError(str(error)) from None
        if options["image"] == IMAGE:
            if (options["version"], options["build"]) != (VERSION, BUILD):
                raise RecipeError(f"{office}: the default digest is Enterprise {VERSION}-{BUILD}")
        elif not {"version", "build"} <= value.keys():
            raise RecipeError(f"{office}: supply version and build for the selected image")
        return options
    return _vm_options(value, office,
                       defaults=defaults | resources | {"image": IMAGE},
                       repository=IMAGE.partition("@")[0], extra=extra, office=True)


def _harp_options(value, *, tls, nc, harp):
    from .harp_vm import DEFAULT_VM_RESOURCES, HarpContainer

    image = HarpContainer().reference
    result = _vm_options(value, "harp_settings", defaults=DEFAULT_VM_RESOURCES | {"image": image},
                         repository=image.partition("@")[0], extra=("frp_subnet", "callback_address"))
    if tls == "external" and "callback_address" not in result:
        raise RecipeError("harp_settings.callback_address: enter the HTTPS proxy's IPv4 reachable from the HaRP VM")
    callback = _address(result.get("callback_address", nc), "harp_settings.callback_address")
    if callback == harp or nc == harp:
        raise RecipeError("HaRP needs its own IPv4, distinct from Nextcloud and the HTTPS callback")
    result["callback_address"] = callback
    return result


def _talk_options(value, hostname, guests):
    from .talk import TalkError, normalize_public

    fields = {
        "media_address": "talk_public_ip", "turn_hostname": "talk_media_hostname", "turn_port": "talk_turn_port",
        "media_port_min": "talk_media_port_min", "media_port_max": "talk_media_port_max",
        "relay_port_min": "talk_relay_port_min", "relay_port_max": "talk_relay_port_max",
        "forbidden_peer_ips": "forbidden_peer_ips",
    }
    value = _object(value, set(fields), "talk_settings")
    network = guests["talk"]["network"]
    ip = network["address"].partition("/")[0]
    public = {
        "talk_ip": ip, "talk_public_ip": ip, "talk_gateway": network.get("gateway", ""),
        "nextcloud_ip": guests["nextcloud"]["network"]["address"].partition("/")[0],
        "backend_url": f"https://{hostname}",
    }
    if "office" in guests and guests["office"]["kind"] == "jail":
        public["office_ip"] = guests["office"]["network"]["address"].partition("/")[0]
    public.update({fields[key]: val for key, val in value.items()})
    try:
        return normalize_public(public)
    except TalkError as error:
        raise RecipeError(f"talk_settings: {error}") from None


def storage_leaves(database, office, talk, manager):
    leaves = {"nextcloud": [leaf for leaf, _, _ in nextcloud_storage.targets(database)]}
    if office == "onlyoffice":
        from .office_jail import STORAGE

        leaves["office"] = list(STORAGE)
    if manager == "standalone":
        leaves["nextcloud"].insert(0, "root")
        if "office" in leaves:
            leaves["office"].insert(0, "office-root")
        if talk:
            leaves["talk"] = ["talk-root"]
    return leaves


def _storage(settings, pool, database, office, talk, manager, guests):
    standalone = manager == "standalone"
    settings = _object(settings, {"quota_gib", "names", "properties", *(
        ("dataset_parent", "mount_parent") if standalone else ())}, "storage")
    result = {}
    if standalone:
        parent = _text(settings.get("dataset_parent", pool), rf"{ZFS_PART}(?:/{ZFS_PART})*", "storage.dataset_parent")
        if parent.split("/")[0] != pool:
            raise RecipeError("storage.dataset_parent: select a dataset in the reviewed pool")
        mount = _text(settings.get("mount_parent", "/var/jail"), rf"(?:/{PATH_PART})+", "storage.mount_parent")
        if Path(mount).is_relative_to(INSTALLER_STATE_DIR):
            raise RecipeError("storage.mount_parent: choose a path outside disposable installer state")
        result.update(dataset_parent=parent, mount_parent=mount)
    roles = storage_leaves(database, office, talk, manager)
    leaves = {leaf for group in roles.values() for leaf in group}
    quota = _object(settings.get("quota_gib", {}), leaves, "storage.quota_gib")
    if any(type(size) is not int or size < 1 for size in quota.values()):
        raise RecipeError("storage.quota_gib: use positive whole GiB values")
    names = {leaf: _text(value, ZFS_PART, f"storage.names.{leaf}")
             for leaf, value in _object(settings.get("names", {}), leaves, "storage.names").items()}
    used = {guest["name"] for guest in guests.values() if standalone and guest["kind"] == "vm"}
    for role, group in roles.items():
        if not standalone:
            used.clear()  # Each Sylve root is its own parent.
        guest = guests[role]["name"]
        for leaf in group:
            default = (guest if leaf.endswith("root") else f"{guest}-{leaf}") if standalone else leaf
            name = names.get(leaf, default)
            if name in used:
                raise RecipeError(f"storage.names.{leaf}: dataset name {name} is selected more than once")
            used.add(name)
    properties = {}
    syntax = {"compression": r"[a-z0-9][a-z0-9-]*", "recordsize": r"[1-9][0-9]{0,8}(?:[KkMm]?[Bb]?)",
              "atime": r"on|off"}
    for leaf, values in _object(settings.get("properties", {}), leaves, "storage.properties").items():
        properties[leaf] = {
            key: _text(value, syntax[key], f"storage.properties.{leaf}.{key}")
            for key, value in _object(values, syntax.keys(), f"storage.properties.{leaf}").items()
        }
        if "recordsize" in properties[leaf]:
            properties[leaf]["recordsize"] = properties[leaf]["recordsize"].upper().removesuffix("B")
    result["quota_gib"] = quota.copy()
    if names:
        result["names"] = names
    if properties:
        result["properties"] = properties
    return result


def plan(recipe):
    """Validate selected resources and describe the same inputs execution will consume.

    Native inventories, repository policy and actual connectivity are deliberately
    not consulted here. Passwords, keys and other apply-time inputs are not recipe fields.
    """
    recipe = _object(recipe, ROOT_FIELDS, "recipe")
    if type(recipe.get("schema_version")) is not int or recipe["schema_version"] != 2:
        raise RecipeError("schema_version: expected 2")
    selection = select_components(recipe)
    roles = selection["roles"]
    settings = selection["settings"]
    manager = recipe.get("manager")
    if manager is None:
        raise RecipeError("manager: expected one of standalone, sylve")
    instance = _text(recipe.get("instance", "cloud"), NATIVE_NAME, "instance")
    pool = _text(recipe.get("pool", "zroot"), r"[A-Za-z0-9][A-Za-z0-9_.:-]*", "pool")
    release = _text(recipe.get("jail_release", "15.1-RELEASE"), r"[1-9][0-9]{0,3}\.(0|[1-9][0-9]{0,3})-RELEASE",
                    "jail_release")
    if int(release.partition(".")[0]) < 15:
        raise RecipeError("jail_release: select a FreeBSD 15 or later base release")
    hostname = _text(recipe.get("hostname"), rf"{DNS_LABEL}(?:\.{DNS_LABEL})+", "hostname").lower()
    if len(hostname) > 253 or re.fullmatch(r"[0-9.]+", hostname):
        raise RecipeError("hostname: expected a public DNS name, not an IP address")
    tls = _tls(recipe.get("tls", {}), selection["tls_mode"])
    timezone, phone_region = _regional_settings(recipe)

    network = _object(recipe.get("network"), {"defaults", *roles}, "network")
    defaults = _object(network.get("defaults", {}), NETWORK_FIELDS - {"address", "mac"}, "network.defaults")
    defaults = _network(defaults, "network.defaults", manager, defaults=True)
    guests = {}
    addresses, macs = set(), set()
    for role, requirements in roles.items():
        label = f"network.{role}"
        native, kind = requirements["manager"], requirements["kind"]
        allowed = NETWORK_FIELDS | {"hostname"} if kind == "jail" else NETWORK_FIELDS
        requested = _object(network.get(role, {}), allowed, label)
        selected = _network(defaults | requested, label, manager)
        attachment = selected["attachment"]
        name = instance + requirements["suffix"]
        if native == "jail":
            # Dots denote hierarchy to jail(8) and are rewritten by rc.d/jail.
            _text(name, r"[A-Za-z0-9][A-Za-z0-9_-]*", "instance (native jail name)")
            _text(attachment, r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", f"{label}.attachment")
        if manager == "sylve" and kind == "jail" and attachment.lower() in ("inherit", "none"):
            raise RecipeError(f"{label}.attachment: select a Sylve switch, not a jail networking mode")
        # FreeBSD libc uses only the first three nameserver entries.
        if kind == "jail" and len(selected.get("dns", ())) > 3:
            raise RecipeError(f"{label}.dns: a FreeBSD jail can use at most three resolver addresses")
        address = (attachment, selected["address"].partition("/")[0])
        pair = set()
        if mac := selected.get("mac"):
            numeric = int(mac.replace(":", ""), 16)
            pair.add((attachment, numeric))
            if manager == "sylve" and kind == "jail":
                pair.add((attachment, numeric - 1))  # Sylve's host-side epair MAC.
        if address in addresses or pair & macs:
            raise RecipeError(f"{label}: selected guests cannot share an address or MAC on an attachment")
        addresses.add(address)
        macs.update(pair)
        guests[role] = {"role": role, "name": name, "kind": kind, "manager": native, "network": selected}
        if "hostname" in requested:
            label += ".hostname"
            jail_host = _text(requested["hostname"], rf"{DNS_LABEL}(?:\.{DNS_LABEL})*", label).lower()
            if len(jail_host) > 253 or re.fullmatch(r"[0-9.]+", jail_host):
                raise RecipeError(f"{label}: expected a hostname, not an IP address")
            guests[role]["hostname"] = jail_host
        if kind == "vm":
            # Native manager identifiers may contain underscores; the guest DNS
            # name is a separately reviewed single label.
            _text(name.lower().replace("_", "-"), DNS_LABEL, "instance (Alpine hostname)")
    review = {
        "schema_version": 2, "eligibility": "installable" if selection["applicable"] else "planning-only",
        "manager": manager, "instance": instance, "pool": pool, "hostname": hostname,
        **settings, "tls": tls, "jail_release": release, "guests": list(guests.values()),
        "timezone": timezone, "phone_region": phone_region,
        "tuning": _tuning(recipe.get("tuning", {}), settings["office"]),
        "nextcloud_connectivity": _nextcloud_connectivity(guests["nextcloud"], tls, settings["external_storage"],
                                                         guests.get("office")),
    }
    if "locale" in recipe:
        review["locale"] = _text(recipe["locale"], LOCALE, "locale (for example de_DE)")
    family = DEFAULT_NEXTCLOUD_FAMILY
    if "nextcloud_release" in recipe:
        review["nextcloud_release"] = _text(recipe["nextcloud_release"], NEXTCLOUD_RELEASE, "nextcloud_release")
        family = review["nextcloud_release"].partition(".")[0]
    review["nextcloud_family"] = _text(recipe.get("nextcloud_family", family), MAJOR, "nextcloud_family (major version)")
    if "nextcloud_release" in review and review["nextcloud_family"] != family:
        raise RecipeError("nextcloud_release does not match the selected Nextcloud major")
    database = settings["database"]
    review["php_version"] = _text(recipe.get("php_version", DEFAULT_PHP_VERSION), MAJOR_MINOR, "php_version (major.minor)")
    review["database_version"] = _text(recipe.get("database_version", DEFAULT_DATABASE_VERSIONS[database]),
                                       MAJOR_MINOR if database == "mariadb" else MAJOR, "database_version")
    review["admin_username"] = _text(recipe.get("admin_username", DEFAULT_ADMIN_USERNAME), USERNAME, "admin_username")
    if "nextcloud_edition" in recipe:
        edition = _choice(recipe["nextcloud_edition"], ("community", "enterprise"), "nextcloud_edition")
        review["nextcloud_edition"] = edition
        if edition == "enterprise":
            if "nextcloud_release" not in review:
                raise RecipeError("nextcloud_release: select the exact release of the vendor Enterprise archive")
            review["nextcloud_archive"] = "Supply the local vendor archive and its independently trusted SHA-256 at Apply."
    if "jail_ssh" in recipe:
        ssh = _object(recipe["jail_ssh"], {"username", "shell", "admin"}, "jail_ssh")
        review["jail_ssh"] = {
            "username": _text(ssh.get("username"), r"[a-z][a-z0-9_-]{0,30}", "jail_ssh.username"),
            "shell": _choice(ssh.get("shell", "sh"), ("sh", "zsh"), "jail_ssh.shell"),
            "admin": _bool(ssh.get("admin", False), "jail_ssh.admin"),
        }
        host = guests["nextcloud"]["network"]["address"].partition("/")[0]
        review["nextcloud_connectivity"]["ingress"].append(
            f"Trusted management clients -> Nextcloud jail ({host}) TCP 22; key-only jail access."
        )
    if settings["office"] == "onlyoffice":
        if guests["office"]["network"]["address"].partition("/")[0] == guests["nextcloud"]["network"]["address"].partition("/")[0]:
            raise RecipeError("ONLYOFFICE and Nextcloud need distinct IPv4 endpoints")
        review["onlyoffice"] = _onlyoffice_options(recipe.get("onlyoffice", {}))
        nc = guests["nextcloud"]["network"]["address"].partition("/")[0]
        docs = guests["office"]["network"]["address"].partition("/")[0]
        review["office_connectivity"] = [
            f"Nextcloud ({nc}) -> Docs ({docs}) TCP 8081; browser use goes through /onlyoffice/ on Nextcloud.",
            f"Docs ({docs}) -> Nextcloud ({nc}) TCP {80 if tls['mode'] == 'external' else 443} for callbacks.",
            "Docs needs selected DNS and HTTPS for signed packages. Limit access to the Docs frontend to Nextcloud.",
        ]
    elif "onlyoffice" in recipe:
        raise RecipeError("onlyoffice settings require office: onlyoffice")
    if (office := settings["office"]) in ("eurooffice", "collabora", "onlyoffice-enterprise"):
        label = {"eurooffice": "Euro-Office", "collabora": "Collabora",
                 "onlyoffice-enterprise": "ONLYOFFICE Docs Enterprise"}[office]
        prefix = "onlyoffice" if office == "onlyoffice-enterprise" else office
        nc = guests["nextcloud"]["network"]["address"].partition("/")[0]
        docs = guests["office"]["network"]["address"].partition("/")[0]
        if nc == docs:
            raise RecipeError(f"{label} and Nextcloud need distinct IPv4 endpoints")
        review[office] = _office_vm_options(office, recipe.get(office, {}))
        archive = review[office].get("image_source") == "archive"
        review["office_connectivity"] = [
            f"Nextcloud ({nc}) -> {label} ({docs}) TCP 8081; browser use goes through /{prefix}/.",
            f"{label} ({docs}) -> Nextcloud ({nc}) TCP {80 if tls['mode'] == 'external' else 443} for callbacks.",
            ("The Alpine VM needs DNS and HTTPS for signed APK packages."
             if archive else
             "The Alpine VM needs DNS and HTTPS for signed APK packages and the selected vendor image."),
            "Allow installer SSH (TCP 22) to the VM and limit TCP 8081 to Nextcloud.",
        ]
        if archive:
            review["office_connectivity"].append(
                "Local image archive: supply a protected vendor Docker archive and its independently trusted "
                "SHA-256 at Apply. Load the selected Linux amd64 tag without a registry pull; allow guest disk space "
                "for the temporary archive as well as the loaded image."
            )
        if office == "onlyoffice-enterprise":
            review["office_connectivity"].append("Supply the vendor Enterprise licence through a private local file at Apply.")
        if office == "collabora" and review["collabora"]["edition"] == "commercial":
            review["office_connectivity"].append("Supply a valid Collabora support key in a private local file at Apply.")
    for backend in ("eurooffice", "collabora", "onlyoffice-enterprise"):
        if backend in recipe and office != backend:
            raise RecipeError(f"{backend} settings require office: {backend}")
    if settings["talk"]:
        public = _talk_options(recipe.get("talk_settings", {}), hostname, guests)
        review["talk_settings"] = public.to_dict() | {"forbidden_peer_ips": list(public.forbidden_peer_ips)}
        review["talk_connectivity"] = [
            f"Nextcloud ({public.nextcloud_ip}) -> Talk signaling ({public.talk_ip}) TCP 8080.",
            f"Talk -> {public.backend_url} for verified HTTPS callbacks; preserve WebSockets under /standalone-signaling/.",
            f"Clients -> {public.turn_authority} TURN UDP/TCP; Janus UDP {public.talk_media_port_min}–{public.talk_media_port_max} "
            f"and TURN relay UDP {public.talk_relay_port_min}–{public.talk_relay_port_max} at {public.talk_public_ip}.",
        ]
    elif "talk_settings" in recipe:
        raise RecipeError("talk_settings requires talk: true")
    if settings["harp"]:
        nc = guests["nextcloud"]["network"]["address"].partition("/")[0]
        harp = guests["harp"]["network"]["address"].partition("/")[0]
        review["harp_settings"] = _harp_options(recipe.get("harp_settings", {}), tls=tls["mode"], nc=nc, harp=harp)
        callback = review["harp_settings"]["callback_address"]
        review["harp_connectivity"] = [
            f"Nextcloud ({nc}) -> HaRP ({harp}) TCP 8780; limit the listener to Nextcloud.",
            f"HaRP and its ExApps -> {hostname} ({callback}) TCP 443 for verified HTTPS callbacks.",
            "Browser use goes through /exapps/. Docker control and FRP stay inside the VM; do not publish them.",
            "Allow installer SSH (TCP 22), DNS and HTTPS to selected upstreams. Keep HaRP callback DNS private.",
        ]
    elif "harp_settings" in recipe:
        raise RecipeError("harp_settings requires harp: true")
    if manager == "standalone" or "storage" in recipe:
        review["storage"] = _storage(recipe.get("storage", {}), pool, settings["database"],
                                     settings["office"], settings["talk"], manager, guests)
    if selection["applicable"]:
        from . import nextcloud_fresh

        try:
            nextcloud_fresh.validate_review(review)
        except ValueError as error:
            raise RecipeError(str(error)) from None
    return review


class ReviewedPlan:
    """Keep the validated snapshot, not an editable draft or a frontend's view."""

    def __init__(self, source):
        self._plan = plan(source)

    @property
    def review(self):
        return deepcopy(self._plan)


def installation_review(approved):
    """Only a validated plan can start a fresh installation, never a draft or report."""
    from . import nextcloud_fresh

    if not isinstance(approved, ReviewedPlan):
        raise RecipeError("Expected a reviewed installation plan")
    review = approved.review
    nextcloud_fresh.validate_scope(review)
    return review


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RecipeError("Duplicate JSON field")
        result[key] = value
    return result


def _invalid_constant(_):
    raise RecipeError("Non-finite numbers are not valid JSON")


def decode_json(text):
    """Reject ambiguous objects and non-JSON numbers in recipes and checkpoints."""
    return json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)


def parse(stream):
    """Read one bounded UTF-8 JSON recipe."""
    data = stream.read(MAX_RECIPE_BYTES + 1)
    if len(data) > MAX_RECIPE_BYTES:
        raise RecipeError("Recipe exceeds 64 KiB")
    try:
        recipe = decode_json(data.decode("utf-8"))
    except RecipeError:
        raise
    except (RecursionError, ValueError):
        raise RecipeError("Expected a UTF-8 JSON recipe") from None
    return recipe


def load(stream):
    """Read and validate a recipe into its reviewed plan."""
    return plan(parse(stream))


def main(argv=None):
    import argparse
    import sys

    from . import nextcloud_fresh

    parser = argparse.ArgumentParser(prog="fledglet plan", description=__doc__)
    parser.add_argument("file", type=argparse.FileType("rb"))
    args = parser.parse_args(argv)
    try:
        with args.file as stream:
            reviewed = load(stream)
    except (OSError, RecipeError) as error:
        print(f"Plan failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(reviewed, indent=2))
    if reviewed["eligibility"] == "planning-only":
        print(nextcloud_fresh.SCOPE, file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
