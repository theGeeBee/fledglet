"""Public choices for editing a recipe in the temporary browser."""

import json

from . import nextcloud_storage, office_jail, plugins, recipe
from .guided import _APPS, _OFFICE, _ROLES, _TUNING_FIELDS
from .harp_vm import DEFAULT_VM_RESOURCES, HarpContainer
from .paths import RESOURCES


def options():
    selection = recipe.select_components({})
    defaults = selection["settings"] | {
        "apps": selection["requested_apps"], "tls": {"mode": selection["tls_mode"]},
        "nextcloud_family": recipe.DEFAULT_NEXTCLOUD_FAMILY, "php_version": recipe.DEFAULT_PHP_VERSION,
        "admin_username": recipe.DEFAULT_ADMIN_USERNAME,
    }
    office = {}
    for key, (backend, edition, label) in _OFFICE.items():
        intent = recipe.select_components({"office": backend})
        if not intent["applicable"]:
            continue
        role = intent["roles"].get("office")
        settings = {}
        if role and role["kind"] == "vm":
            settings = recipe._office_vm_options(backend, {"edition": edition} if edition else {})
        office[key] = {"backend": backend, "edition": edition, "label": label,
                       "kind": role["kind"] if role else None, "defaults": settings}

    return {
        "new_recipe": {"schema_version": 2, "manager": "standalone", "network": {}},
        "defaults": defaults,
        "database_versions": recipe.DEFAULT_DATABASE_VERSIONS,
        "tuning": [(key, label, recipe.TUNING_DEFAULTS[key]) for key, label in _TUNING_FIELDS],
        "office": office,
        "onlyoffice_defaults": recipe._onlyoffice_options({}),
        "harp_defaults": DEFAULT_VM_RESOURCES | {"image": HarpContainer().reference},
        "roles": {key: {"label": _ROLES[key], "kind": spec["kind"]}
                  for key, spec in recipe.select_components(
                      {"office": "none", "talk": True, "harp": True},
                  )["roles"].items()},
        "storage": {database: ["root", *(leaf for leaf, _, _ in nextcloud_storage.targets(database))]
                    for database in ("mariadb", "postgresql")},
        "office_storage": ["office-root", *office_jail.STORAGE],
        "apps": _APPS,
        "timezones": json.loads((RESOURCES / "timezones.json").read_text(encoding="utf-8"))["timezones"],
        "countries": json.loads((RESOURCES / "countries.json").read_text(encoding="utf-8"))["countries"],
        "plugins": sorted(plugins.load_catalog()["plugins"]),
        "max_recipe_bytes": recipe.MAX_RECIPE_BYTES,
    }


def check_draft(value):
    """Prevent reserialization in JavaScript from rounding recipe numbers."""
    if isinstance(value, dict):
        for item in value.values():
            check_draft(item)
    elif isinstance(value, list):
        for item in value:
            check_draft(item)
    elif type(value) is float or (type(value) is int and abs(value) >= 2**53):
        raise recipe.RecipeError("Use the JSON editor for numbers the guided editor cannot preserve.")
