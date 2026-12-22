"""Nextcloud's application volumes, independent of jail creation or mounts."""

from .zfs_layout import jail_dataset


def targets(database):
    postgres = database == "postgresql"
    return (
        ("nc-app", "/usr/local/www/nextcloud", False),
        ("nc-data", "/var/nc-data", False),
        ("nc-database", "/var/db/postgres/data" if postgres else "/var/db/mysql", False),
        ("nc-logs", "/var/log", True),
        ("nc-db-logs", "/var/log/postgresql" if postgres else "/var/log/mysql", False),
        ("nc-tmp", "/var/nc-tmp", False),
    )


def volumes(database, jail, parent, mount_parent, *, prefix="", storage=None, native_mount=False):
    return tuple(
        jail_dataset(parent, mount_parent, prefix + leaf, leaf, storage or {}, native_mount=native_mount,
                     jail=jail, target=target, executable=leaf == "nc-app",
                     recordsize="16K" if leaf == "nc-database" else "128K", seed=seed)
        for leaf, target, seed in targets(database)
    )
