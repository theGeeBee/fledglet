"""Application dataset defaults, independent of a native manager."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Dataset:
    name: str
    mountpoint: str
    jail: str = ""
    target: str = ""
    quota_gib: int = 0
    recordsize: str = "128K"
    executable: bool = False
    seed: bool = False
    compression: str = "lz4"
    atime: str = "off"

    @property
    def mount_flags(self):
        return "rw,nosuid" if self.executable else "rw,nosuid,noexec"

    @property
    def properties(self):
        result = {"mountpoint": self.mountpoint, "compression": self.compression, "atime": self.atime,
                  "dedup": "off", "sync": "standard", "primarycache": "all", "recordsize": self.recordsize,
                  "setuid": "on" if self.executable and not self.jail else "off",
                  "exec": "on" if self.executable else "off"}
        if self.quota_gib:
            result["quota"] = f"{self.quota_gib}G"
        return result


def jail_dataset(parent, mount_parent, default_name, leaf, storage, *, native_mount=False, **defaults):
    """Keep the host mount name independent where the native manager permits it."""
    name = storage.get("names", {}).get(leaf, default_name)
    options = defaults | storage.get("properties", {}).get(leaf, {})
    return Dataset(f"{parent}/{name}", f"{mount_parent}/{name if native_mount else default_name}",
                   quota_gib=storage.get("quota_gib", {}).get(leaf, 0), **options)
