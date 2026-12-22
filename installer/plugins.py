"""Download and install selected static add-ons from the reviewed ONLYOFFICE catalog."""

import argparse
from contextlib import closing
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import urllib.parse
import urllib.request
import zipfile


CATALOG = Path(__file__).resolve().parent.parent / "resources/plugins/onlyoffice.json"
# Offer this selection at review; the worker still requires an explicit list.
DEFAULT_SELECTION = "highlightcode,mendeley,ocr,photoeditor,speech,thesaurus,translator,youtube,zotero"
ROOT_UID = 0
ARCHIVE_LIMIT = 32 * 1024 * 1024
TREE_LIMIT = 128 * 1024 * 1024
ENTRY_LIMIT = 5000
CHUNK = 128 * 1024


class PluginError(ValueError):
    """A validation failure with a message safe to print."""


def _require(condition, message="Invalid plugin metadata"):
    if not condition:
        raise PluginError(message)


def _fields(value, names):
    _require(isinstance(value, dict) and set(value) == set(names.split()))


def _match(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _relative(value):
    _require(isinstance(value, str) and 0 < len(value) <= 1024)
    parts = value.split("/")
    _require(all(p and p not in (".", "..") and not p.endswith((".", " "))
                 and not any(ord(c) < 32 or ord(c) == 127 or c in '\\:<>"|?*' for c in p)
                 for p in parts), "Unsafe plugin path")
    return value


def _paths(paths):
    """Check aliases in both filenames and their implied directory components."""
    seen = {}
    files = set(paths)
    for path in files:
        parts = _relative(path).split("/")
        for index in range(1, len(parts) + 1):
            prefix = "/".join(parts[:index])
            folded = prefix.casefold()
            _require(folded not in seen or seen[folded] == prefix, "Plugin path collision")
            seen[folded] = prefix
            _require(index == len(parts) or prefix not in files, "Plugin path collision")


def _catalog(value):
    _fields(value, "source_commit plugins")
    _require(_match(value["source_commit"], r"[0-9a-f]{40}")
             and isinstance(value["plugins"], dict))
    guids = set()
    for slug, record in value["plugins"].items():
        _require(_match(slug, r"[a-z][a-z0-9_-]{0,63}"))
        _fields(record, "name guid version format artifacts tree")
        _require(isinstance(record["name"], str) and 0 < len(record["name"]) <= 256
                 # Upstream Photo Editor's GUID contains the non-hex group AL24.
                 and _match(record["guid"], r"asc\.\{[A-Za-z0-9]{8}(?:-[A-Za-z0-9]{4}){3}-[A-Za-z0-9]{12}\}")
                 and _match(record["version"], r"[0-9]+(?:\.[0-9]+){0,3}")
                 and record["format"] in ("zip", "files"))
        _require(record["guid"].casefold() not in guids, "Duplicate plugin GUID")
        guids.add(record["guid"].casefold())
        tree = record["tree"]
        _require(isinstance(tree, dict) and 0 < len(tree) <= ENTRY_LIMIT and "config.json" in tree)
        _paths(tree)
        _require(all(_match(digest, r"[0-9a-f]{64}") for digest in tree.values()))
        artifacts = record["artifacts"]
        _require(isinstance(artifacts, list) and 0 < len(artifacts) <= ENTRY_LIMIT)
        paths = []
        for artifact in artifacts:
            _fields(artifact, "path url sha256 size")
            path = _relative(artifact["path"])
            paths.append(path)
            prefix = ("https://raw.githubusercontent.com/ONLYOFFICE/onlyoffice.github.io/"
                      f"{value['source_commit']}/sdkjs-plugins/content/{slug}/")
            url = artifact["url"]
            _require(isinstance(url, str) and url.startswith(prefix), "Unpinned plugin URL")
            suffix = url[len(prefix):]
            decoded = urllib.parse.unquote(suffix, errors="strict")
            _relative(decoded)
            _require(suffix in (urllib.parse.quote(decoded, safe="/"),
                                urllib.parse.quote(decoded, safe="/@")), "Unpinned plugin URL")
            if record["format"] == "files":
                _require(decoded == path, "Plugin URL does not identify the intended file")
            _require(_match(artifact["sha256"], r"[0-9a-f]{64}")
                     and type(artifact["size"]) is int and 0 <= artifact["size"] <= ARCHIVE_LIMIT)
        _require(len(set(paths)) == len(paths), "Duplicate plugin artifact")
        _paths(paths)
        if record["format"] == "zip":
            _require(paths == ["plugin.zip"])
        else:
            _require({a["path"]: a["sha256"] for a in artifacts} == tree
                     and sum(a["size"] for a in artifacts) <= TREE_LIMIT)
    return value


def _json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            _require(key not in result, "Duplicate JSON key")
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs)


def load_catalog(path=CATALOG):
    """Load reviewed public policy without probes or writes."""
    with open(path, "rb") as stream:
        data = stream.read(TREE_LIMIT + 1)
    _require(len(data) <= TREE_LIMIT)
    return _catalog(_json(data))


def select(selection_str, catalog=None):
    """Resolve explicit comma-separated slugs against the reviewed catalog."""
    catalog = _catalog(catalog) if catalog is not None else load_catalog()
    _require(isinstance(selection_str, str), "Invalid plugin selection")
    selection = selection_str.split(",") if selection_str else []
    _require(len(selection) == len(set(selection))
             and all(slug in catalog["plugins"] for slug in selection), "Invalid plugin selection")
    return {slug: catalog["plugins"][slug] for slug in selection}


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _ancestors(path):
    _require(".." not in Path(path).parts, "Unsafe plugin directory")
    path = Path(os.path.abspath(path))
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        sticky = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, ROOT_UID)
                 and (not info.st_mode & 0o022 or sticky), "Unsafe plugin directory")
    return path


def _exists(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _cache_directory(path, create=False):
    path = Path(path)
    _require(".." not in path.parts, "Unsafe plugin directory")
    if create and not _exists(path):
        if not _exists(path.parent):
            _cache_directory(path.parent, create=True)
        _ancestors(path.parent)
        path.mkdir(mode=0o700, exist_ok=True)
    _ancestors(path)
    info = path.lstat()
    _require(info.st_uid == ROOT_UID and stat.S_IMODE(info.st_mode) == 0o700,
             "The plugin cache must be a private root-owned directory")
    return path


def _read(path, limit):
    _ancestors(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == ROOT_UID
                 and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= limit,
                 "Unsafe plugin file")
        data = stream.read(limit + 1)
    _require(len(data) <= limit, "Plugin file too large")
    return data


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PluginError("Plugin download redirect refused")


def default_fetch(url):
    return urllib.request.build_opener(_NoRedirect()).open(url, timeout=30)


def _download(artifact, fetch):
    try:
        with closing(fetch(artifact["url"])) as stream:
            _require(not hasattr(stream, "geturl") or stream.geturl() == artifact["url"])
            digest, size = hashlib.sha256(), 0
            while True:
                chunk = stream.read(min(CHUNK, artifact["size"] - size + 1))
                if not chunk:
                    break
                size += len(chunk)
                _require(size <= artifact["size"])
                digest.update(chunk)
                yield chunk
            _require(size == artifact["size"] and digest.hexdigest() == artifact["sha256"])
    except Exception:
        raise PluginError("Plugin download failed integrity or transport checks") from None


def _artifact(path, artifact):
    data = _read(path, limit=ARCHIVE_LIMIT)
    _require(len(data) == artifact["size"] and _hash(data) == artifact["sha256"],
             "A staged plugin artifact differs from its reviewed bytes")
    return data


def prepare(selection, cache, fetch=default_fetch, *, catalog=None):
    """Download only the selected artifacts into a caller-provided private directory."""
    records = select(selection, catalog)
    if not records:
        return
    _require(os.geteuid() == ROOT_UID, "Plugin preparation requires root")
    cache = _cache_directory(cache, create=True)
    for slug, record in records.items():
        for artifact in record["artifacts"]:
            path = cache / slug / artifact["path"]
            _cache_directory(path.parent, create=True)
            if _exists(path):
                _artifact(path, artifact)
                continue
            with tempfile.NamedTemporaryFile(dir=path.parent) as temp:
                for chunk in _download(artifact, fetch):
                    temp.write(chunk)
                temp.flush()
                os.link(temp.name, path)


def _version(value):
    _require(_match(value, r"[0-9]+(?:\.[0-9]+)*"),
             "Cannot compare the plugin's Docs version requirements")
    parts = [int(part) for part in value.split(".")]
    while parts and not parts[-1]:
        parts.pop()
    return parts


def check_manifest(data, record, docs_version=None):
    """Validate reviewed identity and passive startup; compare declared bounds if installed."""
    manifest = _json(data)
    _require(isinstance(manifest, dict) and manifest.get("guid") == record["guid"]
             and manifest.get("version") == record["version"], "Plugin manifest identity mismatch")
    for key in ("minVersion", "maxVersion"):
        if key in manifest:
            limit = _version(manifest[key])
            if docs_version is not None:
                installed = _version(docs_version)
                compatible = installed >= limit if key == "minVersion" else installed <= limit
                _require(compatible, "Plugin does not support the installed Docs version")

    def passive(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key in ("isSystem", "isSystemPlugin", "autoStart", "autostart"):
                    _require(child is False, "Automatic system plugins are not permitted")
                passive(child)
        elif isinstance(value, list):
            for child in value:
                passive(child)
    passive(manifest)


def archive_files(data):
    """Read a bounded plugin ZIP without extracting paths or applying ZIP metadata."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        _require(len(entries) <= ENTRY_LIMIT
                 and sum(i.file_size for i in entries) <= TREE_LIMIT, "Plugin archive exceeds limits")
        regular, directories = {}, set()
        for entry in entries:
            is_dir = entry.is_dir()
            name = _relative(entry.filename[:-1] if is_dir else entry.filename)
            _require(entry.orig_filename == entry.filename and not entry.flag_bits & 1
                     and entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                     "Unsupported plugin archive entry")
            kind = stat.S_IFMT(entry.external_attr >> 16)
            _require(kind in (0, stat.S_IFDIR if is_dir else stat.S_IFREG),
                     "Non-regular plugin archive entry")
            _require(name not in regular and name not in directories, "Duplicate plugin archive path")
            if is_dir:
                _require(entry.file_size == 0, "Invalid plugin archive directory")
                directories.add(name)
            else:
                regular[name] = entry

        _paths(regular)
        implied = {name[:index] for name in regular for index, c in enumerate(name) if c == "/"}
        _require(directories <= implied, "Unexpected plugin archive directory")
        prefix = ""
        if "config.json" not in regular:
            roots = {name.split("/")[0] for name in regular}
            _require(len(roots) == 1, "Missing plugin root manifest")
            prefix = next(iter(roots)) + "/"
        _require(prefix + "config.json" in regular, "Missing plugin root manifest")
        return {name[len(prefix):]: archive.read(entry) for name, entry in regular.items()}


def _payload(record, cache, docs_version):
    if record["format"] == "files":
        files = {a["path"]: _artifact(cache / a["path"], a) for a in record["artifacts"]}
    else:
        files = archive_files(_artifact(cache / "plugin.zip", record["artifacts"][0]))
    _require({path: _hash(data) for path, data in files.items()} == record["tree"],
             "Plugin payload differs from reviewed tree")
    check_manifest(files["config.json"], record, docs_version)
    return files


def _install_tree(destination, files):
    # Reserve the exact path exclusively; rename can replace an existing empty
    # directory on FreeBSD. Make it readable to the service only when complete.
    destination.mkdir(mode=0o700)
    try:
        for name, data in files.items():
            path = destination / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
            path.chmod(0o644)
        for path in destination.rglob("*"):
            if path.is_dir():
                path.chmod(0o755)
        destination.chmod(0o755)
    except BaseException:
        shutil.rmtree(destination)
        raise


def install(selection, cache, plugin_root, docs_version, *, catalog=None):
    """Install verified selected payloads into a root-controlled native plugin directory."""
    records = select(selection, catalog)
    if not records:
        return
    _require(os.geteuid() == ROOT_UID, "Plugin installation requires root")
    _version(docs_version)
    cache = _cache_directory(cache)
    root = _ancestors(plugin_root)
    _require(not root.lstat().st_mode & 0o022, "The native plugin directory must be protected from other writers")
    for slug in records:
        _require(not _exists(root / slug), f"Plugin path already exists: {slug}")
    # Check every selected payload before writing any live plugin files.
    payloads = {slug: _payload(record, cache / slug, docs_version) for slug, record in records.items()}
    for slug, files in payloads.items():
        try:
            _install_tree(root / slug, files)
        except FileExistsError:
            raise PluginError(f"Plugin path already exists: {slug}") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("selection-file", "cache", "root"):
        parser.add_argument("--" + option, required=True, type=Path)
    parser.add_argument("--docs-version", required=True, help="Observed upstream Docs version")
    args = parser.parse_args(argv)
    try:
        selection, newline, extra = _read(args.selection_file, limit=4096).decode("ascii").partition("\n")
        _require(newline and not extra, "Supply one LF-terminated plugin selection line")
        install(selection, args.cache, args.root, args.docs_version)
    except PluginError as error:
        parser.exit(1, f"ONLYOFFICE plugins: {error}\n")
    except Exception:
        parser.exit(1, "ONLYOFFICE plugins: cannot read the selection or artifacts, or write the native plugin directory.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
