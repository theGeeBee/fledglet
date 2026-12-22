"""Verify an official Alpine image in the native Sylve Downloader library."""

import time
from uuid import UUID

from ..alpine_guest import validate_guest_image, verify_image
from . import client
from .client import SylveError


_DOWNLOAD_SECONDS = 600
_VERIFY_SECONDS = 120
_POLL_SECONDS = 2


def _downloads(binary, *, timeout=30):
    rows = client.command(binary, "downloads", "list", timeout=timeout)
    if not isinstance(rows, list):
        raise SylveError("Sylve Downloader inventory is not a list.")
    by_id = {}
    for row in rows:
        identifier = row.get("id") if isinstance(row, dict) else None
        if (type(identifier) is not int or identifier <= 0 or identifier in by_id
                or not isinstance(row.get("url"), str)):
            raise SylveError("Sylve Downloader inventory contains an invalid or repeated identity.")
        by_id[identifier] = row
    return by_id


def _for_source(rows, url):
    matches = [row for row in rows.values() if row["url"] == url]
    if len(matches) > 1:
        raise SylveError("The selected source has multiple Sylve Downloader records; inspect in Sylve.")
    return matches[0] if matches else None


def _check_source(row, pool):
    if (row.get("storagePool") != pool or row.get("type") != "http"
            or row.get("uType") != "cloud-init" or row.get("ignoreTLS") is not False
            or row.get("automaticExtraction") is not False or row.get("automaticRawConversion") is not False
            or row.get("extractedPath") not in ("", None)):
        raise SylveError("The selected source's Sylve Downloader record does not match the requested "
                         "pool, cloud-init type or unmodified TLS download; inspect in Sylve.")


def _check_file(path, size, sha512):
    if (not isinstance(path, str) or not path.startswith("/") or path != path.strip()
            or any(part in ("", ".", "..") for part in path.split("/")[1:])):
        raise SylveError("Sylve Downloader did not report a canonical absolute file path.")
    if type(size) is not int or size <= 0:
        raise SylveError("Sylve Downloader did not report a positive completed size.")
    try:
        verify_image(path, sha512, size=size, timeout=_VERIFY_SECONDS)
    except ValueError as error:
        raise SylveError(str(error)) from None
    except OSError:
        raise SylveError("Cannot verify the Sylve Downloader file.") from None


def _completed(rows, row, image):
    if row.get("status") != "done" or row.get("error") not in ("", None):
        raise SylveError(f"Sylve download {row['id']} is not successfully complete; inspect in Sylve.")
    uuid = row.get("uuid")
    try:
        parsed = UUID(uuid)
        canonical = parsed.int != 0 and str(parsed) == uuid
    except (AttributeError, TypeError, ValueError):
        canonical = False
    if not canonical or any(other.get("uuid") == uuid for other in rows.values() if other is not row):
        raise SylveError("Sylve Downloader did not report a unique canonical completed UUID.")
    path, size = row.get("path"), row.get("size")
    _check_file(path, size, image["sha512"])
    return {"id": row["id"], "uuid": uuid, "pool": row["storagePool"], "url": image["url"],
            "path": path, "size": size, "sha512": image["sha512"]}


def ensure_download(binary, pool, image, *, record) -> dict:
    """Return checked Downloader media for import and report its native identity.

    After ambiguous submission or readback, stop; do not submit a replacement
    or take over an incomplete download.
    """
    image = validate_guest_image(image)
    if not isinstance(pool, str) or not pool.strip() or pool != pool.strip():
        raise SylveError("Select an explicit Sylve Downloader storage pool.")
    url = image["url"]
    rows = _downloads(binary)
    row = _for_source(rows, url)
    if row is not None:
        # Native Downloader reserves the source globally, including failed
        # rows and rows in another pool. Neither replace nor requeue them.
        _check_source(row, pool)
    else:
        accepted = client.command(binary, "downloads", "start", "--url", url,
                                  "--pool", pool, "--type", "cloud-init")
        identifier = accepted.get("id") if isinstance(accepted, dict) else None
        if (type(identifier) is not int or identifier <= 0 or identifier in rows
                or accepted.get("started") is not True):
            raise SylveError("Sylve did not confirm a new Downloader ID; inspect before retrying.")
        record("download-started", {"id": identifier, "pool": pool, "url": url, "sha512": image["sha512"]})
        deadline = time.monotonic() + _DOWNLOAD_SECONDS
        while (remaining := deadline - time.monotonic()) > 0:
            rows = _downloads(binary, timeout=min(remaining, 30))
            row = _for_source(rows, url)
            if row is None or row["id"] != identifier:
                raise SylveError(f"Sylve download {identifier} no longer matches the accepted source.")
            _check_source(row, pool)
            if row.get("status") not in ("pending", "processing"):
                break
            time.sleep(min(max(deadline - time.monotonic(), 0), _POLL_SECONDS))
        else:
            raise SylveError(f"Sylve download {identifier} did not finish in time; inspect in Sylve.")

    identity = _completed(rows, row, image)
    record("download-identity", dict(identity))
    return identity
