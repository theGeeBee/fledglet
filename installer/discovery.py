"""Authoritative HTTPS metadata for Nextcloud releases and Client Push."""

from html.parser import HTMLParser
import json
import re
from urllib.parse import urlsplit
import urllib.error
import urllib.request


NEXTCLOUD_RELEASES = "https://download.nextcloud.com/server/releases/"
PUSH_RELEASES = "https://api.github.com/repos/nextcloud/notify_push/releases?per_page=100&page={}"
LIMIT = 16 * 1024 * 1024


class DiscoveryError(ValueError):
    """Availability could not be established; do not substitute a default."""


class _HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, url):
        if urlsplit(url).scheme != "https" or urlsplit(url).netloc != urlsplit(request.full_url).netloc:
            raise DiscoveryError("Release metadata redirected outside its authoritative HTTPS origin")
        return super().redirect_request(request, fp, code, message, headers, url)


def fetch_releases(url=NEXTCLOUD_RELEASES):
    if urlsplit(url).scheme != "https":
        raise DiscoveryError("Release metadata requires HTTPS")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _HTTPSOnly())
    try:
        with opener.open(url, timeout=30) as response:
            data = response.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise DiscoveryError("Release metadata exceeds its size limit")
        return data.decode("utf-8")
    except (OSError, UnicodeError, urllib.error.URLError) as error:
        raise DiscoveryError("Authoritative release metadata is unavailable; check HTTPS/DNS and retry (no fallback selected)") from error


def push_native_artifact(app_version, *, fetch=None):
    """Discover an official FreeBSD asset AFTER occ installs notify_push.

    Prefer the app's patch, otherwise the newest stable patch in its major.minor.
    A missing asset is established only by complete release metadata. HTTP errors,
    rate limits, truncated pagination and malformed digests never permit fallback.
    SHA256/size are GitHub HTTPS metadata, not publisher signatures/attestations.
    This function does not download bytes or change app selection.
    """
    from .client_push import ArtifactLock, validate_pair
    if not isinstance(app_version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", app_version):
        raise DiscoveryError("Observe a stable installed notify_push version before native discovery")
    fetch = fetch_releases if fetch is None else fetch
    line = app_version.rsplit(".", 1)[0]
    candidates, seen = [], set()
    for page in range(1, 11):
        # Deliberately outside parsing exception handling: availability failure is
        # not evidence of an absent release, and must not return older candidates.
        metadata = fetch(PUSH_RELEASES.format(page))
        try:
            releases = json.loads(metadata)
            if not isinstance(releases, list) or len(releases) > 100:
                raise ValueError
            for release in releases:
                if (not isinstance(release, dict) or type(release.get("draft")) is not bool
                        or type(release.get("prerelease")) is not bool):
                    raise ValueError
                tag = release.get("tag_name", "")
                if (release["draft"] or release["prerelease"] or not isinstance(tag, str)
                        or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag)):
                    continue
                version = tag[1:]
                if version.rsplit(".", 1)[0] != line:
                    continue
                if version in seen:
                    raise ValueError
                seen.add(version)
                assets = release.get("assets")
                if not isinstance(assets, list) or any(not isinstance(asset, dict) for asset in assets):
                    raise ValueError
                matches = [asset for asset in assets if asset.get("name") == "notify_push-x86_64-unknown-freebsd"]
                if not matches:
                    continue
                if len(matches) != 1:
                    raise ValueError
                asset = matches[0]
                digest = asset.get("digest", "")
                if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
                    raise ValueError
                lock = ArtifactLock(version, asset.get("browser_download_url"), digest[7:], asset.get("size"), "amd64")
                validate_pair(app_version, lock)
                candidates.append(lock)
        except (KeyError, TypeError, ValueError):
            raise DiscoveryError("Malformed official Client Push release/asset metadata; no fallback selected") from None
        if len(releases) < 100:
            if not candidates:
                raise DiscoveryError(f"No official stable FreeBSD amd64 Client Push asset matches installed app {app_version}; app unchanged")
            return max(candidates, key=lambda lock: (lock.version == app_version, tuple(map(int, lock.version.split(".")))))
    raise DiscoveryError("Client Push release pagination exceeded its bound; availability is indeterminate (no fallback selected)")


def nextcloud_versions(text):
    """Only explicit numeric, signed release archives, never latest/RC/beta links."""
    if not isinstance(text, str) or len(text.encode()) > LIMIT:
        raise DiscoveryError("Invalid or oversized Nextcloud release metadata")

    class Links(HTMLParser):
        def __init__(self):
            super().__init__()
            self.names = set()

        def handle_starttag(self, tag, attrs):
            if tag == "a":
                for key, value in attrs:
                    if key == "href" and value and re.fullmatch(r"nextcloud-[0-9]+\.[0-9]+\.[0-9]+\.tar\.bz2(?:\.asc)?", value):
                        self.names.add(value)

    parser = Links()
    parser.feed(text)
    versions = {name[len("nextcloud-"):-len(".tar.bz2")] for name in parser.names
                if name.endswith(".tar.bz2") and name + ".asc" in parser.names}
    if not versions:
        raise DiscoveryError("No explicit stable Nextcloud archives with detached signatures were advertised")
    return sorted(versions, key=lambda value: tuple(map(int, value.split("."))), reverse=True)
