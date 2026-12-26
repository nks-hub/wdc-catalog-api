"""Upstream URL auto-generators.

Each generator fetches the canonical release listing for one upstream
source and produces a list of `AppDoc` releases ready to import into the
catalog DB. No JSON editing required — click "Auto-generate" in the
admin UI for an app and the service calls the right generator to pull
the latest versions + platform downloads directly from the vendor.

Sources
-------
php           → https://windows.php.net/downloads/releases/   (HTML listing)
apache        → nks-hub/webdev-console-binaries releases      (mirrored builds)
mysql         → nks-hub/webdev-console-binaries releases      (mirrored builds)
postgresql    → nks-hub/webdev-console-binaries releases      (WDC builds)
mariadb       → downloads.mariadb.org REST API + archive.mariadb.org
redis         → github.com/redis-windows/redis-windows        (GitHub releases API)
mailpit       → github.com/axllent/mailpit                    (GitHub releases API)
caddy         → github.com/caddyserver/caddy                  (GitHub releases API)
nginx         → https://nginx.org/en/download.html            (HTML listing)
cloudflared   → github.com/cloudflare/cloudflared             (GitHub releases API)

Generators raise when their upstream does not answer. ``scrape`` turns that
into an error message, so a broken upstream shows up in the admin UI and in
the scheduler history instead of looking like "nothing new".
"""

from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Iterable

import httpx

log = logging.getLogger(__name__)

HTTP_TIMEOUT = httpx.Timeout(20.0, connect=10.0)
DEFAULT_UA = (
    "NKS-WebDevConsole-Catalog/0.1 (+https://github.com/nks-hub/webdev-console)"
)


@dataclass
class GenDownload:
    url: str
    os: str = "windows"
    arch: str = "x64"
    archive_type: str = "zip"
    source: str = "auto"
    headers: dict[str, str] | None = None
    size_bytes: int | None = None
    sha256: str | None = None


@dataclass
class GenRelease:
    version: str
    major_minor: str = ""
    channel: str | None = None  # None: the source does not say, stored as stable
    released_at: str | None = None
    downloads: list[GenDownload] = field(default_factory=list)


# Channel of versions the vendor calls preview, alpha, beta or RC. The public
# catalog never lists it.
PRERELEASE = "prerelease"
OWN_BUILDS_REPO = "nks-hub/webdev-console-binaries"

Triple = tuple[str, str, str]  # os, arch, archive_type

_PRERELEASE_RE = re.compile(
    r"(?i)(?<=\d)[-_.]?(?:alpha|beta|rc|nightly)(?:[-_.]?\d+)*$"
)
_CHECKSUM_RE = re.compile(r"(?m)^([0-9a-fA-F]{64})[ \t]+\*?(?:\./)?(\S+)\s*$")


def is_prerelease_version(version: str) -> bool:
    """True for alpha, beta and release-candidate versions such as ``2.11.0-RC1``."""
    return bool(_PRERELEASE_RE.search(version))


def _get(url: str) -> httpx.Response:
    """GET that follows redirects: php.net and MariaDB both answer with a 302."""
    r = httpx.get(
        url,
        timeout=HTTP_TIMEOUT,
        headers={"User-Agent": DEFAULT_UA},
        follow_redirects=True,
    )
    r.raise_for_status()
    return r


def _checksums(url: str) -> dict[str, str]:
    """Map file name to sha256 from a published checksum file.

    A missing file gives ``{}``: the release is still offered, only without
    a hash for the client to verify.
    """
    try:
        text = _get(url).text
    except httpx.HTTPError as exc:
        log.warning("checksum file %s not available: %s", url, exc)
        return {}
    return {name: digest.lower() for digest, name in _CHECKSUM_RE.findall(text)}


# ── GitHub ──────────────────────────────────────────────────────────────


def _github_json(path: str) -> list[dict]:
    """GET against api.github.com. Raises on a non-2xx answer."""
    r = httpx.get(
        f"https://api.github.com{path}",
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": DEFAULT_UA,
            "X-GitHub-Api-Version": "2022-11-28",
        },
        timeout=HTTP_TIMEOUT,
        follow_redirects=True,
    )
    r.raise_for_status()
    return r.json()


def _github_releases(repo: str, limit: int = 10) -> list[dict]:
    """Fetch the last `limit` stable releases from a public GitHub repo.

    Releases flagged as draft or pre-release on GitHub, and tags that name an
    alpha, beta or RC, are dropped. GitHub's page is requested larger than
    `limit` so dropped pre-releases do not shrink the result below it.
    """
    releases = _github_json(f"/repos/{repo}/releases?per_page={min(limit * 3, 100)}")
    stable = [
        rel
        for rel in releases
        if not (
            rel.get("prerelease")
            or rel.get("draft")
            or is_prerelease_version(rel.get("tag_name") or "")
        )
    ]
    return stable[:limit]


def asset_sha256(asset: dict) -> str | None:
    """sha256 GitHub computed for a release asset, None for old uploads."""
    digest = asset.get("digest") or ""
    if not digest.startswith("sha256:"):
        return None
    return digest.removeprefix("sha256:").lower()


def _asset_download(asset: dict, triple: Triple, source: str) -> GenDownload:
    os_, arch, archive_type = triple
    return GenDownload(
        url=asset["browser_download_url"],
        os=os_,
        arch=arch,
        archive_type=archive_type,
        source=source,
        size_bytes=asset.get("size"),
        sha256=asset_sha256(asset),
    )


def _from_github(
    repo: str, limit: int, platforms: dict[str, Triple], source: str = "github"
) -> list[GenRelease]:
    """Releases of ``repo``, taking the first asset that matches each pattern."""
    releases: list[GenRelease] = []
    for rel in _github_releases(repo, limit=limit):
        version = (rel.get("tag_name") or "").removeprefix("v")
        downloads = []
        for pattern, triple in platforms.items():
            for asset in rel.get("assets") or []:
                if asset.get("browser_download_url") and re.search(
                    pattern, asset.get("name") or ""
                ):
                    downloads.append(_asset_download(asset, triple, source))
                    break
        if version and downloads:
            releases.append(
                GenRelease(
                    version=version,
                    major_minor=_major_minor(version),
                    released_at=(rel.get("published_at") or "")[:10] or None,
                    downloads=downloads,
                )
            )
    return releases


# Platform triple parser for `<app>-<version>-<os>-<arch>.<ext>` asset names
# in the binaries repo. Recognises every (os, arch) pair our build
# workflows produce plus the archive formats consumed by the daemon's
# BinaryDownloader. Unknown patterns → None so we silently skip anything
# non-canonical (source zips, checksums, sig files).
_BINARIES_ASSET_PATTERN = re.compile(
    r"^[a-z]+-(?P<version>[^-]+)-(?P<os>windows|linux|macos)-(?P<arch>x64|x86|arm64|arm)\.(?P<ext>zip|tar\.gz|tar\.xz|msi|bin|exe)$"
)


def _extract_triple_from_asset_name(name: str) -> tuple[str, str, str] | None:
    m = _BINARIES_ASSET_PATTERN.match(name)
    if not m:
        return None
    return m.group("os"), m.group("arch"), m.group("ext")


def own_build_releases() -> list[dict]:
    """Every release of our binaries repo, all pages."""
    releases: list[dict] = []
    page = 1
    while True:
        data = _github_json(
            f"/repos/{OWN_BUILDS_REPO}/releases?per_page=100&page={page}"
        )
        releases.extend(data)
        if len(data) < 100:
            return releases
        page += 1


def _generate_from_binaries_repo(
    app: str, limit: int = 100, own_builds: list[dict] | None = None
) -> list[GenRelease]:
    """Our own builds of ``app``, tagged ``binaries-<app>-<version>``.

    Added on top of the vendor's releases, which miss platforms and versions
    only we build. Pass ``own_builds`` to reuse one listing for several apps.
    """
    if own_builds is None:
        own_builds = own_build_releases()
    tag_prefix = f"binaries-{app}-"
    releases: list[GenRelease] = []
    for rel in own_builds:
        tag = rel.get("tag_name") or ""
        if not tag.startswith(tag_prefix):
            continue
        version = tag.removeprefix(tag_prefix)
        downloads = [
            _asset_download(asset, triple, OWN_BUILDS_REPO)
            for asset in rel.get("assets") or []
            if (triple := _extract_triple_from_asset_name(asset.get("name") or ""))
        ]
        if downloads:
            releases.append(
                GenRelease(
                    version=version,
                    major_minor=_major_minor(version),
                    downloads=downloads,
                )
            )
    return releases[:limit]


def _major_minor(version: str) -> str:
    parts = version.split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else version


def _version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in version.split("."))


def generate_cloudflared(limit: int = 5) -> list[GenRelease]:
    return _from_github(
        "cloudflare/cloudflared",
        limit,
        {
            r"-windows-amd64\.exe$": ("windows", "x64", "exe"),
            r"-windows-386\.exe$": ("windows", "x86", "exe"),
            r"-linux-amd64$": ("linux", "x64", "bin"),
            r"-linux-arm64$": ("linux", "arm64", "bin"),
            r"-darwin-amd64\.tgz$": ("macos", "x64", "tgz"),
            r"-darwin-arm64\.tgz$": ("macos", "arm64", "tgz"),
        },
    )


def generate_mailpit(limit: int = 5) -> list[GenRelease]:
    return _from_github(
        "axllent/mailpit",
        limit,
        {
            r"-windows-amd64\.zip$": ("windows", "x64", "zip"),
            r"-linux-amd64\.tar\.gz$": ("linux", "x64", "tar.gz"),
            r"-darwin-arm64\.tar\.gz$": ("macos", "arm64", "tar.gz"),
        },
    )


def generate_caddy(limit: int = 5) -> list[GenRelease]:
    return _from_github(
        "caddyserver/caddy",
        limit,
        {
            r"_windows_amd64\.zip$": ("windows", "x64", "zip"),
            r"_linux_amd64\.tar\.gz$": ("linux", "x64", "tar.gz"),
            r"_mac_arm64\.tar\.gz$": ("macos", "arm64", "tar.gz"),
        },
    )


def generate_redis(limit: int = 5) -> list[GenRelease]:
    return _from_github(
        "redis-windows/redis-windows",
        limit,
        {r"Windows.*\.zip$": ("windows", "x64", "zip")},
        source="github/redis-windows",
    )


def generate_mkcert(limit: int = 5) -> list[GenRelease]:
    """mkcert ships bare binaries, hence the ``bin`` archive type."""
    return _from_github(
        "FiloSottile/mkcert",
        limit,
        {
            r"-linux-amd64$": ("linux", "x64", "bin"),
            r"-linux-arm64$": ("linux", "arm64", "bin"),
            r"-darwin-amd64$": ("macos", "x64", "bin"),
            r"-darwin-arm64$": ("macos", "arm64", "bin"),
            r"-windows-amd64\.exe$": ("windows", "x64", "exe"),
            r"-windows-arm64\.exe$": ("windows", "arm64", "exe"),
        },
    )


# ── PHP (windows.php.net) ───────────────────────────────────────────────
#
# php.net keeps only the *latest* patch of each minor branch in
# /downloads/releases/. Older patches roll into /downloads/releases/archives/.
# We scrape both and prefer the releases/ URL when both list the same
# version, so the catalog never points at an URL that's been archived
# upstream (the cause of the 2026-05-06 PHP 8.5.5 dead-link incident:
# 8.5.6 shipped, 8.5.5 moved to archives, our entry's releases/ URL
# 404'd — heal_dead_urls + this archives walk together fix it).

_PHP_RELEASES = "https://windows.php.net/downloads/releases/"
_PHP_ARCHIVES = "https://windows.php.net/downloads/releases/archives/"
_PHP_FILE_RE = re.compile(r'href="(php-(\d+\.\d+\.\d+)-nts-Win32-vs\d+-x64\.zip)"')


def generate_php(limit: int = 10) -> list[GenRelease]:
    """The current patch of every branch, topped up to ``limit`` from archives.

    The current patches ignore ``limit``: they carry the security fixes of the
    older branches, which would otherwise lose their slot to archived patches
    of the newest branch.
    """
    # Only releases/ has a checksum file; archives/ answers 404.
    checksums = _checksums(f"{_PHP_RELEASES}sha256sum.txt")

    def scrape_dir(list_url: str) -> dict[str, GenRelease]:
        return {
            version: GenRelease(
                version=version,
                major_minor=_major_minor(version),
                downloads=[
                    GenDownload(
                        list_url + filename,
                        "windows",
                        "x64",
                        "zip",
                        "php.net",
                        sha256=checksums.get(filename),
                    )
                ],
            )
            for filename, version in _PHP_FILE_RE.findall(_get(list_url).text)
        }

    def newest_first(releases: Iterable[GenRelease]) -> list[GenRelease]:
        return sorted(releases, key=lambda r: _version_tuple(r.version), reverse=True)

    current = scrape_dir(_PHP_RELEASES)
    archived = scrape_dir(_PHP_ARCHIVES)
    older = newest_first(r for v, r in archived.items() if v not in current)
    room = max(0, limit - len(current))
    return newest_first([*current.values(), *older[:room]])


# ── Apache ─────────────────────────────────────────────────────────────
#
# ApacheLounge keeps only the current build per Visual Studio toolset and
# answers 200 + an HTML "not found" page for builds that rotated off disk,
# so its URLs never go into the catalog. Windows builds are mirrored (and
# validated) into nks-hub/webdev-console-binaries.


def generate_apache(limit: int = 5) -> list[GenRelease]:
    return _generate_from_binaries_repo("apache", limit=limit)


# ── MariaDB ────────────────────────────────────────────────────────────
#
# The archive lists previews and release candidates next to stable versions
# without telling them apart ("13.2.1" is an RC), so what is stable and which
# builds exist comes from the REST API. Downloads point at the archive, which
# keeps every version.

_MARIADB_API = "https://downloads.mariadb.org/rest-api/mariadb/"
_MARIADB_ARCHIVE = "https://archive.mariadb.org/"
_MARIADB_SERIES_RE = re.compile(r'href="mariadb-(\d+\.\d+)\.\d+/"')
_MARIADB_UNSTABLE_RE = re.compile(r"(?i)\b(?:preview|alpha|beta|gamma|rc)\b")
_MARIADB_OLDEST_CHECKED = (11, 0)


def generate_mariadb(limit: int = 5) -> list[GenRelease]:
    """The newest ``limit`` stable versions of every supported series.

    Unstable versions are returned without downloads on the ``PRERELEASE``
    channel, also for series that are no longer supported, so that versions
    stored earlier as stable get withdrawn.
    """
    supported = {
        major["release_id"]: major["release_status"] == "Stable"
        for major in _get(_MARIADB_API).json()["major_releases"]
    }
    archived = {
        series
        for series in _MARIADB_SERIES_RE.findall(_get(_MARIADB_ARCHIVE).text)
        if _version_tuple(series) >= _MARIADB_OLDEST_CHECKED
    }

    def fetch(series: str) -> dict[str, dict]:
        try:
            return _get(f"{_MARIADB_API}{series}/").json()["releases"]
        except httpx.HTTPError as exc:
            log.warning("MariaDB series %s not available: %s", series, exc)
            return {}

    all_series = sorted(supported.keys() | archived, key=_version_tuple, reverse=True)
    with ThreadPoolExecutor(max_workers=6) as pool:
        listings = list(pool.map(fetch, all_series))

    releases: list[GenRelease] = []
    for series, listing in zip(all_series, listings):
        stable = 0
        # Feature builds have names such as "11.4.0 Vector".
        plain = [v for v in listing if re.fullmatch(r"\d+\.\d+\.\d+", v)]
        for version in sorted(plain, key=_version_tuple, reverse=True):
            info = listing[version]
            release = GenRelease(
                version=version,
                major_minor=series,
                channel="stable",
                released_at=info.get("date_of_release"),
            )
            if not supported.get(series, True) or _MARIADB_UNSTABLE_RE.search(
                info["release_name"]
            ):
                release.channel = PRERELEASE
                releases.append(release)
                continue
            filename = f"mariadb-{version}-winx64.zip"
            build = next((f for f in info["files"] if f["file_name"] == filename), None)
            if series not in supported or stable >= limit or build is None:
                continue
            stable += 1
            release.downloads.append(
                GenDownload(
                    f"{_MARIADB_ARCHIVE}mariadb-{version}/winx64-packages/{filename}",
                    "windows",
                    "x64",
                    "zip",
                    "mariadb.org",
                    sha256=build["checksum"]["sha256sum"],
                )
            )
            releases.append(release)
    return releases


# ── Nginx (nginx.org) ──────────────────────────────────────────────────

# nginx.org links the zips as href="/download/nginx-X.Y.Z.zip".
_NGINX_PATTERN = re.compile(r'href="(?:/download/)?(nginx-(\d+\.\d+\.\d+)\.zip)"')


def generate_nginx(limit: int = 5) -> list[GenRelease]:
    """nginx.org signs its zips but publishes no checksums, so none are set."""
    page = _get("https://nginx.org/en/download.html").text
    files = {version: filename for filename, version in _NGINX_PATTERN.findall(page)}
    return [
        GenRelease(
            version=version,
            major_minor=_major_minor(version),
            downloads=[
                GenDownload(
                    f"https://nginx.org/download/{filename}",
                    "windows",
                    "x64",
                    "zip",
                    "nginx.org",
                )
            ],
        )
        for version, filename in list(files.items())[:limit]
    ]


# ── MySQL Community Server ─────────────────────────────────────────────
#
# dev.mysql.com answers 403 to anything but a browser, so the catalog only
# lists builds mirrored (and validated) into nks-hub/webdev-console-binaries.


def generate_mysql(limit: int = 5) -> list[GenRelease]:
    return _generate_from_binaries_repo("mysql", limit=limit)


def generate_postgresql(limit: int = 5) -> list[GenRelease]:
    """Return PostgreSQL releases published by webdev-console-binaries.

    PostgreSQL needs normalized archive roots for the daemon's binary
    resolver, so the catalog intentionally uses WDC-built release assets
    instead of pointing clients at upstream source archives or nested
    EnterpriseDB ZIPs directly.
    """
    return _generate_from_binaries_repo("postgresql", limit=limit)


# ── Node.js (nodejs.org) ──────────────────────────────────────────────

_NODE_DIST = "https://nodejs.org/dist"
# "files" entry in index.json -> file name suffix and platform
_NODE_BUILDS: dict[str, tuple[str, Triple]] = {
    "win-x64-zip": ("win-x64.zip", ("windows", "x64", "zip")),
    "linux-x64": ("linux-x64.tar.xz", ("linux", "x64", "tar.xz")),
    "osx-arm64-tar": ("darwin-arm64.tar.gz", ("macos", "arm64", "tar.gz")),
    "osx-x64-tar": ("darwin-x64.tar.gz", ("macos", "x64", "tar.gz")),
}


def generate_node(limit: int = 5) -> list[GenRelease]:
    releases: list[GenRelease] = []
    for entry in _get(f"{_NODE_DIST}/index.json").json():  # newest first
        if len(releases) >= limit:
            break
        tag = entry.get("version", "")
        builds = [b for f, b in _NODE_BUILDS.items() if f in entry.get("files", [])]
        if not tag.startswith("v") or is_prerelease_version(tag) or not builds:
            continue
        checksums = _checksums(f"{_NODE_DIST}/{tag}/SHASUMS256.txt")
        downloads = []
        for suffix, (os_, arch, archive_type) in builds:
            filename = f"node-{tag}-{suffix}"
            downloads.append(
                GenDownload(
                    f"{_NODE_DIST}/{tag}/{filename}",
                    os_,
                    arch,
                    archive_type,
                    "nodejs.org",
                    sha256=checksums.get(filename),
                )
            )
        version = tag.removeprefix("v")
        releases.append(
            GenRelease(
                version=version,
                major_minor=_major_minor(version),
                channel="lts" if entry.get("lts") else "stable",
                released_at=entry.get("date"),
                downloads=downloads,
            )
        )
    return releases


# ── composer (getcomposer.org / GitHub) ────────────────────────────────


def generate_composer(limit: int = 5) -> list[GenRelease]:
    """One composer.phar runs everywhere, so it is listed once per OS."""
    releases: list[GenRelease] = []
    for rel in _github_releases("composer/composer", limit=limit):
        version = rel["tag_name"].removeprefix("v")
        url = f"https://getcomposer.org/download/{version}/composer.phar"
        sha256 = _checksums(f"{url}.sha256sum").get("composer.phar")
        releases.append(
            GenRelease(
                version=version,
                major_minor=_major_minor(version),
                channel="stable",
                released_at=(rel.get("published_at") or "")[:10] or None,
                downloads=[
                    GenDownload(
                        url, os_, "x64", "phar", "getcomposer.org", sha256=sha256
                    )
                    for os_ in ("windows", "linux", "macos")
                ],
            )
        )
    return releases


# ── Registry ────────────────────────────────────────────────────────────

GENERATORS = {
    "cloudflared": generate_cloudflared,
    "mailpit": generate_mailpit,
    "caddy": generate_caddy,
    "redis": generate_redis,
    "php": generate_php,
    "apache": generate_apache,
    "nginx": generate_nginx,
    "mariadb": generate_mariadb,
    "mysql": generate_mysql,
    "postgresql": generate_postgresql,
    "mkcert": generate_mkcert,
    "node": generate_node,
    "composer": generate_composer,
}


def available_generators() -> Iterable[str]:
    return GENERATORS.keys()


def scrape(app_id: str, limit: int = 5) -> tuple[list[GenRelease], str | None]:
    """Run the generator of ``app_id``. Returns its releases and, when the
    upstream failed or no longer looks as expected, an error message."""
    gen = GENERATORS.get(app_id.lower())
    if gen is None:
        return [], None
    try:
        releases = gen(limit)
    except Exception as exc:  # noqa: BLE001 - upstream may answer with anything
        log.warning("Generator for %s failed: %s", app_id, exc)
        return [], f"{type(exc).__name__}: {exc}"
    return releases, None if releases else "upstream listed no releases"


def run_generator(app_id: str, limit: int = 5) -> list[GenRelease]:
    return scrape(app_id, limit)[0]
