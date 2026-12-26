"""Merging scraped releases into the stored catalog, and the nightly job."""

from __future__ import annotations

import uuid

import httpx
import pytest
from sqlalchemy import select

from app import catalog_autogen, service
from app.db import SchedulerRun, session_factory
from app.generators import PRERELEASE, GenDownload, GenRelease

URL = "https://vendor.example/releases/tool-1.0.0.zip"
MOVED = "https://vendor.example/archive/tool-1.0.0.zip"
OTHER = "https://vendor.example/releases/tool-1.0.0-rebuilt.zip"


@pytest.fixture
def app_id() -> str:
    name = f"tool-{uuid.uuid4().hex[:8]}"
    with session_factory() as db:
        service.create_app(db, app_id=name)
    return name


def _release(version="1.0.0", *, channel=None, **download) -> GenRelease:
    fields = {"url": URL, "size_bytes": 5_000_000, "sha256": "a" * 64} | download
    return GenRelease(version, channel=channel, downloads=[GenDownload(**fields)])


def _apply(app_id: str, *releases: GenRelease, **kwargs) -> int:
    with session_factory() as db:
        return service.apply_generated_releases(db, app_id, list(releases), **kwargs)


def _served(app_id: str) -> dict:
    with session_factory() as db:
        doc = service.get_app_document(db, app_id)
    return {
        r.version: (r.channel, r.downloads[0].url, r.downloads[0].sha256)
        for r in doc.releases
    }


def test_published_hash_is_stored_and_served(app_id):
    _apply(app_id, _release())
    assert _served(app_id) == {"1.0.0": ("stable", URL, "a" * 64)}


def test_hash_is_added_to_a_download_stored_without_one(app_id):
    _apply(app_id, _release(sha256=None, size_bytes=None))
    _apply(app_id, _release())
    assert _served(app_id)["1.0.0"][2] == "a" * 64


def test_replaced_file_without_a_new_hash_loses_the_old_one(app_id):
    """Keeping it would make every client refuse the new file."""
    _apply(app_id, _release())
    _apply(app_id, _release(size_bytes=6_000_000, sha256=None))
    assert _served(app_id)["1.0.0"][2] is None


@pytest.mark.parametrize(
    ("new_url", "expected"), [(MOVED, "a" * 64), (OTHER, None)], ids=["moved", "other"]
)
def test_healed_url_keeps_the_hash_only_for_the_same_file(
    app_id, monkeypatch, new_url, expected
):
    _apply(app_id, _release())
    monkeypatch.setattr(service, "_url_is_alive", lambda url: url != URL)
    _apply(app_id, _release(url=new_url, sha256=None), heal_dead_urls=True)
    assert _served(app_id)["1.0.0"][1:] == (new_url, expected)


def test_version_later_known_as_prerelease_is_withdrawn(app_id):
    _apply(app_id, _release("1.0.0"), _release("2.0.1"))
    _apply(app_id, GenRelease("2.0.1", channel=PRERELEASE))
    assert list(_served(app_id)) == ["1.0.0"]


def test_own_build_does_not_bring_a_prerelease_back(app_id):
    _apply(app_id, _release("2.0.1"))
    _apply(app_id, GenRelease("2.0.1", channel=PRERELEASE), _release("2.0.1"))
    assert _served(app_id) == {}


def test_prerelease_that_became_stable_is_offered_again(app_id):
    _apply(app_id, _release("2.0.1"))
    _apply(app_id, GenRelease("2.0.1", channel=PRERELEASE))
    _apply(app_id, _release("2.0.1", channel="stable"))
    assert "2.0.1" in _served(app_id)


def test_unknown_prerelease_is_not_stored(app_id):
    assert _apply(app_id, GenRelease("9.0.0", channel=PRERELEASE)) == 0


def test_replace_reinserts_versions_that_were_stored_before(app_id):
    _apply(app_id, _release())
    assert _apply(app_id, _release(), replace=True) == 1
    assert "1.0.0" in _served(app_id)


def test_duplicates_and_bad_urls_are_value_errors(app_id):
    with session_factory() as db:
        with pytest.raises(ValueError, match="already exists"):
            service.create_app(db, app_id=app_id)
        release = service.add_release(db, app_id, "3.0.0")
        with pytest.raises(ValueError, match="already exists"):
            service.add_release(db, app_id, "3.0.0")
        service.add_download(db, release.id, url=URL)
        with pytest.raises(ValueError, match="already has"):
            service.add_download(db, release.id, url=MOVED)
        with pytest.raises(ValueError, match="must start with"):
            service.add_download(db, release.id, url="javascript:alert(1)", os="linux")


@pytest.fixture
def nightly(app_id, monkeypatch):
    """The nightly job limited to one app, with a scriptable upstream."""
    monkeypatch.setattr(catalog_autogen, "own_build_releases", lambda: [])

    def run(generator) -> SchedulerRun:
        monkeypatch.setattr(catalog_autogen, "GENERATORS", {app_id: generator})
        monkeypatch.setattr("app.generators.GENERATORS", {app_id: generator})
        catalog_autogen.run_catalog_autogen()
        with session_factory() as db:
            return db.scalars(
                select(SchedulerRun)
                .where(SchedulerRun.job == "catalog_autogen")
                .order_by(SchedulerRun.id.desc())
            ).first()

    return run


def test_nightly_job_records_a_successful_run(nightly, app_id):
    run = nightly(lambda limit: [_release()])
    assert (run.summary, run.error) == ({"apps": 1, "inserted": 1}, None)


def test_nightly_job_records_which_upstream_failed(nightly, app_id):
    def broken(limit):
        raise httpx.ConnectError("vendor is down")

    assert nightly(broken).error == f"{app_id}: ConnectError: vendor is down"


def test_own_builds_are_published_when_the_vendor_is_down(nightly, app_id, monkeypatch):
    asset = {
        "name": "tool-1.2.0-linux-x64.tar.gz",
        "browser_download_url": "https://github.example/tool-1.2.0-linux-x64.tar.gz",
        "size": 5_000_000,
    }
    own = [{"tag_name": f"binaries-{app_id}-1.2.0", "assets": [asset]}]
    monkeypatch.setattr(catalog_autogen, "own_build_releases", lambda: own)

    def broken(limit):
        raise httpx.ConnectError("vendor is down")

    nightly(broken)
    assert list(_served(app_id)) == ["1.2.0"]


def test_failure_of_the_own_builds_listing_is_recorded(nightly, monkeypatch):
    def broken():
        raise httpx.ConnectError("rate limited")

    monkeypatch.setattr(catalog_autogen, "own_build_releases", broken)
    assert nightly(lambda limit: [_release()]).error == "own builds: rate limited"


@pytest.mark.parametrize(
    ("template", "status"),
    [("{0}", 304), ("W/{0}", 304), ('"other", W/{0}', 304), ("*", 304), ('"x"', 200)],
)
def test_catalog_etag_survives_a_compressing_proxy(template, status):
    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app)
    etag = client.get("/api/v1/catalog").headers["etag"]
    r = client.get("/api/v1/catalog", headers={"If-None-Match": template.format(etag)})
    assert r.status_code == status
