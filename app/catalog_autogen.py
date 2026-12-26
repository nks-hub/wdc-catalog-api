"""Daily catalog auto-regenerator.

Runs every generator in ``GENERATORS`` once a day and feeds the output
through ``apply_generated_releases`` so freshly built binaries (e.g. a
new macos-arm64 tarball landed on ``nks-hub/webdev-console-binaries``)
show up in the served catalog without the admin having to click
"Auto-generate" for each app manually.

The job is additive — existing release rows are preserved and only new
``(os, arch)`` pairs are merged in (see ``service.apply_generated_releases``
behavior as of the 2026-04-23 fix). Admin hand-edits to URLs are not
overwritten by the scrape.

Every run leaves a ``SchedulerRun(job="catalog_autogen")`` row. Its error names
the upstreams that failed, which raises the failure banner in the admin UI.

Disable by setting ``NKS_WDC_DISABLE_CATALOG_AUTOGEN=1`` in the
container env. The cron is wired into the same APScheduler loop used
by the retention + backup jobs (``app.retention.start_scheduler``).
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx
from sqlalchemy.orm import Session

from .db import session_factory
from .generators import (
    GENERATORS,
    _generate_from_binaries_repo,
    own_build_releases,
    scrape,
)
from .retention import _write_scheduler_run
from .service import apply_generated_releases, list_apps

log = logging.getLogger(__name__)


@dataclass
class AutogenOutcome:
    app_id: str
    scraped: int
    inserted: int
    error: str | None = None


def refresh_app(
    db: Session, app_id: str, limit: int, own_builds: list[dict] | None = None
) -> AutogenOutcome:
    """Merge the vendor's releases and then our own builds into the catalog.

    Our builds are applied even when the vendor's site failed. Without
    ``own_builds`` the listing of our repo is fetched here.
    """
    releases, error = scrape(app_id, limit)
    try:
        releases = releases + _generate_from_binaries_repo(
            app_id, own_builds=own_builds
        )
    except httpx.HTTPError as exc:
        error = error or f"own builds: {exc}"
    inserted = apply_generated_releases(db, app_id, releases, heal_dead_urls=True)
    return AutogenOutcome(app_id, len(releases), inserted, error)


def run_catalog_autogen(limit_per_app: int = 10) -> list[AutogenOutcome]:
    """Refresh every app that has a generator and record the run.

    ``limit_per_app`` caps how many releases each generator walks. Tune it
    with ``NKS_WDC_CATALOG_AUTOGEN_LIMIT``.
    """
    started = datetime.now(timezone.utc).replace(tzinfo=None)
    t0 = time.monotonic()
    outcomes: list[AutogenOutcome] = []
    listing_error = None
    own_builds: list[dict] = []
    try:
        own_builds = own_build_releases()
    except httpx.HTTPError as exc:
        listing_error = f"own builds: {exc}"
        log.warning("catalog autogen: %s", listing_error)

    with session_factory() as db:
        catalogued = {app.id for app in list_apps(db)}
    for app_id in sorted(GENERATORS.keys() & catalogued):
        try:
            with session_factory() as db:
                outcome = refresh_app(db, app_id, limit_per_app, own_builds)
        except Exception as exc:  # noqa: BLE001 - one bad app must not stop the rest
            log.exception("catalog autogen: %s failed", app_id)
            outcome = AutogenOutcome(app_id, 0, 0, str(exc))
        log.info(
            "catalog autogen: %s scraped=%d inserted=%d error=%s",
            app_id,
            outcome.scraped,
            outcome.inserted,
            outcome.error,
        )
        outcomes.append(outcome)

    errors = [f"{o.app_id}: {o.error}" for o in outcomes if o.error]
    if listing_error:
        errors.insert(0, listing_error)
    with session_factory() as db:
        _write_scheduler_run(
            db,
            job="catalog_autogen",
            started_at=started,
            duration_ms=int((time.monotonic() - t0) * 1000),
            summary={
                "apps": len(outcomes),
                "inserted": sum(o.inserted for o in outcomes),
            },
            error="; ".join(errors) or None,
        )
        db.commit()
    return outcomes


def _scheduled_catalog_autogen() -> dict:
    """APScheduler entry-point. Mirrors ``_scheduled_retention`` pattern so
    every log line from the sweep inherits a per-run request ID."""
    import uuid

    try:
        from .observability import request_id_var
    except Exception:
        outcomes = run_catalog_autogen(_limit_from_env())
        return {"runs": [o.__dict__ for o in outcomes]}

    token = request_id_var.set(f"autogen-{uuid.uuid4().hex[:8]}")
    try:
        outcomes = run_catalog_autogen(_limit_from_env())
        return {"runs": [o.__dict__ for o in outcomes]}
    except Exception:
        log.exception("scheduled catalog autogen failed")
        raise
    finally:
        request_id_var.reset(token)


def _limit_from_env() -> int:
    raw = os.environ.get("NKS_WDC_CATALOG_AUTOGEN_LIMIT", "10").strip()
    try:
        val = int(raw)
    except ValueError:
        return 10
    return max(1, min(val, 100))


__all__ = [
    "AutogenOutcome",
    "refresh_app",
    "run_catalog_autogen",
    "_scheduled_catalog_autogen",
]
