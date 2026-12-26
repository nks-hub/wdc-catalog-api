"""Shared test configuration — ensures isolated DB state."""

import os
import tempfile

import pytest

# Set ONCE before any app module imports. All test files share this
# same temp directory so the SQLAlchemy engine singleton connects to
# the same SQLite file across the entire test session. pytest-xdist
# workers inherit the controller's environment, so each needs its own.
if "NKS_WDC_CATALOG_STATE_DIR" not in os.environ or "PYTEST_XDIST_WORKER" in os.environ:
    os.environ["NKS_WDC_CATALOG_STATE_DIR"] = tempfile.mkdtemp(prefix="nks-wdc-test-")
    os.environ["NKS_WDC_CATALOG_DEV"] = "1"
    # Rate limits make per-IP tests flaky; opt out by default and re-enable
    # selectively via monkeypatch in dedicated rate-limit regression tests.
    os.environ.setdefault("NKS_WDC_DISABLE_RATE_LIMITS", "1")
    # Don't spin up the APScheduler during tests — it logs noise and
    # keeps a background thread alive past the TestClient lifespan.
    os.environ.setdefault("NKS_WDC_DISABLE_SCHEDULER", "1")
    os.environ.setdefault("NKS_WDC_BCRYPT_ROUNDS", "10")


@pytest.fixture(autouse=True, scope="session")
def _schema():
    """Tables exist before the first test, whichever test runs first."""
    from app.db import create_all

    create_all()


@pytest.fixture(autouse=True, scope="session")
def _cheap_password_hashes():
    """Production refuses fewer than 10 rounds; tests hash hundreds of them."""
    from app import auth, pats

    auth.BCRYPT_ROUNDS = pats.BCRYPT_ROUNDS = 4


@pytest.fixture(autouse=True, scope="module")
def _clean_global_state(_schema):
    """Settings and job history of one test module must not affect the next."""
    from sqlalchemy import delete

    from app.db import (
        GlobalPolicy,
        SchedulerRun,
        SnapshotRetentionPolicy,
        session_factory,
    )

    with session_factory() as db:
        db.execute(delete(GlobalPolicy))
        db.execute(delete(SchedulerRun))
        db.execute(delete(SnapshotRetentionPolicy))
        db.commit()


def pytest_addoption(parser):
    parser.addoption(
        "--run-integration",
        action="store_true",
        help="run tests marked 'integration' (they talk to the live network)",
    )


def pytest_collection_modifyitems(config, items):
    if config.getoption("--run-integration"):
        return
    skip = pytest.mark.skip(reason="needs the live network, pass --run-integration")
    for item in items:
        if "integration" in item.keywords:
            item.add_marker(skip)
