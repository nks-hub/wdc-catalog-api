"""Which Account backs an admin-UI login, and what SSO may change on it."""

from __future__ import annotations

import urllib.parse
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db import Account, AdminSession, User, session_factory
from app.main import app
from app.sso import SSOClaims


def _unique(prefix: str) -> str:
    return f"{prefix}{uuid.uuid4().hex[:8]}"


def _account(email: str) -> Account | None:
    with session_factory() as db:
        return db.scalar(select(Account).where(Account.email == email))


def _add_account(email: str, **fields) -> int:
    with session_factory() as db:
        acct = Account(email=email, password_hash="x", **fields)
        db.add(acct)
        db.commit()
        return acct.id


@pytest.fixture()
def sso(monkeypatch):
    """Drive /auth/sso/callback with chosen claims instead of a real IdP."""
    monkeypatch.setenv("NKS_WDC_SSO_CLIENT_ID", "id")
    monkeypatch.setenv("NKS_WDC_SSO_CLIENT_SECRET", "secret")
    monkeypatch.setenv("NKS_WDC_SSO_ADMIN_GROUPS", "wdc-admins")

    def _login(client: TestClient, email: str, groups: list[str], to: str = "/admin"):
        claims = SSOClaims(email, email, groups, f"sub-{email}", "", {})
        monkeypatch.setattr("app.sso.exchange_code", lambda *a: (claims, to))
        return client.get(
            "/auth/sso/callback?code=c&state=s",
            headers={"cookie": "nks_wdc_sso_state=x"},
            follow_redirects=False,
        )

    return _login


DESKTOP = "wdc://auth-callback"


def _jwt(response) -> dict[str, str]:
    query = urllib.parse.urlsplit(response.headers["location"]).query
    return {"Authorization": f"Bearer {urllib.parse.parse_qs(query)['token'][0]}"}


def test_lookalike_registration_is_not_paired_with_the_bootstrap_admin():
    with TestClient(app) as c:
        r = c.post(
            "/api/v1/auth/register",
            json={"email": "admin@lookalike.example.org", "password": "password-1"},
        )
        assert r.status_code == 200
        c.get("/login")
        c.post(
            "/login",
            data={
                "username": "admin",
                "password": "admin",
                "_csrf": c.cookies["nks_wdc_csrf"],
            },
        )
        page = c.get("/admin/account")
    assert page.status_code == 200
    from app.identity import paired_account

    with session_factory() as db:
        assert paired_account(db, "admin").email == "admin@admin.local"


def test_sso_admin_login_does_not_promote_a_lookalike_account(sso):
    name = _unique("boss")
    _add_account(f"{name}@evil.example.org", role="user")
    with TestClient(app) as c:
        r = sso(c, f"{name}@corp.example.org", ["wdc-admins"])
    assert r.headers["location"] == "/admin"
    assert _account(f"{name}@evil.example.org").role == "user"
    assert _account(f"{name}@corp.example.org").role == "admin"


def test_sso_user_outside_admin_groups_gets_no_admin_session(sso):
    email = f"{_unique('plain')}@corp.example.org"
    with TestClient(app) as c:
        r = sso(c, email, ["staff"])
        assert r.headers["location"] == "/login?error=sso_forbidden"
        assert "nks_wdc_catalog_session" not in r.cookies
        assert c.get("/admin", follow_redirects=False).status_code == 302
        assert "administrator" in c.get(r.headers["location"]).text
    assert _account(email) is None


def test_losing_the_admin_group_ends_running_admin_sessions(sso):
    email = f"{_unique('former')}@corp.example.org"
    with TestClient(app, base_url="https://testserver") as c:
        sso(c, email, ["wdc-admins"])
        assert c.get("/admin", follow_redirects=False).status_code == 200
        sso(TestClient(app), email, [])
        assert c.get("/admin", follow_redirects=False).status_code == 302
    assert _account(email).role == "user"


def test_sso_never_changes_an_owner(sso):
    email = f"{_unique('owner')}@corp.example.org"
    _add_account(email, role="owner")
    with TestClient(app) as c:
        sso(c, email, [], DESKTOP)
        assert _account(email).role == "owner"
        sso(c, email, ["wdc-admins"], DESKTOP)
    assert _account(email).role == "owner"


@pytest.mark.parametrize("state", [{"role": "readonly"}, {"suspended": True}])
def test_sso_refuses_a_disabled_account(sso, state):
    from datetime import datetime, timezone

    email = f"{_unique('off')}@corp.example.org"
    fields = (
        {"suspended_at": datetime.now(timezone.utc)} if "suspended" in state else state
    )
    _add_account(email, **fields)
    with TestClient(app) as c:
        for target in ("/admin", DESKTOP):
            r = sso(c, email, ["wdc-admins"], target)
            assert r.headers["location"] == "/login?error=sso_forbidden"


def test_first_sso_login_locks_out_whoever_registered_the_email_before(sso):
    email = f"{_unique('victim')}@corp.example.org"
    creds = {"email": email, "password": "attacker-password"}
    with TestClient(app) as c:
        old = c.post("/api/v1/auth/register", json=creds).json()["token"]
        new = _jwt(sso(c, email, ["wdc-admins"], DESKTOP))
        assert c.get("/api/v1/auth/me", headers=new).json()["role"] == "admin"
        stale = {"Authorization": f"Bearer {old}"}
        assert c.get("/api/v1/auth/me", headers=stale).status_code == 401
        assert c.post("/api/v1/auth/login", json=creds).status_code == 401
        # A second SSO login must not sign the first device out again.
        sso(c, email, ["wdc-admins"], DESKTOP)
        assert c.get("/api/v1/auth/me", headers=new).status_code == 200


def test_sso_email_with_local_part_admin_does_not_take_over_the_local_admin(sso):
    email = f"admin@{_unique('corp')}.example.org"
    with TestClient(app) as c:
        assert sso(c, email, ["wdc-admins"]).headers["location"] == "/admin"
    with session_factory() as db:
        acct = db.scalar(select(Account).where(Account.email == email))
        user = db.scalar(select(User).where(User.account_id == acct.id))
        assert user.username != "admin"
        assert db.scalar(select(AdminSession).where(AdminSession.user_id == user.id))


def test_sso_login_adopts_the_admin_user_created_before_accounts_were_linked(sso):
    """An existing deployment has users without ``account_id``; the same person
    must keep their username, and see the account that owns their devices."""
    from app import audit
    from app.identity import paired_account

    name = _unique("legacy")
    email = f"{name}@corp.example.org"
    account_id = _add_account(email, role="admin")
    with session_factory() as db:
        user = User(username=name, password_hash="x")
        db.add(user)
        db.flush()
        audit.emit(
            db,
            actor=None,
            action="login.sso",
            resource_type="user",
            resource_id=str(user.id),
            detail={"email": email},
        )
        db.commit()
        user_id = user.id
    with TestClient(app) as c:
        sso(c, email, ["wdc-admins"])
    with session_factory() as db:
        assert db.get(User, user_id).account_id == account_id
        assert paired_account(db, name).id == account_id
        # Known SSO account: devices signed in earlier stay signed in.
        assert db.get(Account, account_id).token_version == 1


def test_suspending_the_paired_account_closes_the_admin_ui(sso):
    from datetime import datetime, timezone

    email = f"{_unique('susp')}@corp.example.org"
    with TestClient(app, base_url="https://testserver") as c:
        sso(c, email, ["wdc-admins"])
        with session_factory() as db:
            acct = db.scalar(select(Account).where(Account.email == email))
            acct.suspended_at = datetime.now(timezone.utc)
            db.commit()
        assert c.get("/admin/users", follow_redirects=False).status_code == 302


def test_placeholder_account_has_no_known_password():
    from app.auth import verify_password
    from app.identity import ensure_paired_account

    with session_factory() as db:
        acct = ensure_paired_account(db, _unique("ph"))
        assert not verify_password("unused-session-only", acct.password_hash)
