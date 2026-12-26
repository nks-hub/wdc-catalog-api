"""Who may do what to an account, and what a disabled account can still reach."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app import pats, totp
from app.auth import hash_password
from app.db import (
    Account,
    AdminSession,
    AuditEvent,
    DeviceConfig,
    DeviceHead,
    DeviceSnapshot,
    GlobalPolicy,
    User,
    session_factory,
)
from app.devices import create_token
from app.main import app


@pytest.fixture()
def client():
    with TestClient(app, base_url="https://testserver") as c:
        yield c


@pytest.fixture()
def ui(client):
    """Client signed in to the admin UI as the bootstrap owner."""
    client.get("/login")
    r = client.post(
        "/login",
        data={"username": "admin", "password": "admin", "_csrf": _csrf(client)},
        follow_redirects=False,
    )
    assert r.status_code == 303
    client.get("/admin")
    return client


@pytest.fixture()
def policy():
    """Change GlobalPolicy fields for one test."""
    saved: dict = {}

    def _set(**fields):
        with session_factory() as db:
            row = db.get(GlobalPolicy, 1) or GlobalPolicy(id=1)
            db.add(row)
            db.flush()
            for name, value in fields.items():
                saved.setdefault(name, getattr(row, name))
                setattr(row, name, value)
            db.commit()

    yield _set
    _set(**dict(saved))


def _csrf(client) -> str:
    return client.cookies.get("nks_wdc_csrf") or ""


def _account(role: str = "user", password: str = "x", **fields) -> tuple[int, dict]:
    with session_factory() as db:
        acct = Account(
            email=f"{role}-{uuid.uuid4().hex[:10]}@corp.example.org",
            password_hash=hash_password(password) if password != "x" else "x",
            role=role,
            **fields,
        )
        db.add(acct)
        db.commit()
        token = create_token(acct.id, acct.email, token_version=acct.token_version)
        return acct.id, {"Authorization": f"Bearer {token}"}


def _get(account_id: int) -> Account | None:
    with session_factory() as db:
        return db.get(Account, account_id)


def _push(client, auth, payload=None) -> str:
    device_id = f"dev-{uuid.uuid4().hex[:10]}"
    body = {"device_id": device_id, "payload": payload or {"sites": ["a.loc"]}}
    r = client.post("/api/v1/sync/config", json=body, headers=auth)
    assert r.status_code == 200, r.text
    return device_id


def _events(action: str, resource_id=None) -> list[AuditEvent]:
    stmt = select(AuditEvent).where(AuditEvent.action == action)
    if resource_id is not None:
        stmt = stmt.where(AuditEvent.resource_id == str(resource_id))
    with session_factory() as db:
        return list(db.scalars(stmt))


# Role rules


def test_support_cannot_take_over_a_more_privileged_account(client):
    _, support = _account("support")
    for role in ("operator", "admin", "owner"):
        target, _ = _account(role)
        r = client.post(f"/api/v1/admin/users/{target}/reset-password", headers=support)
        assert r.status_code == 403, role
        assert _get(target).password_hash == "x"


def test_admin_cannot_suspend_themselves(client):
    account_id, auth = _account("admin")
    r = client.post(f"/api/v1/admin/users/{account_id}/suspend", headers=auth)
    assert r.status_code == 409


@pytest.mark.parametrize("action", ["suspend", "delete"])
def test_ui_protects_owner_accounts_like_the_api_does(ui, action):
    owner, _ = _account("owner")
    ui.post(f"/admin/users/{owner}/{action}", data={"_csrf": _csrf(ui)})
    assert _get(owner) is not None
    assert _get(owner).suspended_at is None


def test_ui_account_changes_are_audited(ui):
    target, _ = _account()
    form = {"_csrf": _csrf(ui)}
    ui.post(f"/admin/users/{target}/role", data={**form, "role": "support"})
    ui.post(f"/admin/users/{target}/suspend", data=form)
    ui.post(f"/admin/users/{target}/resume", data=form)
    page = ui.post(f"/admin/users/{target}/reset-password", data=form)
    assert page.status_code == 200
    ui.post(f"/admin/users/{target}/delete", data=form)
    for action in (
        "user.role_changed",
        "user.suspended",
        "user.resumed",
        "user.password_reset",
        "user.deleted",
    ):
        (event,) = _events(action, target)
        assert event.actor_email == "admin@admin.local", action
    assert _get(target) is None


# Disabled accounts


@pytest.mark.parametrize("state", ["suspended", "readonly"])
@pytest.mark.parametrize("kind", ["jwt", "pat"])
def test_disabled_account_cannot_use_an_existing_token(client, state, kind):
    account_id, auth = _account()
    if kind == "pat":
        with session_factory() as db:
            _, plain = pats.issue(db, account_id=account_id, name="t")
            db.commit()
        auth = {"Authorization": f"Bearer {plain}"}
    device_id = _push(client, auth)
    with session_factory() as db:
        acct = db.get(Account, account_id)
        if state == "suspended":
            acct.suspended_at = datetime.now(timezone.utc)
        else:
            acct.role = "readonly"
        db.commit()
    push = {"device_id": device_id, "payload": {}}
    assert client.get("/api/v1/devices", headers=auth).status_code in (401, 403)
    r = client.post("/api/v1/sync/config", json=push, headers=auth)
    assert r.status_code in (401, 403)


def test_read_only_pat_cannot_push_config(client):
    account_id, _ = _account()
    with session_factory() as db:
        _, plain = pats.issue(db, account_id=account_id, name="t", read_only=True)
        db.commit()
    r = client.post(
        "/api/v1/sync/config",
        json={"device_id": "ro-pat-device", "payload": {}},
        headers={"Authorization": f"Bearer {plain}"},
    )
    assert r.status_code == 403


# Registration and login


def _register(client, **over):
    body = {
        "email": f"r-{uuid.uuid4().hex[:10]}@corp.example.org",
        "password": "password-1",
        **over,
    }
    return body, client.post("/api/v1/auth/register", json=body)


def test_registration_can_be_switched_off(client, policy):
    policy(registration_enabled=False)
    _, r = _register(client)
    assert r.status_code == 403


@pytest.mark.parametrize("configured", ["user", "support", "admin", "owner"])
def test_self_registration_never_grants_privileges(client, policy, configured):
    policy(default_role=configured)
    body, r = _register(client)
    assert r.status_code == 200
    with session_factory() as db:
        acct = db.scalar(select(Account).where(Account.email == body["email"]))
        assert acct.role == "user"


def test_password_longer_than_the_bcrypt_limit(client):
    password = "ž" * 64  # 128 bytes, bcrypt takes 72
    body, r = _register(client, password=password)
    assert r.status_code == 200
    assert client.post("/api/v1/auth/login", json=body).status_code == 200
    near = {**body, "password": password[:-1] + "x"}
    assert client.post("/api/v1/auth/login", json=near).status_code == 401


def test_api_login_requires_the_second_factor(client):
    secret = totp.new_secret()
    account_id, _ = _account(
        password="password-1", totp_enabled=True, totp_secret=secret
    )
    creds = {"email": _get(account_id).email, "password": "password-1"}
    r = client.post("/api/v1/auth/login", json=creds)
    assert r.status_code == 401
    assert "two-factor" in r.text.lower()
    r = client.post("/api/v1/auth/login", json={**creds, "totp_code": "000000"})
    assert r.status_code == 401
    assert _events("totp.login_failed", account_id)
    code = totp._hotp(totp._decode(secret), totp.now_counter())
    r = client.post("/api/v1/auth/login", json={**creds, "totp_code": code})
    assert r.status_code == 200


def test_failed_logins_are_audited(client):
    account_id, _ = _account(password="password-1")
    creds = {"email": _get(account_id).email, "password": "wrong"}
    client.post("/api/v1/auth/login", json=creds)
    assert len(_events("login.failed", account_id)) == 1

    before = len(_events("login.failed"))
    client.get("/login")
    form = {"username": "admin", "password": "wrong", "_csrf": _csrf(client)}
    assert client.post("/login", data=form).status_code == 401
    assert len(_events("login.failed")) == before + 1


def test_logout_revokes_the_admin_session(ui):
    stolen = ui.cookies.get("nks_wdc_catalog_session")
    ui.post("/logout", data={"_csrf": _csrf(ui)})
    ui.cookies.clear()
    r = ui.get(
        "/admin",
        headers={"cookie": f"nks_wdc_catalog_session={stolen}"},
        follow_redirects=False,
    )
    assert r.headers["location"] == "/login"


def test_changing_the_password_ends_other_sessions(ui):
    with session_factory() as db:
        admin = db.scalar(select(User).where(User.username == "admin"))
        saved = admin.password_hash
        other = AdminSession(user_id=admin.id, fingerprint=uuid.uuid4().hex)
        db.add(other)
        db.commit()
        other_id = other.id
    new = "a-new-password-1"
    form = {
        "current_password": "admin",
        "new_password": new,
        "new_password_confirm": new,
        "_csrf": _csrf(ui),
    }
    try:
        ui.post("/admin/account/password", data=form)
        with session_factory() as db:
            assert db.get(AdminSession, other_id).revoked_at is not None
        assert ui.get("/admin", follow_redirects=False).status_code == 200
    finally:
        with session_factory() as db:
            db.scalar(
                select(User).where(User.username == "admin")
            ).password_hash = saved
            db.commit()


@pytest.mark.parametrize("cookie", ["nks_wdc_catalog_session", "nks_wdc_csrf"])
def test_non_ascii_cookie_is_not_a_server_error(client, cookie):
    raw = f"{cookie}=\xe9\xe9".encode("latin-1")
    headers = [(b"cookie", raw)]
    r = client.get("/admin", headers=headers, follow_redirects=False)
    assert r.status_code == 302
    r = client.post("/login", headers=headers, data={"username": "a", "password": "b"})
    assert r.status_code == 403


# Deleting accounts and devices


def _device_rows(device_id: str) -> int:
    with session_factory() as db:
        return sum(
            db.scalar(
                select(func.count())
                .select_from(model)
                .where(model.device_id == device_id)
            )
            for model in (DeviceConfig, DeviceHead, DeviceSnapshot)
        )


def test_deleting_an_account_removes_its_devices_and_admin_login(client):
    account_id, auth = _account("admin")
    device_id = _push(client, auth)
    with session_factory() as db:
        user = User(
            username=uuid.uuid4().hex[:12], password_hash="x", account_id=account_id
        )
        db.add(user)
        db.commit()
        user_id = user.id
    _, owner = _account("owner")
    r = client.delete(f"/api/v1/admin/users/{account_id}", headers=owner)
    assert r.status_code == 204
    assert _device_rows(device_id) == 0
    with session_factory() as db:
        assert db.get(User, user_id) is None


@pytest.mark.parametrize("route", ["/api/v1/devices/{}", "/api/v1/sync/config/{}"])
def test_deleting_a_device_removes_its_snapshots(client, route):
    _, auth = _account()
    device_id = _push(client, auth)
    assert client.delete(route.format(device_id), headers=auth).status_code == 200
    assert _device_rows(device_id) == 0


def test_ui_deletes_a_device_of_another_account(ui):
    _, auth = _account()
    device_id = _push(ui, auth)
    ui.post(f"/admin/devices/{device_id}/delete", data={"_csrf": _csrf(ui)})
    assert _device_rows(device_id) == 0


# Device routes


def test_device_routes_accept_any_letter_case(client):
    _, auth = _account()
    device_id = _push(client, auth)
    upper = device_id.upper()
    r = client.get(f"/api/v1/devices/{upper}/config", headers=auth)
    assert r.status_code == 200
    r = client.put(f"/api/v1/devices/{upper}", json={"name": "n"}, headers=auth)
    assert r.status_code == 200
    assert client.delete(f"/api/v1/devices/{upper}", headers=auth).status_code == 200


def test_push_config_keeps_the_overwritten_config_for_rollback(client):
    _, auth = _account()
    source = _push(client, auth, {"marker": "source"})
    target = _push(client, auth, {"marker": "target"})
    r = client.post(
        f"/api/v1/devices/{target}/push-config",
        json={"source_device_id": source},
        headers=auth,
    )
    assert r.status_code == 200
    listed = client.get(f"/api/v1/sync/snapshots?device_id={target}", headers=auth)
    (snapshot,) = listed.json()["snapshots"]
    detail = client.get(f"/api/v1/sync/snapshots/{snapshot['id']}", headers=auth)
    assert detail.json()["payload"] == {"marker": "target"}
    backups = client.get(f"/api/v1/devices/{target}/backups", headers=auth).json()
    head = client.get(
        f"/api/v1/devices/{target}/backups/{backups['head_id']}", headers=auth
    )
    assert head.json()["payload"] == {"marker": "source"}


def test_metadata_of_unexpected_type_does_not_break_the_push(client):
    _, auth = _account()
    payload = {
        "settings": {"sync.deviceName": {"nested": 1}},
        "system": {"os": {"tag": ["windows"], "arch": 64}},
    }
    device_id = _push(client, auth, payload)
    (row,) = client.get("/api/v1/devices", headers=auth).json()["items"]
    assert row["device_id"] == device_id
    assert row["name"] is None and row["os"] is None and row["arch"] is None
