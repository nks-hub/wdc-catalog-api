"""Snapshot storage limits, retention per device and encrypted restores."""

from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import retention, snapshots
from app.db import (
    Account,
    DeviceConfig,
    DeviceSnapshot,
    GlobalPolicy,
    SnapshotRetentionPolicy,
    session_factory,
)
from app.devices import create_token
from app.main import app

PASSPHRASE = "correct-horse-battery"
ENCRYPTED = {"X-WDC-Passphrase": PASSPHRASE}


@pytest.fixture()
def client():
    with TestClient(app, base_url="https://testserver") as c:
        yield c


@pytest.fixture()
def account() -> tuple[int, dict]:
    with session_factory() as db:
        acct = Account(email=f"{uuid.uuid4().hex}@corp.example.org", password_hash="x")
        db.add(acct)
        db.commit()
        token = create_token(acct.id, acct.email, token_version=acct.token_version)
        return acct.id, {"Authorization": f"Bearer {token}"}


def _push(client, auth, device_id: str, payload: dict) -> int:
    r = client.post(
        "/api/v1/sync/config",
        json={"device_id": device_id, "payload": payload},
        headers=auth,
    )
    return r.status_code


def _backup(client, auth, device_id: str, payload: dict, **headers) -> int:
    r = client.post(
        f"/api/v1/devices/{device_id}/backups",
        json={"payload": payload, "label": "manual"},
        headers=auth | headers,
    )
    assert r.status_code < 300, r.text
    return r.json()["id"]


def _snapshots(device_id: str) -> list[DeviceSnapshot]:
    with session_factory() as db:
        return list(
            db.scalars(
                select(DeviceSnapshot)
                .where(DeviceSnapshot.device_id == device_id)
                .order_by(DeviceSnapshot.id)
            )
        )


def _current(device_id: str) -> dict:
    with session_factory() as db:
        return db.get(DeviceConfig, device_id).payload


def _device() -> str:
    return f"dev-{uuid.uuid4().hex[:12]}"


@pytest.fixture()
def full_storage():
    with session_factory() as db:
        db.merge(GlobalPolicy(id=1, max_bytes_per_user=1))
        db.commit()
    yield
    with session_factory() as db:
        db.get(GlobalPolicy, 1).max_bytes_per_user = None
        db.commit()


def test_full_storage_refuses_a_manual_backup(client, account, full_storage):
    dev = _device()
    assert _push(client, account[1], dev, {"v": 1}) == 200
    r = client.post(
        f"/api/v1/devices/{dev}/backups", json={"payload": {"v": 2}}, headers=account[1]
    )
    assert r.status_code == 413
    assert "limit reached" in r.json()["detail"]


def test_full_storage_does_not_stop_the_sync(client, account, full_storage):
    dev = _device()
    assert _push(client, account[1], dev, {"v": 1}) == 200
    assert _push(client, account[1], dev, {"v": 2}) == 200
    assert _current(dev) == {"v": 2}
    assert _snapshots(dev) == []


def _run_retention_with(account_id: int, device_id: str | None, **fields) -> None:
    with session_factory() as db:
        db.add(
            SnapshotRetentionPolicy(
                account_id=account_id, device_id=device_id, **fields
            )
        )
        db.commit()
        retention.run_retention(db)
        db.commit()


def test_device_policy_applies_only_to_its_device(client, account):
    strict, other = _device(), _device()
    for dev in (strict, other):
        for v in range(4):
            assert _push(client, account[1], dev, {"v": v}) == 200
    _run_retention_with(account[0], strict, keep_last_n_auto=1)
    assert (len(_snapshots(strict)), len(_snapshots(other))) == (1, 4)


def test_total_size_limit_removes_the_oldest_and_keeps_head(client, account):
    dev = _device()
    for v in range(4):
        assert _push(client, account[1], dev, {"v": v}) == 200
    newest = _snapshots(dev)[-1].id
    _run_retention_with(account[0], None, keep_last_n_auto=100, max_total_bytes=1)
    assert [s.id for s in _snapshots(dev)] == [newest]


def test_restore_of_an_encrypted_backup(client, account):
    dev = _device()
    assert _push(client, account[1], dev, {"v": "old"}) == 200
    snap = _backup(client, account[1], dev, {"v": "secret"}, **ENCRYPTED)
    url, body = f"/api/v1/devices/{dev}/backups/restore", {"snapshot_id": snap}

    wrong = {"X-WDC-Passphrase": "something-else-entirely"}
    assert client.post(url, json=body, headers=account[1]).status_code == 401
    assert client.post(url, json=body, headers=account[1] | wrong).status_code == 401
    assert _current(dev) == {"v": "old"}

    r = client.post(url, json=body, headers=account[1] | ENCRYPTED)
    assert r.status_code == 200, r.text
    assert _current(dev) == {"v": "secret"}


def test_restore_keeps_an_encrypted_head_encrypted(client, account):
    dev = _device()
    assert _push(client, account[1], dev, {"v": "plain"}) == 200
    plain = _snapshots(dev)[-1].id
    _backup(client, account[1], dev, {"v": "secret"}, **ENCRYPTED)
    r = client.post(
        f"/api/v1/devices/{dev}/backups/restore",
        json={"snapshot_id": plain},
        headers=account[1],
    )
    assert r.status_code == 200, r.text
    copy = _snapshots(dev)[-1]
    assert (copy.kind, bool(copy.encryption_kid)) == ("pre_restore", True)


def test_diff_of_encrypted_backups_needs_the_passphrase(client, account):
    dev = _device()
    assert _push(client, account[1], dev, {"v": 0}) == 200
    a, b = (_backup(client, account[1], dev, {"v": v}, **ENCRYPTED) for v in ("a", "b"))
    url = f"/api/v1/devices/{dev}/backups/diff?from={a}&to={b}"
    assert client.get(url, headers=account[1]).status_code == 401
    r = client.get(url, headers=account[1] | ENCRYPTED)
    assert r.json()["patch"] == [{"op": "replace", "path": "/v", "value": "b"}]


def test_payloads_can_be_packed_from_many_threads():
    """Shared zstd objects are not thread safe and used to mix up payloads."""
    payloads = [{"n": n, "text": f"{n}-" * 2000} for n in range(200)]

    def round_trip(payload: dict) -> dict:
        packed = snapshots.pack_payload(payload)
        row = DeviceSnapshot(
            payload_json=packed.json_value,
            payload_blob=packed.blob_value,
            compression=packed.compression,
            checksum=packed.checksum,
        )
        return snapshots.unpack_payload(row)

    with ThreadPoolExecutor(max_workers=16) as pool:
        assert list(pool.map(round_trip, payloads)) == payloads


# Admin UI


@pytest.fixture()
def ui(client):
    client.get("/login")
    r = client.post(
        "/login",
        data={"username": "admin", "password": "admin", "_csrf": _csrf(client)},
        follow_redirects=False,
    )
    assert r.status_code == 303
    client.get("/admin")
    return client


def _csrf(client) -> str:
    return client.cookies.get("nks_wdc_csrf") or ""


def _post(ui, url: str, **data):
    return ui.post(url, data=data | {"_csrf": _csrf(ui)})


def test_ui_restores_a_device_of_another_account(ui, account):
    dev = _device()
    for v in (1, 2):
        assert _push(ui, account[1], dev, {"v": v}) == 200
    first = _snapshots(dev)[0].id
    r = _post(ui, f"/admin/devices/{dev}/snapshots/{first}/restore")
    assert f"Restored #{first}" in r.text
    assert _current(dev) == {"v": 1}


def test_ui_does_not_restore_a_passphrase_encrypted_backup(ui, account):
    dev = _device()
    assert _push(ui, account[1], dev, {"v": 1}) == 200
    snap = _backup(ui, account[1], dev, {"v": 2}, **ENCRYPTED)
    r = _post(ui, f"/admin/devices/{dev}/snapshots/{snap}/restore")
    assert r.status_code == 200
    assert "Encrypted with a passphrase" in r.text
    assert _current(dev) == {"v": 1}


def test_ui_pages_of_a_device_of_another_account(ui, account):
    dev = _device()
    assert _push(ui, account[1], dev, {"v": 1}) == 200
    snap = _snapshots(dev)[0].id
    base = f"/admin/devices/{dev}"
    for page in (
        base,
        f"{base}/snapshots",
        f"{base}/snapshots/{snap}",
        f"{base}/snapshots/{snap}/download",
        f"{base}/snapshots/compare",
        f"{base}/snapshots/export.zip",
        f"{base}/import",
    ):
        assert ui.get(page).status_code == 200, page
    download = ui.get(f"{base}/snapshots/{snap}/download").json()
    assert download["payload"] == {"v": 1}


@pytest.mark.parametrize(("make_current", "expected"), [("", 1), ("1", 2)])
def test_ui_import_changes_the_config_only_on_request(
    ui, account, make_current, expected
):
    dev = _device()
    assert _push(ui, account[1], dev, {"v": 1}) == 200
    r = _post(
        ui,
        f"/admin/devices/{dev}/import",
        payload='{"v": 2}',
        set_head=make_current,
    )
    assert "Imported #" in r.text
    with session_factory() as db:
        head = snapshots.get_head(db, dev)
        assert snapshots.unpack_payload(head, db=db) == {"v": expected}
    assert _current(dev) == {"v": expected}


def test_ui_retention_override_belongs_to_the_device_owner(ui, account):
    dev = _device()
    assert _push(ui, account[1], dev, {"v": 1}) == 200
    r = _post(
        ui,
        "/admin/retention/device",
        device_id=dev,
        keep_last_n_auto="3",
        auto_expire_days="10",
    )
    assert r.status_code == 200, r.text
    with session_factory() as db:
        row = db.scalar(
            select(SnapshotRetentionPolicy).where(
                SnapshotRetentionPolicy.device_id == dev
            )
        )
        assert (row.account_id, row.auto_expire_days) == (account[0], 10)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("max_bytes_per_user", "lots", "must be a number"),
        ("admin_ip_allowlist_raw", "10.0.0.0/99", "IP allowlist"),
        ("default_role", "owner", "Not allowed as default role"),
    ],
)
def test_ui_settings_reject_invalid_values(ui, field, value, message):
    r = _post(ui, "/admin/settings", **{field: value})
    assert r.status_code == 200
    assert message in r.text


def test_ui_invite_follows_the_api_rules_and_is_audited(ui):
    email = f"{uuid.uuid4().hex}@corp.example.org"
    assert "Invite minted" in _post(ui, "/admin/invites", email=email, role="user").text
    assert email in ui.get("/admin/audit?action=invite.created").text
    assert "Unknown role" in _post(ui, "/admin/invites", email=email, role="king").text


def test_ui_audit_csv_does_not_contain_formulas(ui, account):
    r = _post(ui, "/login", username="=cmd()", password="x")
    assert r.status_code == 401
    dev = _device()
    with session_factory() as db:
        from app import audit

        audit.emit(db, actor=None, action="test.csv", resource_id=f"=1+{dev}")
        db.commit()
    text = ui.get("/admin/audit.csv?action=test.csv").text
    assert f"'=1+{dev}" in text
