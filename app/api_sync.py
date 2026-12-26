"""Per-device config-sync JSON endpoints.

``POST /api/v1/sync/config``          upsert the current payload
``GET  /api/v1/sync/config/{id}``     fetch owner's snapshot
``HEAD /api/v1/sync/config/{id}``     existence probe (RFC-style)
``GET  /api/v1/sync/config/{id}/exists``  deprecated legacy existence check
``DELETE /api/v1/sync/config/{id}``   tombstone

Pulled out of ``main.py`` so the sync hot path is reviewable without
the 700+ lines of admin HTML it used to live next to.
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from .db import Account, DeviceConfig, get_session
from .device_ids import normalize_device_id
from .device_store import delete_device, record_version, replace_payload
from .devices import get_current_account
from .schemas import ConfigSyncEntry, ConfigSyncListResponse, ConfigSyncUploadRequest


router = APIRouter(tags=["sync"])


@router.post("/api/v1/sync/config", response_model=ConfigSyncEntry)
def api_upsert_config(
    body: ConfigSyncUploadRequest,
    account: Account = Depends(get_current_account),
    db: Session = Depends(get_session),
) -> ConfigSyncEntry:
    device_id = normalize_device_id(body.device_id)

    row = db.get(DeviceConfig, device_id)
    # Cross-account overwrite of a linked device remains a separate 403
    # (owned by another user) rather than 401 — the caller IS
    # authenticated, just not as the owner.
    if row is not None and row.user_id is not None and row.user_id != account.id:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Device is linked to another account"
        )

    now = datetime.now(timezone.utc)
    if row is None:
        row = DeviceConfig(
            device_id=device_id, payload=body.payload, user_id=account.id
        )
        db.add(row)
    else:
        if row.user_id is None:
            # A leftover of a deleted account: its config is not the caller's.
            row.payload = {}
            row.user_id = account.id
        replace_payload(db, row, body.payload)
    row.last_seen_at = now
    _copy_metadata(row, body.payload or {})
    db.flush()
    record_version(db, row)

    return ConfigSyncEntry(
        device_id=row.device_id,
        updated_at=row.updated_at.isoformat() if row.updated_at else "",
        payload=row.payload,
    )


def _copy_metadata(row: DeviceConfig, payload: dict) -> None:
    """Fill the columns shown in device lists from the pushed config. Clients
    choose the config shape, so values of another type are ignored."""

    def _text(value: object, limit: int) -> str | None:
        return value[:limit] if isinstance(value, str) else None

    settings = payload.get("settings")
    if isinstance(settings, dict) and "sync.deviceName" in settings:
        row.name = _text(settings["sync.deviceName"], 128)
    sites = payload.get("sites")
    if isinstance(sites, list):
        row.site_count = len(sites)
    system = payload.get("system")
    if isinstance(system, dict) and isinstance(system.get("os"), dict):
        row.os = _text(system["os"].get("tag"), 16)
        row.arch = _text(system["os"].get("arch"), 16)


def _require_owned_row(
    device_id: str,
    account: Account,
    db: Session,
    *,
    not_found_ok: bool = False,
) -> DeviceConfig | None:
    """Load a DeviceConfig, enforcing ownership (F-12 guard).

    Raises 404 when the row does not exist (unless ``not_found_ok``),
    and 404 when the row belongs to a different account — keeping the
    existence leak surface identical across owned vs unowned ids.
    """
    normalized = normalize_device_id(device_id)
    row = db.get(DeviceConfig, normalized)
    if row is None:
        if not_found_ok:
            return None
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"No snapshot for {normalized}")
    if row.user_id is None or row.user_id != account.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"No snapshot for {normalized}")
    return row


@router.get("/api/v1/sync/config/{device_id}", response_model=ConfigSyncEntry)
def api_get_config(
    device_id: str,
    account: Account = Depends(get_current_account),
    db: Session = Depends(get_session),
) -> ConfigSyncEntry:
    row = _require_owned_row(device_id, account, db)
    return ConfigSyncEntry(
        device_id=row.device_id,
        updated_at=row.updated_at.isoformat() if row.updated_at else "",
        payload=row.payload,
    )


@router.head("/api/v1/sync/config/{device_id}")
def api_head_config(
    device_id: str,
    account: Account = Depends(get_current_account),
    db: Session = Depends(get_session),
) -> Response:
    """Resource-oriented existence probe — 200 if a snapshot exists for
    the caller's device, 404 otherwise."""
    row = _require_owned_row(device_id, account, db, not_found_ok=True)
    if row is None:
        return Response(status_code=status.HTTP_404_NOT_FOUND)
    headers = {}
    if row.updated_at is not None:
        headers["Last-Modified"] = row.updated_at.strftime("%a, %d %b %Y %H:%M:%S GMT")
    return Response(status_code=status.HTTP_200_OK, headers=headers)


@router.get(
    "/api/v1/sync/config/{device_id}/exists",
    response_model=ConfigSyncListResponse,
    deprecated=True,
    description="Deprecated — use HEAD /api/v1/sync/config/{device_id} instead.",
)
def api_exists_config(
    device_id: str,
    response: Response,
    account: Account = Depends(get_current_account),
    db: Session = Depends(get_session),
) -> ConfigSyncListResponse:
    # RFC 8594 sunset + deprecation signal.
    response.headers["Deprecation"] = "true"
    response.headers["Link"] = (
        f'</api/v1/sync/config/{device_id}>; rel="successor-version"'
    )
    # ``_require_owned_row`` will normalize + validate; reuse its result
    # rather than calling ``normalize_device_id`` twice.
    row = _require_owned_row(device_id, account, db, not_found_ok=True)
    if row is None:
        return ConfigSyncListResponse(
            device_id=normalize_device_id(device_id), has_config=False
        )
    return ConfigSyncListResponse(
        device_id=row.device_id,
        updated_at=row.updated_at.isoformat() if row.updated_at else None,
        has_config=True,
    )


@router.delete("/api/v1/sync/config/{device_id}")
def api_delete_config(
    device_id: str,
    account: Account = Depends(get_current_account),
    db: Session = Depends(get_session),
) -> JSONResponse:
    row = _require_owned_row(device_id, account, db, not_found_ok=True)
    if row is None:
        return JSONResponse({"ok": True, "removed": False})
    delete_device(db, row)
    return JSONResponse({"ok": True, "removed": True})


__all__ = ["router"]
