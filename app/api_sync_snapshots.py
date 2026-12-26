"""Sync-snapshot endpoints — lightweight per-push rollback store.

GET    /api/v1/sync/snapshots              list snapshots for caller
GET    /api/v1/sync/snapshots/{id}         retrieve with decompressed payload
POST   /api/v1/sync/snapshots/{id}/restore return payload in ConfigSyncEntry shape
DELETE /api/v1/sync/snapshots/{id}         hard delete

Rows are written and rotated by ``device_store.replace_payload``.
"""

from __future__ import annotations

import gzip
import json
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import Account, SyncSnapshot, get_session
from .device_store import create_sync_snapshot
from .devices import get_current_account
from .schemas import ConfigSyncEntry

log = logging.getLogger(__name__)
router = APIRouter(tags=["sync"])


# ── Pydantic response shapes ───────────────────────────────────────────


class SyncSnapshotMeta(BaseModel):
    id: int
    device_id: str
    created_at: str
    size_bytes: int


class SyncSnapshotDetail(SyncSnapshotMeta):
    payload: dict


class SyncSnapshotListResponse(BaseModel):
    snapshots: list[SyncSnapshotMeta]


# ── Helpers ────────────────────────────────────────────────────────────


def _require_snapshot(snapshot_id: int, account: Account, db: Session) -> SyncSnapshot:
    """Load a SyncSnapshot, enforcing ownership. Returns 404 for wrong account."""
    row = db.get(SyncSnapshot, snapshot_id)
    if row is None or row.account_id != account.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Snapshot not found")
    return row


def _decompress(row: SyncSnapshot) -> dict:
    raw = gzip.decompress(row.content_gzip)
    return json.loads(raw)


def _meta(row: SyncSnapshot) -> SyncSnapshotMeta:
    return SyncSnapshotMeta(
        id=row.id,
        device_id=row.device_id,
        created_at=row.created_at.isoformat(),
        size_bytes=row.size_bytes,
    )


# ── Endpoints ──────────────────────────────────────────────────────────


@router.get("/api/v1/sync/snapshots", response_model=SyncSnapshotListResponse)
def list_sync_snapshots(
    device_id: Optional[str] = Query(None),
    account: Account = Depends(get_current_account),
    db: Session = Depends(get_session),
) -> SyncSnapshotListResponse:
    stmt = (
        select(SyncSnapshot)
        .where(SyncSnapshot.account_id == account.id)
        .order_by(SyncSnapshot.created_at.desc())
        .limit(50)
    )
    if device_id is not None:
        stmt = stmt.where(SyncSnapshot.device_id == device_id.strip().lower())
    rows = list(db.scalars(stmt).all())
    return SyncSnapshotListResponse(snapshots=[_meta(r) for r in rows])


@router.get("/api/v1/sync/snapshots/{snapshot_id}", response_model=SyncSnapshotDetail)
def get_sync_snapshot(
    snapshot_id: int,
    account: Account = Depends(get_current_account),
    db: Session = Depends(get_session),
) -> SyncSnapshotDetail:
    row = _require_snapshot(snapshot_id, account, db)
    return SyncSnapshotDetail(
        id=row.id,
        device_id=row.device_id,
        created_at=row.created_at.isoformat(),
        size_bytes=row.size_bytes,
        payload=_decompress(row),
    )


@router.post(
    "/api/v1/sync/snapshots/{snapshot_id}/restore",
    response_model=ConfigSyncEntry,
)
def restore_sync_snapshot(
    snapshot_id: int,
    account: Account = Depends(get_current_account),
    db: Session = Depends(get_session),
) -> ConfigSyncEntry:
    """Return the snapshot payload in the same shape as GET /sync/config/{device_id}."""
    row = _require_snapshot(snapshot_id, account, db)
    payload = _decompress(row)
    return ConfigSyncEntry(
        device_id=row.device_id,
        updated_at=row.created_at.isoformat(),
        payload=payload,
    )


@router.delete(
    "/api/v1/sync/snapshots/{snapshot_id}", status_code=status.HTTP_204_NO_CONTENT
)
def delete_sync_snapshot(
    snapshot_id: int,
    account: Account = Depends(get_current_account),
    db: Session = Depends(get_session),
) -> None:
    row = _require_snapshot(snapshot_id, account, db)
    db.delete(row)


__all__ = ["router", "create_sync_snapshot"]
