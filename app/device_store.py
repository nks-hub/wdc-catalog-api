"""Writes to ``device_configs`` that must keep the history tables in step."""

from __future__ import annotations

import gzip
import json
import logging
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from . import blob_store, snapshots
from .db import DeviceConfig, DeviceHead, DeviceSnapshot, SyncSnapshot

log = logging.getLogger(__name__)

KEEP_PER_DEVICE = 10


def create_sync_snapshot(
    db: Session,
    *,
    device_id: str,
    account_id: int,
    payload: dict,
) -> SyncSnapshot:
    """Insert a gzipped SyncSnapshot and keep the newest 10 per device."""
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    compressed = gzip.compress(raw, compresslevel=6)
    snap = SyncSnapshot(
        device_id=device_id,
        account_id=account_id,
        size_bytes=len(compressed),
        content_gzip=compressed,
    )
    db.add(snap)
    db.flush()
    outdated = (
        select(SyncSnapshot.id)
        .where(
            SyncSnapshot.device_id == device_id,
            SyncSnapshot.account_id == account_id,
        )
        .order_by(SyncSnapshot.created_at.desc(), SyncSnapshot.id.desc())
        .offset(KEEP_PER_DEVICE)
    )
    ids = db.scalars(outdated).all()
    if ids:
        db.execute(delete(SyncSnapshot).where(SyncSnapshot.id.in_(ids)))
    return snap


def replace_payload(db: Session, device: DeviceConfig, payload: dict) -> None:
    """Overwrite the current config, keeping the previous one for rollback."""
    if device.payload and device.user_id is not None:
        create_sync_snapshot(
            db,
            device_id=device.device_id,
            account_id=device.user_id,
            payload=device.payload,
        )
    device.payload = payload
    device.updated_at = datetime.now(timezone.utc)
    db.flush()


def record_version(db: Session, device: DeviceConfig) -> None:
    """Add the current config to the versioned history. A push must succeed
    even when the history is full or the config is too big for it."""
    try:
        snapshots.create_snapshot(
            db,
            device_id=device.device_id,
            account_id=device.user_id,
            payload=device.payload or {},
        )
    except snapshots.PayloadTooLarge as exc:
        log.warning("no snapshot for device=%s: %s", device.device_id, exc)


def restore_snapshot(
    db: Session,
    device: DeviceConfig,
    target: DeviceSnapshot,
    *,
    updated_by: str,
    passphrase: Optional[str] = None,
) -> Optional[int]:
    """Make ``target`` the current config and HEAD. Returns the old HEAD id."""
    payload = snapshots.unpack_payload(target, db=db, passphrase=passphrase)
    head = snapshots.get_head(db, device.device_id)
    if head is not None and head.id != target.id:
        snapshots.copy_snapshot(
            db, head, kind="pre_restore", label=f"pre-restore-to-#{target.id}"
        )
    replace_payload(db, device, payload)
    snapshots.set_head(db, device.device_id, target.id, updated_by=updated_by)
    return head.id if head is not None else None


def delete_device(db: Session, device: DeviceConfig) -> None:
    """Delete a device with its snapshots. HEAD goes first: its reference to
    the snapshot is ``ON DELETE RESTRICT``."""
    device_id = device.device_id
    uris = db.scalars(
        select(DeviceSnapshot.blob_uri).where(
            DeviceSnapshot.device_id == device_id, DeviceSnapshot.blob_uri.is_not(None)
        )
    ).all()
    db.execute(delete(DeviceHead).where(DeviceHead.device_id == device_id))
    db.execute(delete(DeviceSnapshot).where(DeviceSnapshot.device_id == device_id))
    db.delete(device)
    db.flush()
    for uri in uris:
        blob_store.delete_or_log(uri)
