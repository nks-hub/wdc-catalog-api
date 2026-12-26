"""Snapshot service — versioned per-device config storage.

Responsibilities:
- Packing / unpacking payloads with storage tiering (inline JSON vs
  compressed blob) and optional envelope encryption.
- ``create_snapshot`` — append a new immutable row + move HEAD.
- ``get_head`` / ``set_head`` — restore is a HEAD pointer move.
- ``diff`` — RFC 6902 JSON Patch between two snapshots.
- ``list_snapshots`` — owner-scoped, paginated listing.
- ``purge_auto_older_than`` — retention runner entry point.

Storage thresholds (override via env):
- ``<= 64 KiB`` serialized JSON → inline ``payload_json`` (queryable).
- ``<= 2 MiB`` → zstd-compressed ``payload_blob`` (ACID, still in DB).
- > 2 MiB → future external object store; currently raises.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterator, Optional, Sequence

import zstandard as zstd
from cryptography.exceptions import InvalidTag
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import crypto as _crypto
from .db import AccountEncryptionKey, DeviceHead, DeviceSnapshot, GlobalPolicy


INLINE_THRESHOLD = int(os.environ.get("NKS_WDC_SNAP_INLINE_MAX", 64 * 1024))
BLOB_THRESHOLD = int(os.environ.get("NKS_WDC_SNAP_BLOB_MAX", 2 * 1024 * 1024))


class PayloadTooLarge(ValueError):
    """Raised when a snapshot exceeds the in-DB blob ceiling."""


class QuotaExceeded(PayloadTooLarge):
    """The account would go over ``GlobalPolicy.max_bytes_per_user``."""


@dataclass
class PackedPayload:
    column: str
    json_value: Optional[dict]
    blob_value: Optional[bytes]
    uri_value: Optional[str]
    compression: Optional[str]
    size_bytes: int
    checksum: str


def _canonical_bytes(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


ZSTD_LEVEL = int(os.environ.get("NKS_WDC_ZSTD_LEVEL", "6"))
"""Compression level for snapshot blobs.

Level 6 is the sweet spot: ~3× faster than level 10 on typical 100 KB
JSON configs with only ~3 % worse compression ratio. Bump via env when
storage cost dominates CPU.
"""


def pack_payload(
    payload: dict,
    *,
    account_id: Optional[int] = None,
    raw: Optional[bytes] = None,
) -> PackedPayload:
    """Choose the storage lane for ``payload``. ``raw`` is its canonical JSON
    when the caller has it already."""
    if raw is None:
        raw = _canonical_bytes(payload)
    checksum = hashlib.sha256(raw).hexdigest()
    if len(raw) <= INLINE_THRESHOLD:
        return PackedPayload(
            column="payload_json",
            json_value=payload,
            blob_value=None,
            uri_value=None,
            compression=None,
            size_bytes=len(raw),
            checksum=checksum,
        )
    # zstandard (de)compressor objects must not be shared between threads.
    compressed = zstd.ZstdCompressor(level=ZSTD_LEVEL).compress(raw)
    if len(compressed) <= BLOB_THRESHOLD:
        return PackedPayload(
            column="payload_blob",
            json_value=None,
            blob_value=compressed,
            uri_value=None,
            compression="zstd",
            size_bytes=len(compressed),
            checksum=checksum,
        )
    from . import blob_store

    if blob_store.is_configured():
        uri = blob_store.upload(compressed, account_id=account_id)
        return PackedPayload(
            column="blob_uri",
            json_value=None,
            blob_value=None,
            uri_value=uri,
            compression="zstd",
            size_bytes=len(compressed),
            checksum=checksum,
        )
    raise PayloadTooLarge(
        f"Snapshot {len(compressed)} bytes exceeds BLOB_THRESHOLD "
        f"{BLOB_THRESHOLD}; configure NKS_WDC_BLOB_S3_* to enable external storage."
    )


def unpack_payload(
    snap: DeviceSnapshot,
    *,
    db: Optional[Session] = None,
    passphrase: Optional[str] = None,
) -> dict:
    if snap.payload_json is not None:
        return snap.payload_json
    if snap.payload_blob is not None:
        raw = snap.payload_blob
    elif snap.blob_uri is not None:
        from . import blob_store

        raw = blob_store.download(snap.blob_uri)
    else:
        raise RuntimeError(f"Snapshot {snap.id} has no payload lane populated")
    if snap.encryption_kid:
        if db is None:
            raise RuntimeError("Cannot unpack encrypted snapshot without a DB session")
        raw = _decrypt_with_kid(
            db,
            snap.encryption_kid,
            snap.account_id,
            raw,
            passphrase=passphrase,
        )
    if snap.compression == "zstd":
        raw = zstd.ZstdDecompressor().decompress(raw)
    return json.loads(raw)


# ── Encryption helpers ─────────────────────────────────────────────────


def _active_key(
    db: Session, account_id: int, *, passphrase: Optional[str] = None
) -> AccountEncryptionKey:
    """Return (or lazily create) the active encryption key for the account.

    When ``passphrase`` is provided the key is stored as Variant B
    (``kek_source='password-derived'``) and every subsequent use MUST
    supply the same passphrase — the server cannot unwrap it otherwise.
    When absent, fallback to the master-key (KMS/env) Variant A.
    """
    filters = [
        AccountEncryptionKey.account_id == account_id,
        AccountEncryptionKey.retired_at.is_(None),
    ]
    if passphrase is not None:
        filters.append(AccountEncryptionKey.kek_source == "password-derived")
    else:
        filters.append(AccountEncryptionKey.kek_source != "password-derived")
    row = db.scalar(
        select(AccountEncryptionKey)
        .where(*filters)
        .order_by(AccountEncryptionKey.created_at.desc())
        .limit(1)
    )
    if row is not None:
        return row

    dek = _crypto.generate_dek()
    salt = os.urandom(16)
    if passphrase is not None:
        # Enforce the current length policy only when *minting* a new
        # key. Reuse of an existing passphrase-derived key lives in the
        # ``row is not None`` short-circuit above and doesn't hit this
        # branch, so users on older 8-char passphrases aren't evicted.
        _crypto.validate_passphrase_for_encrypt(passphrase)
        kek = _crypto.derive_key_from_passphrase(passphrase, salt)
        wrapped_core = _crypto.wrap_dek_with_kek(dek, kek, account_id)
        kek_source = "password-derived"
    else:
        wrapped_core = _crypto.wrap_dek(dek, account_id, salt)
        kek_source = (
            "dev-ephemeral"
            if os.environ.get("NKS_WDC_CATALOG_DEV") == "1"
            else "master"
        )
    kid = uuid.uuid4().hex
    row = AccountEncryptionKey(
        kid=kid,
        account_id=account_id,
        wrapped_dek=_pack_wrapped_dek(wrapped_core, salt),
        wrap_algo="aes-256-gcm",
        kek_source=kek_source,
    )
    # Partial unique index on (account_id, kek_source) WHERE retired_at
    # IS NULL makes the race between two concurrent snapshot creations
    # visible as an IntegrityError on the losing transaction. Instead of
    # bubbling the 500, retry the SELECT inside a SAVEPOINT — the winner
    # has committed its row by now and the loser reuses it.
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
    except IntegrityError:
        existing = db.scalar(select(AccountEncryptionKey).where(*filters).limit(1))
        if existing is None:
            raise
        return existing
    return row


# ── Wrapped DEK binary format ──────────────────────────────────────────
# v1: ``b"v1" + uint32_be(len_wrapped) + wrapped + salt`` — explicit
# length prefix eliminates the old ``||SALT||`` separator which could
# collide with random GCM ciphertext bytes (~1 in 7.2e16 per row).
# Legacy rows without the ``v1`` magic keep working via the partition
# fallback branch in ``_unpack_wrapped_dek``.

_WRAPPED_DEK_MAGIC = b"v1"
_LEGACY_SEP = b"||SALT||"


def _pack_wrapped_dek(wrapped: bytes, salt: bytes) -> bytes:
    return _WRAPPED_DEK_MAGIC + len(wrapped).to_bytes(4, "big") + wrapped + salt


def _unpack_wrapped_dek(blob: bytes) -> tuple[bytes, bytes]:
    if blob.startswith(_WRAPPED_DEK_MAGIC):
        body = blob[len(_WRAPPED_DEK_MAGIC) :]
        n = int.from_bytes(body[:4], "big")
        return body[4 : 4 + n], body[4 + n :]
    # Legacy rows written before the v1 magic — fall back to the old
    # separator-based partition. New writes always go through the
    # length-prefixed format, so this branch is read-only.
    wrapped, _, salt = blob.partition(_LEGACY_SEP)
    return wrapped, salt


def _unwrap(row: AccountEncryptionKey, *, passphrase: Optional[str] = None) -> bytes:
    wrapped, salt = _unpack_wrapped_dek(row.wrapped_dek)
    if row.kek_source == "password-derived":
        if not passphrase:
            raise PermissionError(
                "Snapshot was encrypted with a passphrase; supply X-WDC-Passphrase"
            )
        try:
            kek = _crypto.derive_key_from_passphrase(passphrase, salt)
            return _crypto.unwrap_dek_with_kek(wrapped, kek, row.account_id)
        except (InvalidTag, ValueError) as exc:
            raise PermissionError("Wrong snapshot passphrase") from exc
    return _crypto.unwrap_dek(wrapped, row.account_id, salt)


def _aad_for(account_id: Optional[int], kid: str) -> bytes:
    """Build the AAD string pinning a ciphertext to (account, kid).

    Including ``kid`` means a ciphertext encrypted under DEK A cannot be
    spliced onto a row that points at DEK B within the same account —
    defence-in-depth against DEK rotation foot-guns.
    """
    return f"nks-wdc-snapshot-{account_id or 0}-{kid}".encode("ascii")


def _decrypt_with_kid(
    db: Session,
    kid: str,
    account_id: Optional[int],
    ciphertext: bytes,
    *,
    passphrase: Optional[str] = None,
) -> bytes:
    row = db.get(AccountEncryptionKey, kid)
    if row is None:
        raise RuntimeError(f"Encryption key {kid} no longer exists")
    dek = _unwrap(row, passphrase=passphrase)
    # Try the new AAD (kid-pinned) first, fall back to the legacy shape
    # on InvalidTag so snapshots written before this change still decrypt.
    try:
        return _crypto.decrypt_payload(ciphertext, dek, aad=_aad_for(account_id, kid))
    except InvalidTag:
        legacy_aad = f"nks-wdc-snapshot-{account_id or 0}".encode("ascii")
        return _crypto.decrypt_payload(ciphertext, dek, aad=legacy_aad)


def create_snapshot(
    db: Session,
    *,
    device_id: str,
    account_id: Optional[int],
    payload: dict,
    kind: str = "auto",
    label: Optional[str] = None,
    created_by_ip: Optional[str] = None,
    encrypt: bool = False,
    passphrase: Optional[str] = None,
    advance_head: bool = True,
) -> DeviceSnapshot:
    """Append a snapshot and, unless told otherwise, advance HEAD to it.

    Identical-payload syncs reuse the existing HEAD (dedup) *unless* a
    label is provided — labeled snapshots always allocate a new row so
    operators can mark known-good points before upgrades.

    When ``encrypt=True`` (and ``account_id`` is present) the payload is
    zstd-compressed then AES-GCM encrypted with the account's active DEK.
    The envelope ``(nonce || ciphertext)`` lives in ``payload_blob`` and
    ``encryption_kid`` pins which DEK unwraps it.
    """
    # Cheap path: hash the canonical JSON before we spend CPU on zstd.
    # If the HEAD already matches + we're not taking the labeled branch
    # and not encrypting, we can skip the whole pack/compress dance.
    raw = _canonical_bytes(payload)
    checksum = hashlib.sha256(raw).hexdigest()

    head = get_head(db, device_id)
    if (
        head is not None
        and head.checksum == checksum
        and label is None
        and not (encrypt or passphrase)
    ):
        return head

    encryption_kid: Optional[str] = None
    if (encrypt or passphrase) and account_id is not None:
        key_row = _active_key(db, account_id, passphrase=passphrase)
        encryption_kid = key_row.kid
        dek = _unwrap(key_row, passphrase=passphrase)
        envelope = _crypto.encrypt_payload(
            zstd.ZstdCompressor(level=10).compress(raw),
            dek,
            aad=_aad_for(account_id, encryption_kid),
        )
        packed = PackedPayload(
            column="payload_blob",
            json_value=None,
            blob_value=envelope,
            uri_value=None,
            compression="zstd",
            size_bytes=len(envelope),
            checksum=checksum,
        )
    else:
        packed = pack_payload(payload, account_id=account_id, raw=raw)
    _check_quota(db, account_id, packed.size_bytes)

    snap = DeviceSnapshot(
        device_id=device_id,
        account_id=account_id,
        label=label,
        kind=kind,
        size_bytes=packed.size_bytes,
        payload_json=packed.json_value,
        payload_blob=packed.blob_value,
        blob_uri=packed.uri_value,
        checksum=packed.checksum,
        compression=packed.compression,
        encryption_kid=encryption_kid,
        parent_snapshot_id=head.id if head else None,
        created_by_ip=created_by_ip,
    )
    db.add(snap)
    db.flush()
    if advance_head:
        set_head(db, device_id, snap.id, updated_by=kind)
    try:
        from .observability import SNAPSHOTS_CREATED

        SNAPSHOTS_CREATED.labels(kind=kind).inc()
    except Exception:
        pass  # metrics are optional — never fail a write because of them
    return snap


def _check_quota(db: Session, account_id: Optional[int], extra_bytes: int) -> None:
    policy = db.get(GlobalPolicy, 1)
    limit = policy.max_bytes_per_user if policy is not None else None
    if limit is None or account_id is None:
        return
    used = db.scalar(
        select(func.sum(DeviceSnapshot.size_bytes)).where(
            DeviceSnapshot.account_id == account_id
        )
    )
    if (used or 0) + extra_bytes > limit:
        raise QuotaExceeded(
            f"Snapshot storage limit reached: {used or 0} of {limit} bytes used"
        )


def copy_snapshot(
    db: Session, source: DeviceSnapshot, *, kind: str, label: str
) -> DeviceSnapshot:
    """Duplicate a snapshot as stored, so an encrypted one stays encrypted.
    Leaves HEAD alone."""
    uri = source.blob_uri
    if uri is not None:
        from . import blob_store

        uri = blob_store.upload(blob_store.download(uri), account_id=source.account_id)
    snap = DeviceSnapshot(
        device_id=source.device_id,
        account_id=source.account_id,
        label=label,
        kind=kind,
        size_bytes=source.size_bytes,
        payload_json=source.payload_json,
        payload_blob=source.payload_blob,
        blob_uri=uri,
        checksum=source.checksum,
        compression=source.compression,
        encryption_kid=source.encryption_kid,
        parent_snapshot_id=source.id,
    )
    db.add(snap)
    db.flush()
    return snap


def set_head(
    db: Session, device_id: str, snapshot_id: int, *, updated_by: str = "sync"
) -> DeviceHead:
    row = db.get(DeviceHead, device_id)
    if row is None:
        row = DeviceHead(
            device_id=device_id,
            current_snapshot_id=snapshot_id,
            updated_by=updated_by,
        )
        db.add(row)
    else:
        row.current_snapshot_id = snapshot_id
        row.updated_by = updated_by
    db.flush()
    return row


def get_head(db: Session, device_id: str) -> Optional[DeviceSnapshot]:
    row = db.get(DeviceHead, device_id)
    if row is None:
        return None
    return db.get(DeviceSnapshot, row.current_snapshot_id)


def list_snapshots(
    db: Session,
    *,
    device_id: str,
    account_id: Optional[int],
    kind: Optional[str] = None,
    label_like: Optional[str] = None,
    offset: int = 0,
    limit: int = 50,
) -> tuple[list[DeviceSnapshot], int]:
    """One page (at most 200 rows, newest first) and the total count."""
    stmt = select(DeviceSnapshot).where(
        DeviceSnapshot.device_id == device_id,
        DeviceSnapshot.account_id == account_id,
    )
    if kind:
        stmt = stmt.where(DeviceSnapshot.kind == kind)
    if label_like:
        # Escape SQL LIKE wildcards inside user input so ``%foo%`` matches
        # the literal substring, not arbitrary wildcard positions.
        safe = label_like.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        stmt = stmt.where(DeviceSnapshot.label.like(f"%{safe}%", escape="\\"))
    page_size = max(1, min(limit, 200))
    page_off = max(0, offset)
    rows = list(
        db.scalars(
            stmt.order_by(DeviceSnapshot.created_at.desc(), DeviceSnapshot.id.desc())
            .offset(page_off)
            .limit(page_size)
        ).all()
    )
    # Skip the count round-trip when we already know the full size: page
    # 1 returned fewer rows than its limit, so nothing follows.
    if page_off == 0 and len(rows) < page_size:
        total = len(rows)
    else:
        from .db import count_query

        total = count_query(db, stmt)
    return rows, total


def iter_snapshots(
    db: Session, *, device_id: str, account_id: Optional[int]
) -> Iterator[DeviceSnapshot]:
    """Every snapshot of a device, newest first, loaded page by page."""
    offset = 0
    while True:
        rows, _ = list_snapshots(
            db, device_id=device_id, account_id=account_id, offset=offset, limit=200
        )
        yield from rows
        if len(rows) < 200:
            return
        offset += len(rows)


def export_envelope(snap: DeviceSnapshot, payload: dict) -> dict:
    """The file format accepted by the import endpoints."""
    return {
        "schema": "nks-wdc-snapshot-v1",
        "id": snap.id,
        "device_id": snap.device_id,
        "created_at": snap.created_at.isoformat() if snap.created_at else None,
        "label": snap.label,
        "kind": snap.kind,
        "checksum": snap.checksum,
        "payload": payload,
    }


def diff(
    a: DeviceSnapshot,
    b: DeviceSnapshot,
    *,
    db: Optional[Session] = None,
    passphrase: Optional[str] = None,
) -> list[dict]:
    """RFC 6902 JSON Patch going *from* ``a`` *to* ``b``."""
    import jsonpatch

    payload_a = unpack_payload(a, db=db, passphrase=passphrase)
    payload_b = unpack_payload(b, db=db, passphrase=passphrase)
    return list(jsonpatch.make_patch(payload_a, payload_b).patch)


def purge_auto_older_than(
    db: Session,
    *,
    account_id: int,
    keep_last_n: int = 30,
    auto_expire_days: Optional[int] = None,
    keep_labeled: bool = True,
    max_total_bytes: Optional[int] = None,
    device_id: Optional[str] = None,
    exclude_devices: Sequence[str] = (),
) -> int:
    """Delete auto snapshots over the per-device count, past their age, or
    over ``max_total_bytes``. The HEAD of a device is never deleted.

    Scope is the whole account minus ``exclude_devices``, or one ``device_id``.
    All snapshots in scope count toward ``max_total_bytes``; only auto ones are
    deleted to get below it, oldest first.
    """
    from sqlalchemy import delete as sql_delete

    from . import blob_store

    scope = [DeviceSnapshot.account_id == account_id]
    if device_id is not None:
        scope.append(DeviceSnapshot.device_id == device_id)
    if exclude_devices:
        scope.append(DeviceSnapshot.device_id.not_in(exclude_devices))
    purgeable = [*scope, DeviceSnapshot.kind == "auto"]
    if keep_labeled:
        purgeable.append(DeviceSnapshot.label.is_(None))

    newest_first = (DeviceSnapshot.created_at.desc(), DeviceSnapshot.id.desc())
    rank = func.row_number().over(
        partition_by=DeviceSnapshot.device_id, order_by=newest_first
    )
    heads = set(
        db.scalars(
            select(DeviceHead.current_snapshot_id)
            .join(DeviceSnapshot, DeviceSnapshot.id == DeviceHead.current_snapshot_id)
            .where(*scope)
        )
    )
    candidates = [
        row
        for row in db.execute(
            select(
                DeviceSnapshot.id,
                DeviceSnapshot.blob_uri,
                DeviceSnapshot.created_at,
                DeviceSnapshot.size_bytes,
                rank.label("rank"),
            )
            .where(*purgeable)
            .order_by(*newest_first)
        )
        if row.id not in heads
    ]

    cutoff = None
    if auto_expire_days is not None:
        cutoff = (
            datetime.now(timezone.utc) - timedelta(days=auto_expire_days)
        ).replace(tzinfo=None)
    doomed, kept = [], []
    for row in candidates:
        expired = cutoff is not None and row.created_at <= cutoff
        (doomed if row.rank > keep_last_n or expired else kept).append(row)

    if max_total_bytes is not None:
        total = (
            db.scalar(select(func.sum(DeviceSnapshot.size_bytes)).where(*scope)) or 0
        ) - sum(row.size_bytes for row in doomed)
        while kept and total > max_total_bytes:
            oldest = kept.pop()
            doomed.append(oldest)
            total -= oldest.size_bytes

    # SQLite allows 999 bound parameters per statement by default.
    ids = [row.id for row in doomed]
    for i in range(0, len(ids), 500):
        db.execute(
            sql_delete(DeviceSnapshot).where(DeviceSnapshot.id.in_(ids[i : i + 500]))
        )
    db.flush()
    for row in doomed:
        if row.blob_uri:
            blob_store.delete_or_log(row.blob_uri)
    return len(ids)


__all__ = [
    "PackedPayload",
    "PayloadTooLarge",
    "QuotaExceeded",
    "copy_snapshot",
    "pack_payload",
    "unpack_payload",
    "create_snapshot",
    "set_head",
    "get_head",
    "list_snapshots",
    "diff",
    "purge_auto_older_than",
]
