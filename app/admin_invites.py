"""Admin-issued signed invite tokens with pre-assigned role.

An admin (or owner) mints a signed invite carrying {email, role, exp}.
The invitee hits ``POST /api/v1/auth/accept-invite`` with the token +
chosen password; we verify the signature + expiry, create the Account,
honour the role restriction rules from ``admin_users.change_role``, and
return a fresh JWT.

We re-use the session signer (`app.auth._signer`) so there's only one
secret to rotate. Tokens are opaque URL-safe strings carrying the
base64-encoded payload separated by `.`.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from fastapi.responses import Response as _FastAPIResponse

from . import audit, idempotency
from .auth import _secret_key, hash_password
from .db import Account, ConsumedInvite, get_session
from .devices import create_token
from .permissions import require_role
from .ratelimit import limiter
from .roles import Role

admin_router = APIRouter(prefix="/api/v1/admin/invites", tags=["admin:invites"])
public_router = APIRouter(prefix="/api/v1/auth", tags=["accounts", "devices"])

INVITE_SALT = "nks-wdc-invite-v1"
DEFAULT_INVITE_TTL_HOURS = 48


def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_secret_key(), salt=INVITE_SALT)


# ── Schemas ─────────────────────────────────────────────────────────────


class CreateInviteRequest(BaseModel):
    email: str = Field(..., max_length=128)
    role: Role = Role.user
    ttl_hours: int = Field(DEFAULT_INVITE_TTL_HOURS, ge=1, le=168)


class CreateInviteResponse(BaseModel):
    token: str
    email: str
    role: str
    expires_at: str


class AcceptInviteRequest(BaseModel):
    token: str
    password: str = Field(..., min_length=8, max_length=128)


class AcceptInviteResponse(BaseModel):
    token: str
    email: str
    role: str


def mint_invite(
    db: Session,
    request: Request,
    caller: Account,
    *,
    email: str,
    role: Role,
    ttl_hours: int,
) -> CreateInviteResponse:
    """Sign and audit an invite. Only ``owner`` may invite another owner."""
    email = email.strip().lower()
    if "@" not in email or len(email) < 5:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid email")
    if role == Role.owner and Role(caller.role) != Role.owner:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Only owners can invite a new owner"
        )
    if db.scalar(select(Account).where(Account.email == email)):
        raise HTTPException(
            status.HTTP_409_CONFLICT, "An account with that email already exists"
        )
    expires = datetime.now(timezone.utc) + timedelta(hours=ttl_hours)
    token = _serializer().dumps(
        {
            "email": email,
            "role": role.value,
            "nonce": uuid.uuid4().hex,
            # The signer only knows the 168 h maximum, not the chosen TTL.
            "exp": int(expires.timestamp()),
        }
    )
    audit.emit(
        db,
        actor=caller,
        action="invite.created",
        request=request,
        resource_type="invite",
        resource_id=email,
        detail={"role": role.value, "expires_at": expires.isoformat()},
    )
    return CreateInviteResponse(
        token=token, email=email, role=role.value, expires_at=expires.isoformat()
    )


# ── Admin endpoints ─────────────────────────────────────────────────────


@admin_router.post("")
def create_invite(
    body: CreateInviteRequest,
    request: Request,
    caller: Account = Depends(require_role(Role.admin)),
    db: Session = Depends(get_session),
) -> _FastAPIResponse:
    """Mint a signed invite token. Only ``owner`` may invite another owner.
    Honours ``Idempotency-Key`` so a retried invite doesn't mint two
    distinct tokens for the same email (only the first succeeds; the
    second would 409 on email-already-exists anyway, but replay is
    cleaner)."""
    cached = idempotency.replay_if_present(db, request, caller, body=body)
    if cached is not None:
        return cached

    invite = mint_invite(
        db, request, caller, email=body.email, role=body.role, ttl_hours=body.ttl_hours
    )
    return idempotency.wrap_json(
        db,
        request,
        caller,
        invite.model_dump(),
        status_code=status.HTTP_200_OK,
        request_body=body,
    )


# ── Public accept endpoint ──────────────────────────────────────────────


@public_router.post("/accept-invite", response_model=AcceptInviteResponse)
@limiter.limit("10/hour")
def accept_invite(
    request: Request,
    body: AcceptInviteRequest,
    db: Session = Depends(get_session),
) -> AcceptInviteResponse:
    """Create an account from a valid invite token."""
    # Outer cap guards against signer fallbacks for legacy tokens with no
    # embedded ``exp``; the inner ``exp`` enforces the admin-chosen TTL
    # for new tokens.
    max_age = 168 * 3600  # matches upper bound on ttl_hours
    try:
        payload = _serializer().loads(body.token, max_age=max_age)
    except SignatureExpired:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invite has expired")
    except BadSignature:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invite is invalid")

    exp_claim = payload.get("exp")
    if exp_claim is not None:
        try:
            exp_dt = datetime.fromtimestamp(int(exp_claim), tz=timezone.utc)
        except (TypeError, ValueError, OSError):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invite is invalid")
        if exp_dt <= datetime.now(timezone.utc):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invite has expired")

    nonce = payload.get("nonce")
    if nonce and db.get(ConsumedInvite, nonce) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Invite has already been used")

    email = str(payload.get("email", "")).strip().lower()
    try:
        role = Role(payload.get("role", "user"))
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invite has unknown role")

    if db.scalar(select(Account).where(Account.email == email)):
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Account already exists — log in instead"
        )

    account = Account(
        email=email,
        password_hash=hash_password(body.password),
        role=role.value,
    )
    db.add(account)
    db.flush()
    if nonce:
        db.add(ConsumedInvite(nonce=nonce, email=email, account_id=account.id))
    account.last_login_at = datetime.now(timezone.utc)
    audit.emit(
        db,
        actor=None,
        action="invite.accepted",
        request=request,
        resource_type="account",
        resource_id=account.id,
        detail={"email": email, "role": role.value},
    )
    token = create_token(account.id, email, token_version=account.token_version)
    return AcceptInviteResponse(token=token, email=email, role=role.value)


__all__ = ["admin_router", "public_router"]
