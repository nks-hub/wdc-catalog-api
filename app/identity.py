"""Links admin-UI users and SSO identities to ``Account`` rows.

A ``User`` is the login name of an admin session; the ``Account`` behind it
carries the role, 2FA and devices. The link is ``users.account_id``, set at SSO
login from the exact e-mail in the ID token. It is never guessed from an
e-mail's local part: anyone can register ``admin@their-own-domain``.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from datetime import datetime, timezone

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from .auth import hash_password, verify_password
from .db import (
    Account,
    AdminSession,
    AuditEvent,
    DeviceConfig,
    PersonalAccessToken,
    User,
)
from .device_store import delete_device
from .roles import Role

PLACEHOLDER_DOMAIN = "admin.local"


class SSOAccessDenied(Exception):
    """The identity is valid but its local account is disabled."""


def is_active(account: Account) -> bool:
    return account.suspended_at is None and account.role != Role.readonly.value


def can_use_admin_ui(account: Account) -> bool:
    return is_active(account) and Role(account.role).implies(Role.admin)


def get_user(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(User.username == username))


def paired_account(db: Session, username: str) -> Account | None:
    """The linked account, or the ``<username>@admin.local`` placeholder of a
    user who never signed in through SSO."""
    user = get_user(db, username)
    if user is not None and user.account_id is not None:
        return db.get(Account, user.account_id)
    return db.scalar(
        select(Account).where(Account.email == f"{username}@{PLACEHOLDER_DOMAIN}")
    )


def ensure_paired_account(db: Session, username: str) -> Account:
    """``paired_account``, creating the placeholder on first use."""
    account = paired_account(db, username)
    if account is not None:
        return account
    bootstrap = os.environ.get("NKS_WDC_CATALOG_ADMIN_USER", "admin")
    account = Account(
        email=f"{username}@{PLACEHOLDER_DOMAIN}",
        password_hash=hash_password(secrets.token_urlsafe(32)),
        role=(Role.owner if username == bootstrap else Role.admin).value,
    )
    db.add(account)
    db.flush()
    return account


def delete_account(db: Session, account: Account) -> None:
    """Delete an account with its devices and admin login. Without this the
    devices would stay unowned and open to whoever pushes their id next."""
    for device in db.scalars(
        select(DeviceConfig).where(DeviceConfig.user_id == account.id)
    ):
        delete_device(db, device)
    # users.account_id has no foreign key in databases upgraded by ALTER TABLE.
    db.execute(delete(User).where(User.account_id == account.id))
    db.delete(account)
    db.flush()


def replace_known_placeholder_passwords(db: Session) -> int:
    """Placeholder accounts used to be created with a password that is in the
    public source code. Returns the number of accounts changed."""
    changed = 0
    placeholders = select(Account).where(
        Account.email.endswith(f"@{PLACEHOLDER_DOMAIN}")
    )
    for account in db.scalars(placeholders):
        if verify_password("unused-session-only", account.password_hash):
            account.password_hash = hash_password(secrets.token_urlsafe(32))
            changed += 1
    return changed


def revoke_admin_sessions(db: Session, account: Account) -> None:
    db.execute(
        update(AdminSession)
        .where(
            AdminSession.user_id.in_(
                select(User.id).where(User.account_id == account.id)
            ),
            AdminSession.revoked_at.is_(None),
        )
        .values(revoked_at=datetime.now(timezone.utc))
    )


def sso_account(db: Session, email: str, *, is_admin: bool) -> Account:
    """Return the account for a verified SSO e-mail, creating it when missing.

    The IdP decides about the admin role only: ``owner`` stays, and roles
    assigned by hand (support, operator) survive a login without the group.
    """
    now = datetime.now(timezone.utc)
    account = db.scalar(select(Account).where(Account.email == email))
    if account is None:
        account = Account(
            email=email,
            password_hash=hash_password(secrets.token_urlsafe(32)),
            role=(Role.admin if is_admin else Role.user).value,
            sso_linked_at=now,
        )
        db.add(account)
        db.flush()
    if not is_active(account):
        raise SSOAccessDenied(f"account {account.id} is disabled")
    if account.sso_linked_at is None:
        if not _signed_in_by_sso_before(db, email):
            _drop_local_credentials(db, account)
        account.sso_linked_at = now
    if account.role != Role.owner.value:
        if is_admin:
            account.role = Role.admin.value
        elif account.role == Role.admin.value:
            account.role = Role.user.value
    if not can_use_admin_ui(account):
        revoke_admin_sessions(db, account)
    account.last_login_at = now
    db.flush()
    return account


def _sso_logins(db: Session):
    return select(AuditEvent).where(AuditEvent.action == "login.sso")


def _signed_in_by_sso_before(db: Session, email: str) -> bool:
    return any(
        (event.detail or {}).get("email") == email
        for event in db.scalars(_sso_logins(db))
    )


def _drop_local_credentials(db: Session, account: Account) -> None:
    """Registration does not verify the e-mail, so a password set before the
    first SSO login may belong to somebody else."""
    account.password_hash = hash_password(secrets.token_urlsafe(32))
    account.token_version += 1
    account.totp_enabled = False
    account.totp_secret = None
    account.totp_recovery_hashes = None
    db.execute(
        update(PersonalAccessToken)
        .where(
            PersonalAccessToken.account_id == account.id,
            PersonalAccessToken.revoked_at.is_(None),
        )
        .values(revoked_at=datetime.now(timezone.utc))
    )


def sso_user(db: Session, account: Account) -> User:
    """Return the admin-UI user linked to ``account``, creating it when missing."""
    user = db.scalar(select(User).where(User.account_id == account.id))
    if user is not None:
        return user
    local = account.email.split("@", 1)[0]
    username = re.sub(r"[^a-zA-Z0-9_.-]+", "", local).lower()[:48] or "sso-user"
    user = get_user(db, username)
    if user is not None and not _is_unlinked_sso_user(db, user, account.email):
        digest = hashlib.sha256(account.email.encode("utf-8")).hexdigest()[:12]
        username = f"{username}-{digest}"
        user = None
    if user is None:
        user = User(
            username=username, password_hash=hash_password(secrets.token_urlsafe(32))
        )
        db.add(user)
    user.account_id = account.id
    db.flush()
    return user


def _is_unlinked_sso_user(db: Session, user: User, email: str) -> bool:
    """True for a user created by an SSO login of the same person before
    ``users.account_id`` existed."""
    if user.account_id is not None:
        return False
    logins = _sso_logins(db).where(
        AuditEvent.resource_type == "user", AuditEvent.resource_id == str(user.id)
    )
    return any((e.detail or {}).get("email") == email for e in db.scalars(logins))
