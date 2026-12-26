"""Link admin users to accounts and record the first SSO login.

Revision ID: d2b8e5a1c470
Revises: 4f7c1d2a9b30
Create Date: 2026-12-26 00:00:00.000000
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = "d2b8e5a1c470"
down_revision: Union[str, Sequence[str], None] = "4f7c1d2a9b30"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("accounts", sa.Column("sso_linked_at", sa.DateTime(), nullable=True))
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("account_id", sa.Integer(), nullable=True))
        batch.create_foreign_key(
            "fk_users_account_id",
            "accounts",
            ["account_id"],
            ["id"],
            ondelete="SET NULL",
        )


def downgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.drop_constraint("fk_users_account_id", type_="foreignkey")
        batch.drop_column("account_id")
    op.drop_column("accounts", "sso_linked_at")
