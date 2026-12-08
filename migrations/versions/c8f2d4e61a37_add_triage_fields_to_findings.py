"""add triage fields to findings

Revision ID: c8f2d4e61a37
Revises: b3e1c7a90d21
Create Date: 2026-12-08 10:10:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


# revision identifiers, used by Alembic.
revision: str = 'c8f2d4e61a37'
down_revision: Union[str, Sequence[str], None] = 'b3e1c7a90d21'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('findings', sa.Column('status', sqlmodel.sql.sqltypes.AutoString(), nullable=False, server_default='open'))
    op.add_column('findings', sa.Column('assigned_user_id', sa.Integer(), nullable=True))
    op.add_column('findings', sa.Column('updated_at', sqlmodel.sql.sqltypes.UTCDateTime(), nullable=False, server_default=sa.func.now()))
    op.create_foreign_key('findings_assigned_user_id_fkey', 'findings', 'user', ['assigned_user_id'], ['id'])


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_constraint('findings_assigned_user_id_fkey', 'findings', type_='foreignkey')
    op.drop_column('findings', 'updated_at')
    op.drop_column('findings', 'assigned_user_id')
    op.drop_column('findings', 'status')
