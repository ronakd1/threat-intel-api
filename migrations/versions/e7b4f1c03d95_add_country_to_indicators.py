"""add country to indicators

Revision ID: e7b4f1c03d95
Revises: d5a9e3b72c18
Create Date: 2026-12-08 10:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


# revision identifiers, used by Alembic.
revision: str = 'e7b4f1c03d95'
down_revision: Union[str, Sequence[str], None] = 'd5a9e3b72c18'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('indicators', sa.Column('country', sqlmodel.sql.sqltypes.AutoString(), nullable=True))
    op.create_index(op.f('ix_indicators_country'), 'indicators', ['country'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_indicators_country'), table_name='indicators')
    op.drop_column('indicators', 'country')
