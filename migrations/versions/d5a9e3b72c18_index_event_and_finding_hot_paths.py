"""index event and finding hot paths

Revision ID: d5a9e3b72c18
Revises: c8f2d4e61a37
Create Date: 2026-12-08 10:20:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd5a9e3b72c18'
down_revision: Union[str, Sequence[str], None] = 'c8f2d4e61a37'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_index('ix_normalized_events_event_time', 'normalized_events', ['event_time'])
    op.create_index('ix_normalized_events_source_event_time', 'normalized_events', ['source', 'event_time'])
    op.create_index('ix_normalized_events_hostname_event_time', 'normalized_events', ['hostname', 'event_time'])
    op.create_index('ix_normalized_events_identity_id_event_time', 'normalized_events', ['identity_id', 'event_time'])
    op.create_index('ix_findings_status_created_at', 'findings', ['status', 'created_at'])
    op.create_index('ix_findings_occurred_at', 'findings', ['occurred_at'])
    op.create_index('ix_findings_evidence_event_ids', 'findings', ['evidence_event_ids'], postgresql_using='gin')


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index('ix_findings_evidence_event_ids', table_name='findings')
    op.drop_index('ix_findings_occurred_at', table_name='findings')
    op.drop_index('ix_findings_status_created_at', table_name='findings')
    op.drop_index('ix_normalized_events_identity_id_event_time', table_name='normalized_events')
    op.drop_index('ix_normalized_events_hostname_event_time', table_name='normalized_events')
    op.drop_index('ix_normalized_events_source_event_time', table_name='normalized_events')
    op.drop_index('ix_normalized_events_event_time', table_name='normalized_events')
