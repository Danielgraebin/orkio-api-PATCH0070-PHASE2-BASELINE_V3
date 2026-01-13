"""pgvector optional (no-op safe)

Revision ID: 0002_pgvector_optional
Revises: 0001_phase2_init
Create Date: 2026-01-13
"""

from alembic import op
from sqlalchemy import text

revision = "0002_pgvector_optional"
down_revision = "0001_phase2_init"
branch_labels = None
depends_on = None


def _available(conn) -> bool:
    try:
        row = conn.execute(text("SELECT 1 FROM pg_available_extensions WHERE name='vector' LIMIT 1")).fetchone()
        return bool(row)
    except Exception:
        return False


def upgrade():
    conn = op.get_bind()
    if not _available(conn):
        return
    # Critical: avoid aborting Alembic transaction on managed DBs. Use autocommit + swallow errors.
    try:
        with op.get_context().autocommit_block():
            op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    except Exception:
        return


def downgrade():
    # Do not drop extensions in managed DBs.
    return
