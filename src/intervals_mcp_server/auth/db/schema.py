from pathlib import Path

from sqlalchemy import create_engine, event

from intervals_mcp_server.auth.db.database import SQLITE_BUSY_TIMEOUT_SECONDS, enable_wal
from intervals_mcp_server.auth.db.tables import Base


def create_schema(db_path: str) -> None:
    """Create the database file at ``db_path`` (if needed) and any missing tables."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(
        f"sqlite:///{db_path}", connect_args={"timeout": SQLITE_BUSY_TIMEOUT_SECONDS}
    )
    event.listen(engine, "connect", enable_wal)
    try:
        Base.metadata.create_all(engine)
    finally:
        engine.dispose()
