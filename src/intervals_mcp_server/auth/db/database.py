"""
SQLAlchemy connection handling for the hosted-mode database.

``Database`` owns the async engine and the session factory. Repositories receive an
instance instead of opening connections themselves, so tests can inject one backed by
a temporary file or an in-memory database.

The engine uses the ``aiosqlite`` driver, so repositories are plain async code::

    async with db.session() as session:
        client = await session.get(ClientTable, client_id)
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool

from intervals_mcp_server.auth.db.tables import Base

# Seconds a connection waits for another writer's lock before failing.
SQLITE_BUSY_TIMEOUT_SECONDS = 10


def enable_wal(dbapi_connection: Any, _connection_record: Any) -> None:
    """Switch every new connection to write-ahead logging."""
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL")
    finally:
        cursor.close()


class Database:
    """Async engine and session factory for the hosted-mode SQLite database."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine
        # expire_on_commit=False keeps loaded rows readable after the transaction ends.
        # With an async engine an expired attribute can't be lazily reloaded, so
        # reading one after commit would fail.
        self._session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
        # The session of the outermost session() block open in the current task.
        self._current_session: ContextVar[AsyncSession | None] = ContextVar(
            f"db_session_{id(self)}", default=None
        )

    @classmethod
    def from_path(cls, db_path: str) -> "Database":
        """Open (creating if needed) the SQLite database file at ``db_path``."""
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{db_path}",
            connect_args={"timeout": SQLITE_BUSY_TIMEOUT_SECONDS},
        )
        event.listen(engine.sync_engine, "connect", enable_wal)
        return cls(engine)

    @classmethod
    def in_memory(cls) -> "Database":
        """Create a private in-memory database (for tests).

        All sessions share one connection, otherwise each would see an empty database.
        """
        engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)
        return cls(engine)

    @property
    def engine(self) -> AsyncEngine:
        """The underlying SQLAlchemy async engine."""
        return self._engine

    async def create_tables(self) -> None:
        """Create any missing tables and indexes on this engine.

        Meant for in-memory test databases. A database file gets its tables at startup
        from ``auth/db/schema.create_schema()``.
        """
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """Yield a session inside a transaction: commit on success, roll back on error.

        Nested calls in the same task reuse the outer session, so a service can make
        several repository calls atomic by wrapping them in one ``session()`` block::

            async with db.session():
                await grants.create(...)
                await auth_codes.create(...)

        The outermost block commits or rolls back. An exception caught inside the block
        doesn't undo writes already made. Don't run concurrent tasks (``gather``,
        task groups) that use the database inside a block: they would share one
        session, which isn't safe for concurrent use.
        """
        current = self._current_session.get()
        if current is not None:
            yield current
            return
        async with self._session_factory.begin() as session:
            token = self._current_session.set(session)
            try:
                yield session
            finally:
                self._current_session.reset(token)

    async def dispose(self) -> None:
        """Close all pooled connections."""
        await self._engine.dispose()
