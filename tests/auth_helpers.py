"""
Shared helpers for the hosted-mode database tests.
"""

import asyncio
from collections.abc import Awaitable, Callable

from intervals_mcp_server.auth.db.database import Database

START = 1_000_000.0


class FakeClock:  # pylint: disable=too-few-public-methods
    """A clock the test moves forward by hand."""

    def __init__(self, now: float = START) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def run_with_db(test: Callable[[Database], Awaitable[None]]) -> None:
    """Run ``test`` against a fresh in-memory database with all tables created."""

    async def _main() -> None:
        db = Database.in_memory()
        await db.create_tables()
        try:
            await test(db)
        finally:
            await db.dispose()

    asyncio.run(_main())
