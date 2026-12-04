"""
Purging of hosted-mode rows that are no longer needed.

``Housekeeper`` deletes expired pending logins, codes and tokens, grants left without
codes or tokens, and clients that never completed a login. The hosted app's lifespan
(see ``auth/hosted.py``) runs ``run_forever()`` as a background task, which purges at
startup and then every ``PURGE_INTERVAL_SECONDS``.
"""

import asyncio
import logging
import time
from collections.abc import Callable

from intervals_mcp_server.auth.db.database import Database
from intervals_mcp_server.auth.db.repository import Repositories

# Registered clients that never complete a login are dropped after this long.
UNUSED_CLIENT_TTL_SECONDS = 24 * 60 * 60
# Grants are created just before their authorization code; don't purge them in between.
GRANT_GRACE_SECONDS = 10 * 60
PURGE_INTERVAL_SECONDS = 5 * 60

logger = logging.getLogger("intervals_icu_mcp_server")


class Housekeeper:
    """Deletes expired and orphaned hosted-mode rows."""

    def __init__(
        self,
        db: Database,
        repositories: Repositories,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._db = db
        self._repos = repositories
        self._clock = clock

    async def purge(self) -> None:
        """Delete expired logins, codes, tokens, orphaned grants and unused clients."""
        now = self._clock()
        repos = self._repos
        async with self._db.session():
            await repos.pending_auth.delete_expired(now)
            await repos.auth_codes.delete_expired(now)
            await repos.tokens.delete_expired(now)
            await repos.grants.delete_orphaned(created_before=now - GRANT_GRACE_SECONDS)
            await repos.clients.delete_unused(created_before=now - UNUSED_CLIENT_TTL_SECONDS)

    async def run_forever(self, interval: float = PURGE_INTERVAL_SECONDS) -> None:
        """Purge now and then every ``interval`` seconds until the task is cancelled.

        A failed purge is logged and retried on the next round, so one locked or
        unavailable database doesn't stop housekeeping for the life of the process.
        """
        while True:
            try:
                await self.purge()
            except Exception:  # pylint: disable=broad-exception-caught
                logger.exception("Purging expired hosted-mode data failed")
            await asyncio.sleep(interval)
