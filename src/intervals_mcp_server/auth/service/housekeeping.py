"""
Purging of hosted-mode rows that are no longer needed.

``Housekeeper`` deletes expired pending logins, codes and tokens, grants left without
codes or tokens, and clients that never completed a login. ``HostedOAuthProvider`` calls
``maybe_purge()`` when a client registers and when a login starts, which runs the purge
at most once per ``PURGE_INTERVAL_SECONDS``.
"""

import time
from collections.abc import Callable

from intervals_mcp_server.auth.db.database import Database
from intervals_mcp_server.auth.db.repository import Repositories

# Registered clients that never complete a login are dropped after this long.
UNUSED_CLIENT_TTL_SECONDS = 24 * 60 * 60
# Grants are created just before their authorization code; don't purge them in between.
GRANT_GRACE_SECONDS = 10 * 60
PURGE_INTERVAL_SECONDS = 5 * 60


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
        # 0 makes the first maybe_purge() run, which also cleans up after a restart.
        self._last_purge = 0.0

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
        self._last_purge = now

    async def maybe_purge(self) -> bool:
        """Purge if the last purge was at least ``PURGE_INTERVAL_SECONDS`` ago.

        Returns True if a purge ran.
        """
        if self._clock() - self._last_purge < PURGE_INTERVAL_SECONDS:
            return False
        await self.purge()
        return True
