"""
Tests for Housekeeper in auth/service, run against an in-memory database with a fake clock.
"""

import os
import pathlib
import sys
from collections.abc import Awaitable, Callable

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
os.environ.setdefault("API_KEY", "test")
os.environ.setdefault("ATHLETE_ID", "i1")

from intervals_mcp_server.auth.db.database import Database  # pylint: disable=wrong-import-position  # noqa: E402
from intervals_mcp_server.auth.db.repository import Repositories  # pylint: disable=wrong-import-position  # noqa: E402
from intervals_mcp_server.auth.service.housekeeping import (  # pylint: disable=wrong-import-position  # noqa: E402
    GRANT_GRACE_SECONDS,
    PURGE_INTERVAL_SECONDS,
    UNUSED_CLIENT_TTL_SECONDS,
    Housekeeper,
)
from tests.auth_helpers import START, FakeClock, run_with_db  # pylint: disable=wrong-import-position  # noqa: E402


class Env:  # pylint: disable=too-few-public-methods
    """A housekeeper with direct access to its repositories and clock."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.repos = Repositories.from_database(db)
        self.clock = FakeClock()
        self.housekeeper = Housekeeper(db, self.repos, clock=self.clock)


def run_with_env(test: Callable[[Env], Awaitable[None]]) -> None:
    """Run ``test`` against a fresh in-memory database."""

    async def _run(db: Database) -> None:
        await test(Env(db))

    run_with_db(_run)


def test_purge_deletes_expired_rows():
    """Expired pending logins, codes and tokens are deleted; unexpired ones stay."""

    async def _test(env: Env) -> None:
        repos = env.repos
        await repos.grants.create("g1", "c1", "i42", b"enc", created_at=START)
        await repos.pending_auth.create("old", "c1", "{}", expires_at=START - 1)
        await repos.pending_auth.create("new", "c1", "{}", expires_at=START + 1)
        await repos.auth_codes.create("old", "g1", "c1", "{}", expires_at=START - 1)
        await repos.auth_codes.create("new", "g1", "c1", "{}", expires_at=START + 1)
        await repos.tokens.create("old", "access", "g1", "c1", "", expires_at=int(START) - 1)
        await repos.tokens.create("new", "access", "g1", "c1", "", expires_at=int(START) + 1)

        await env.housekeeper.purge()

        assert await repos.pending_auth.get_active("old", now=0.0) is None
        assert await repos.pending_auth.get_active("new", now=0.0) is not None
        assert await repos.auth_codes.get("old") is None
        assert await repos.auth_codes.get("new") is not None
        assert await repos.tokens.get_active_with_grant("old", "access", now=0.0) is None
        assert await repos.tokens.get_active_with_grant("new", "access", now=0.0) is not None

    run_with_env(_test)


def test_purge_keeps_new_and_used_grants():
    """Grants without codes or tokens are deleted only after the grace period."""

    async def _test(env: Env) -> None:
        repos = env.repos
        await repos.grants.create("old_orphan", "c1", "i42", b"enc", created_at=START)
        await repos.grants.create("old_used", "c1", "i42", b"enc", created_at=START)
        await repos.tokens.create("t", "refresh", "old_used", "c1", "", expires_at=int(START) * 2)
        await repos.grants.create("new_orphan", "c1", "i42", b"enc", created_at=START + 100)

        env.clock.now = START + GRANT_GRACE_SECONDS + 1
        await env.housekeeper.purge()

        assert await repos.grants.get("old_orphan") is None
        assert await repos.grants.get("old_used") is not None
        assert await repos.grants.get("new_orphan") is not None

    run_with_env(_test)


def test_purge_deletes_old_clients_that_never_logged_in():
    """Unused clients are deleted after their TTL; clients with a login stay."""

    async def _test(env: Env) -> None:
        clients = env.repos.clients
        await clients.save("unused", "{}", created_at=START)
        await clients.save("used", "{}", created_at=START)
        await clients.set_last_login("used", START + 1)

        env.clock.now = START + UNUSED_CLIENT_TTL_SECONDS + 1
        await env.housekeeper.purge()

        assert await clients.get("unused") is None
        assert await clients.get("used") is not None

    run_with_env(_test)


def test_maybe_purge_runs_at_most_once_per_interval():
    """The first call purges; later ones wait for the interval to pass."""

    async def _test(env: Env) -> None:
        housekeeper = env.housekeeper
        assert await housekeeper.maybe_purge() is True
        env.clock.now += PURGE_INTERVAL_SECONDS - 1
        assert await housekeeper.maybe_purge() is False
        env.clock.now += 1
        assert await housekeeper.maybe_purge() is True

    run_with_env(_test)
