"""
Tests for the hosted-mode repositories in auth/db, run against an in-memory database.
"""

import os
import pathlib
import sys

import pytest
from sqlalchemy.exc import IntegrityError

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
os.environ.setdefault("API_KEY", "test")
os.environ.setdefault("ATHLETE_ID", "i1")

from intervals_mcp_server.auth.db.database import Database  # pylint: disable=wrong-import-position  # noqa: E402
from intervals_mcp_server.auth.db.repository import (  # pylint: disable=wrong-import-position  # noqa: E402
    AuthCodeRepository,
    ClientRepository,
    GrantRepository,
    PendingAuthRepository,
    TokenRepository,
)
from tests.auth_helpers import run_with_db  # pylint: disable=wrong-import-position  # noqa: E402


async def _add_grant(db: Database, grant_id: str = "g1", created_at: float = 100.0) -> None:
    await GrantRepository(db).create(grant_id, "c1", "i42", b"enc", created_at)


def test_client_save_get_and_last_login():
    """Clients are saved, read back and stamped with their last login; saving again replaces the row."""

    async def _test(db: Database) -> None:
        clients = ClientRepository(db)
        assert await clients.get("c1") is None

        await clients.save("c1", '{"a": 1}', 10.0)
        await clients.set_last_login("c1", 20.0)
        client = await clients.get("c1")
        assert client is not None
        assert (client.info, client.created_at, client.last_login_at) == ('{"a": 1}', 10.0, 20.0)

        # Saving again replaces the row, like INSERT OR REPLACE.
        await clients.save("c1", '{"a": 2}', 30.0)
        client = await clients.get("c1")
        assert client is not None
        assert (client.info, client.created_at, client.last_login_at) == ('{"a": 2}', 30.0, None)

    run_with_db(_test)


def test_client_delete_unused_keeps_logged_in_and_recent():
    """Only old clients that never logged in are purged."""

    async def _test(db: Database) -> None:
        clients = ClientRepository(db)
        await clients.save("old_unused", "{}", 10.0)
        await clients.save("old_used", "{}", 10.0)
        await clients.set_last_login("old_used", 15.0)
        await clients.save("new_unused", "{}", 50.0)

        assert await clients.delete_unused(created_before=20.0) == 1
        assert await clients.get("old_unused") is None
        assert await clients.get("old_used") is not None
        assert await clients.get("new_unused") is not None

    run_with_db(_test)


def test_pending_auth_lifecycle():
    """Pending logins expire, count attempts and can be consumed only once."""

    async def _test(db: Database) -> None:
        pending = PendingAuthRepository(db)
        await pending.create("p1", "c1", '{"state": "s"}', expires_at=100.0)

        row = await pending.get_active("p1", now=50.0)
        assert row is not None
        assert (row.client_id, row.params, row.attempts) == ("c1", '{"state": "s"}', 0)
        assert await pending.get_active("p1", now=101.0) is None

        assert await pending.increment_attempts("p1") == 1
        assert await pending.increment_attempts("p1") == 2
        assert await pending.increment_attempts("missing") == 0

        assert await pending.delete("p1") is True
        assert await pending.delete("p1") is False

    run_with_db(_test)


def test_pending_auth_delete_expired():
    """Only expired pending logins are purged."""

    async def _test(db: Database) -> None:
        pending = PendingAuthRepository(db)
        await pending.create("old", "c1", "{}", expires_at=10.0)
        await pending.create("new", "c1", "{}", expires_at=100.0)

        assert await pending.delete_expired(now=50.0) == 1
        assert await pending.get_active("new", now=50.0) is not None

    run_with_db(_test)


def test_grant_create_get_touch_delete():
    """Grants are created, read back, stamped on use and deleted."""

    async def _test(db: Database) -> None:
        grants = GrantRepository(db)
        await _add_grant(db, created_at=100.0)

        grant = await grants.get("g1")
        assert grant is not None
        assert (grant.client_id, grant.athlete_id, grant.credential_enc) == ("c1", "i42", b"enc")
        assert grant.last_used_at == 100.0

        await grants.set_last_used("g1", 150.0)
        grant = await grants.get("g1")
        assert grant is not None and grant.last_used_at == 150.0

        assert await grants.delete("g1") is True
        assert await grants.delete("g1") is False

    run_with_db(_test)


def test_grant_set_credential_for_athlete_updates_only_that_athlete():
    """Replacing an athlete's credential touches all of their grants and nobody else's."""

    async def _test(db: Database) -> None:
        grants = GrantRepository(db)
        await _add_grant(db, "g1")
        await _add_grant(db, "g2")
        await grants.create("g3", "c1", "i7", b"other", 100.0)

        assert await grants.set_credential_for_athlete("i42", b"new") == 2

        for grant_id, expected in (("g1", b"new"), ("g2", b"new"), ("g3", b"other")):
            grant = await grants.get(grant_id)
            assert grant is not None and grant.credential_enc == expected

    run_with_db(_test)


def test_grant_delete_orphaned_keeps_grants_with_codes_tokens_or_grace():
    """Only old grants without codes or tokens are purged."""

    async def _test(db: Database) -> None:
        grants = GrantRepository(db)
        for grant_id in ("orphan", "with_code", "with_token"):
            await _add_grant(db, grant_id, created_at=10.0)
        await _add_grant(db, "recent", created_at=100.0)
        await AuthCodeRepository(db).create("h", "with_code", "c1", "{}", 999.0)
        await TokenRepository(db).create("t", "access", "with_token", "c1", "", 999)

        assert await grants.delete_orphaned(created_before=50.0) == 1
        assert await grants.get("orphan") is None
        for grant_id in ("with_code", "with_token", "recent"):
            assert await grants.get(grant_id) is not None

    run_with_db(_test)


def test_auth_code_lifecycle():
    """Codes are read regardless of expiry and deleted by hash, by grant or when expired."""

    async def _test(db: Database) -> None:
        codes = AuthCodeRepository(db)
        await codes.create("h1", "g1", "c1", '{"x": 1}', expires_at=10.0)
        await codes.create("h2", "g1", "c1", "{}", expires_at=100.0)
        await codes.create("h3", "g2", "c1", "{}", expires_at=100.0)

        # get() doesn't filter on expiry.
        code = await codes.get("h1")
        assert code is not None
        assert (code.grant_id, code.client_id, code.data) == ("g1", "c1", '{"x": 1}')

        assert await codes.delete_expired(now=50.0) == 1
        assert await codes.delete("h2") is True
        assert await codes.delete("h2") is False
        assert await codes.delete_for_grant("g2") == 1
        assert await codes.get("h3") is None

    run_with_db(_test)


def test_token_get_active_with_grant():
    """Token lookup matches hash, kind and expiry, and requires the grant to exist."""

    async def _test(db: Database) -> None:
        tokens = TokenRepository(db)
        await _add_grant(db)
        await tokens.create("a", "access", "g1", "c1", "read write", expires_at=100)
        await tokens.create("r", "refresh", "g1", "c1", "read write", expires_at=1000)

        found = await tokens.get_active_with_grant("a", "access", now=50.0)
        assert found is not None
        token, grant = found
        assert (token.scopes, token.expires_at) == ("read write", 100)
        assert (grant.grant_id, grant.athlete_id) == ("g1", "i42")

        assert await tokens.get_active_with_grant("a", "refresh", now=50.0) is None
        assert await tokens.get_active_with_grant("a", "access", now=101.0) is None
        # A token whose grant is gone isn't returned.
        await GrantRepository(db).delete("g1")
        assert await tokens.get_active_with_grant("r", "refresh", now=50.0) is None

    run_with_db(_test)


def test_token_delete_for_grant_and_expired():
    """Tokens are deleted per grant and when expired."""

    async def _test(db: Database) -> None:
        tokens = TokenRepository(db)
        await _add_grant(db, "g1")
        await _add_grant(db, "g2")
        await tokens.create("a1", "access", "g1", "c1", "", expires_at=10)
        await tokens.create("r1", "refresh", "g1", "c1", "", expires_at=1000)
        await tokens.create("a2", "access", "g2", "c1", "", expires_at=1000)

        assert await tokens.delete_expired(now=50.0) == 1
        assert await tokens.delete_for_grant("g1") == 1
        assert await tokens.get_active_with_grant("a2", "access", now=50.0) is not None

    run_with_db(_test)


def test_shared_session_commits_all_repositories_together():
    """Repository calls inside one session() block commit together."""

    async def _test(db: Database) -> None:
        async with db.session():
            await _add_grant(db)
            await AuthCodeRepository(db).create("h", "g1", "c1", "{}", 100.0)

        assert await GrantRepository(db).get("g1") is not None
        assert await AuthCodeRepository(db).get("h") is not None

    run_with_db(_test)


def test_shared_session_rolls_back_all_repositories_on_error():
    """An error inside one session() block rolls back every repository call in it."""

    async def _test(db: Database) -> None:
        with pytest.raises(RuntimeError):
            async with db.session():
                await _add_grant(db)
                await AuthCodeRepository(db).create("h", "g1", "c1", "{}", 100.0)
                raise RuntimeError("boom")

        assert await GrantRepository(db).get("g1") is None
        assert await AuthCodeRepository(db).get("h") is None

    run_with_db(_test)


def test_failed_call_without_shared_session_rolls_back_only_itself():
    """Without a shared block, a failing call doesn't undo earlier calls."""

    async def _test(db: Database) -> None:
        grants = GrantRepository(db)
        await _add_grant(db)
        with pytest.raises(IntegrityError):
            await _add_grant(db)  # duplicate primary key
        assert await grants.get("g1") is not None

    run_with_db(_test)
