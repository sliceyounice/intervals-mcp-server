"""
Tests for AuthService in auth/service, run against an in-memory database with a fake clock.
"""

import os
import pathlib
import sys
from collections.abc import Awaitable, Callable

import pytest
from cryptography.fernet import Fernet  # pylint: disable=import-error
from mcp.server.auth.provider import AuthorizationParams  # pylint: disable=import-error
from mcp.shared.auth import OAuthClientInformationFull  # pylint: disable=import-error
from pydantic import AnyUrl  # pylint: disable=import-error
from sqlalchemy.exc import IntegrityError

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
os.environ.setdefault("API_KEY", "test")
os.environ.setdefault("ATHLETE_ID", "i1")

from intervals_mcp_server.auth.db.database import Database  # pylint: disable=wrong-import-position  # noqa: E402
from intervals_mcp_server.auth.db.repository import Repositories  # pylint: disable=wrong-import-position  # noqa: E402
from intervals_mcp_server.auth.service.auth_service import (  # pylint: disable=wrong-import-position  # noqa: E402
    PENDING_TTL_SECONDS,
    AuthService,
    decode_credential,
    encode_credential,
)
from intervals_mcp_server.auth.service.crypto import SecretCipher  # pylint: disable=wrong-import-position  # noqa: E402
from intervals_mcp_server.auth.service.records import hash_secret  # pylint: disable=wrong-import-position  # noqa: E402
from tests.auth_helpers import START, FakeClock, run_with_db  # pylint: disable=wrong-import-position  # noqa: E402

KEY = Fernet.generate_key().decode()
REDIRECT_URI = "http://localhost:9999/callback"


class Env:  # pylint: disable=too-few-public-methods
    """A service with direct access to its database, repositories and clock."""

    def __init__(self, db: Database, key: str = KEY) -> None:
        self.db = db
        self.repos = Repositories.from_database(db)
        self.clock = FakeClock()
        self.service = AuthService(db, self.repos, SecretCipher(key), clock=self.clock)


def run_with_env(test: Callable[[Env], Awaitable[None]]) -> None:
    """Run ``test`` against a fresh in-memory database."""

    async def _run(db: Database) -> None:
        await test(Env(db))

    run_with_db(_run)


def _client(client_id: str = "c1") -> OAuthClientInformationFull:
    return OAuthClientInformationFull(client_id=client_id, redirect_uris=[AnyUrl(REDIRECT_URI)])


def _params() -> AuthorizationParams:
    return AuthorizationParams(
        state="s",
        scopes=["intervals"],
        code_challenge="challenge",
        redirect_uri=AnyUrl(REDIRECT_URI),
        redirect_uri_provided_explicitly=True,
    )


async def _grant(
    env: Env,
    grant_id: str = "g1",
    code: str = "code",
    intervals_token: str = "secret-token",
) -> None:
    await env.service.create_grant_with_code(
        grant_id=grant_id,
        client_id="c1",
        athlete_id="i42",
        intervals_token=intervals_token,
        code=code,
        code_data={"scopes": ["intervals"]},
        code_expires_at=env.clock.now + 300,
    )


async def _issue(env: Env, grant_id: str = "g1", suffix: str = "") -> None:
    now = int(env.clock.now)
    await env.service.issue_tokens(
        grant_id=grant_id,
        client_id="c1",
        scopes=["intervals", "extra"],
        access_token=f"access{suffix}",
        access_expires_at=now + 3600,
        refresh_token=f"refresh{suffix}",
        refresh_expires_at=now + 86400,
    )


def test_client_round_trip():
    """Clients are stored as JSON and come back as models."""

    async def _test(env: Env) -> None:
        assert await env.service.get_client("c1") is None
        await env.service.save_client(_client())
        client = await env.service.get_client("c1")
        assert client is not None
        assert client == _client()
        row = await env.repos.clients.get("c1")
        assert row is not None and row.created_at == START

    run_with_env(_test)


def test_pending_login_round_trip_and_expiry():
    """Pending logins keep their params, count attempts and expire after the TTL."""

    async def _test(env: Env) -> None:
        await env.service.create_pending("p1", "c1", _params())
        pending = await env.service.get_pending("p1")
        assert pending is not None
        assert (pending.client_id, pending.params, pending.attempts) == ("c1", _params(), 0)
        assert pending.expires_at == START + PENDING_TTL_SECONDS

        assert await env.service.record_attempt("p1") == 1

        env.clock.now += PENDING_TTL_SECONDS + 1
        assert await env.service.get_pending("p1") is None
        assert await env.service.delete_pending("p1") is True
        assert await env.service.delete_pending("p1") is False

    run_with_env(_test)


def test_grant_with_code_stores_hash_and_encrypted_token():
    """The code is stored only as a hash, the Intervals.icu token encrypted, and the client marked as used."""

    async def _test(env: Env) -> None:
        await env.service.save_client(_client())
        env.clock.now += 10
        await _grant(env)

        grant = await env.repos.grants.get("g1")
        assert grant is not None
        assert b"secret-token" not in grant.credential_enc
        assert await env.repos.auth_codes.get("code") is None
        assert await env.repos.auth_codes.get(hash_secret("code")) is not None
        client = await env.repos.clients.get("c1")
        assert client is not None and client.last_login_at == START + 10

        record = await env.service.get_auth_code("code")
        assert record is not None
        assert (record.grant_id, record.client_id, record.data) == (
            "g1",
            "c1",
            {"scopes": ["intervals"]},
        )
        assert await env.service.consume_auth_code("code") is True
        assert await env.service.consume_auth_code("code") is False

    run_with_env(_test)


def test_grant_with_code_is_atomic():
    """If storing the code fails, the grant isn't created either."""

    async def _test(env: Env) -> None:
        await _grant(env, "g1", code="same")
        with pytest.raises(IntegrityError):
            await _grant(env, "g2", code="same")
        assert await env.repos.grants.get("g2") is None

    run_with_env(_test)


def test_tokens_issue_get_and_replace():
    """Tokens resolve to their grant's credentials, and issuing again replaces the old pair."""

    async def _test(env: Env) -> None:
        await _grant(env)
        await _issue(env)
        assert await env.repos.tokens.get_active_with_grant("access", "access", START) is None

        record = await env.service.get_token("access", "access")
        assert record is not None
        assert (record.grant_id, record.client_id, record.athlete_id, record.intervals_token) == (
            "g1",
            "c1",
            "i42",
            "secret-token",
        )
        assert record.scopes == ["intervals", "extra"]
        assert record.expires_at == int(START) + 3600
        assert await env.service.get_token("access", "refresh") is None
        assert await env.service.get_token("refresh", "refresh") is not None

        await _issue(env, suffix="2")
        assert await env.service.get_token("access", "access") is None
        assert await env.service.get_token("refresh", "refresh") is None
        assert await env.service.get_token("access2", "access") is not None

    run_with_env(_test)


def test_only_access_tokens_mark_grant_used():
    """Reading an access token updates last_used_at; reading a refresh token doesn't."""

    async def _test(env: Env) -> None:
        await _grant(env)
        await _issue(env)

        env.clock.now += 10
        await env.service.get_token("refresh", "refresh")
        grant = await env.repos.grants.get("g1")
        assert grant is not None and grant.last_used_at == START

        await env.service.get_token("access", "access")
        grant = await env.repos.grants.get("g1")
        assert grant is not None and grant.last_used_at == START + 10

    run_with_env(_test)


def test_token_expiry_follows_clock():
    """Tokens stop resolving once the clock passes their expiry."""

    async def _test(env: Env) -> None:
        await _grant(env)
        await _issue(env)
        env.clock.now += 3601
        assert await env.service.get_token("access", "access") is None
        assert await env.service.get_token("refresh", "refresh") is not None

    run_with_env(_test)


def test_wrong_encryption_key_hides_token():
    """A grant encrypted with another key isn't usable."""

    async def _test(env: Env) -> None:
        await _grant(env)
        await _issue(env)
        other = AuthService(env.db, env.repos, SecretCipher(Fernet.generate_key().decode()))
        assert await other.get_token("access", "access") is None

    run_with_env(_test)


def test_revoke_grant_removes_codes_and_tokens():
    """Revoking a grant deletes it with all its codes and tokens."""

    async def _test(env: Env) -> None:
        await _grant(env)
        await _issue(env)
        await env.service.revoke_grant("g1")
        assert await env.repos.grants.get("g1") is None
        assert await env.service.get_auth_code("code") is None
        assert await env.service.get_token("refresh", "refresh") is None

    run_with_env(_test)


def test_new_grant_shares_its_token_with_the_athletes_other_grants():
    """A new sign-in for an athlete moves the new Intervals.icu token to their older grants."""

    async def _test(env: Env) -> None:
        await _grant(env, "g1", code="code1", intervals_token="old")
        await _issue(env, "g1")
        await _grant(env, "g2", code="code2", intervals_token="new")

        record = await env.service.get_token("access", "access")
        assert record is not None and record.intervals_token == "new"

    run_with_env(_test)


def test_legacy_api_key_grant_is_not_accepted():
    """A grant holding a bare (pre-OAuth) API key resolves to no token."""

    async def _test(env: Env) -> None:
        await _grant(env)
        await _issue(env)
        await env.repos.grants.set_credential_for_athlete(
            "i42", SecretCipher(KEY).encrypt("legacy-api-key")
        )

        assert await env.service.get_token("access", "access") is None

    run_with_env(_test)


@pytest.mark.parametrize(
    "payload",
    [
        "legacy-api-key",
        "[]",
        '{"v": 1, "kind": "oauth", "token": "t"}',
        '{"v": 2, "kind": "api_key", "token": "t"}',
        '{"v": 2, "kind": "oauth", "token": ""}',
    ],
)
def test_decode_credential_rejects_other_payloads(payload):
    """Only a v2 OAuth payload with a token decodes."""
    assert decode_credential(payload) is None


def test_credential_round_trip():
    """An encoded token decodes back to itself."""
    assert decode_credential(encode_credential("tok")) == "tok"
