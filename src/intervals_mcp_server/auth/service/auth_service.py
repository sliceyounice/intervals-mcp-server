"""
Hosted-mode OAuth state: registered clients, pending logins, grants, authorization
codes and tokens.

The work is split with the repositories like this:

- repositories read and write rows as stored;
- the service hashes codes and tokens, encrypts Intervals.icu tokens, converts JSON to
  models, reads the clock, applies TTLs and decides which calls share a transaction.

Creating the tables happens at startup (``auth/db/schema.py``) and purging old rows in
``Housekeeper`` (``auth/service/housekeeping.py``).
"""

import json
import logging
import time
from collections.abc import Callable
from typing import Any

from mcp.server.auth.provider import AuthorizationParams  # pylint: disable=import-error
from mcp.shared.auth import OAuthClientInformationFull  # pylint: disable=import-error

from intervals_mcp_server.auth.db.database import Database
from intervals_mcp_server.auth.db.repository import Repositories, TokenKind
from intervals_mcp_server.auth.service.crypto import SecretCipher
from intervals_mcp_server.auth.service.records import (
    AuthCodeRecord,
    PendingAuthorization,
    TokenRecord,
    hash_secret,
)

PENDING_TTL_SECONDS = 15 * 60

# Version of the JSON payload encrypted into ``grants.api_key_enc``. Grants from before
# Intervals.icu OAuth hold a bare API key instead and are treated as signed out.
CREDENTIAL_VERSION = 2

logger = logging.getLogger("intervals_icu_mcp_server")


def encode_credential(intervals_token: str) -> str:
    """Serialize an Intervals.icu OAuth token for encryption into a grant."""
    return json.dumps({"v": CREDENTIAL_VERSION, "kind": "oauth", "token": intervals_token})


def decode_credential(payload: str) -> str | None:
    """Return the Intervals.icu OAuth token from a decrypted grant credential.

    Returns None for anything else, such as a legacy API key, so the grant stops working
    and its MCP client has to sign in again.
    """
    try:
        data = json.loads(payload)
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("v") != CREDENTIAL_VERSION:
        return None
    token = data.get("token")
    return token if data.get("kind") == "oauth" and isinstance(token, str) and token else None


class AuthService:
    """Hosted-mode OAuth state operations on top of the repositories."""

    def __init__(
        self,
        db: Database,
        repositories: Repositories,
        cipher: SecretCipher,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._db = db
        self._repos = repositories
        self._cipher = cipher
        self._clock = clock

    # Clients ------------------------------------------------------------------

    async def save_client(self, client: OAuthClientInformationFull) -> None:
        """Persist a dynamically registered client."""
        now = self._clock()
        await self._repos.clients.save(
            client.client_id or "", client.model_dump_json(), created_at=now
        )

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        """Load a registered client by ID."""
        row = await self._repos.clients.get(client_id)
        return OAuthClientInformationFull.model_validate_json(row.info) if row else None

    # Pending logins -----------------------------------------------------------

    async def create_pending(
        self, pending_id: str, client_id: str, params: AuthorizationParams
    ) -> None:
        """Store an /authorize request until the user submits the login form."""
        now = self._clock()
        await self._repos.pending_auth.create(
            pending_id,
            client_id,
            params.model_dump_json(),
            expires_at=now + PENDING_TTL_SECONDS,
        )

    async def get_pending(self, pending_id: str) -> PendingAuthorization | None:
        """Load an unexpired pending login."""
        row = await self._repos.pending_auth.get_active(pending_id, now=self._clock())
        if row is None:
            return None
        return PendingAuthorization(
            id=row.id,
            client_id=row.client_id,
            params=AuthorizationParams.model_validate_json(row.params),
            attempts=row.attempts,
            expires_at=row.expires_at,
        )

    async def record_attempt(self, pending_id: str) -> int:
        """Increment and return the number of login attempts for a pending login."""
        return await self._repos.pending_auth.increment_attempts(pending_id)

    async def delete_pending(self, pending_id: str) -> bool:
        """Delete a pending login. Returns False if it was already consumed."""
        return await self._repos.pending_auth.delete(pending_id)

    # Grants and authorization codes ---------------------------------------------

    async def create_grant_with_code(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        grant_id: str,
        client_id: str,
        athlete_id: str,
        intervals_token: str,
        code: str,
        code_data: dict[str, Any],
        code_expires_at: float,
    ) -> None:
        """Create a grant for a successful login together with its authorization code.

        The athlete's other grants get the new Intervals.icu token too: a new
        authorization may invalidate the previous token, and this keeps the athlete's
        other MCP clients working.
        """
        now = self._clock()
        repos = self._repos
        credential_enc = self._cipher.encrypt(encode_credential(intervals_token))
        async with self._db.session():
            await repos.grants.set_credential_for_athlete(athlete_id, credential_enc)
            await repos.grants.create(
                grant_id, client_id, athlete_id, credential_enc, created_at=now
            )
            await repos.auth_codes.create(
                hash_secret(code),
                grant_id,
                client_id,
                json.dumps(code_data),
                expires_at=code_expires_at,
            )
            await repos.clients.set_last_login(client_id, now)

    async def get_auth_code(self, code: str) -> AuthCodeRecord | None:
        """Load an authorization code, if it exists. Expiry is checked by the caller."""
        row = await self._repos.auth_codes.get(hash_secret(code))
        if row is None:
            return None
        return AuthCodeRecord(
            grant_id=row.grant_id,
            client_id=row.client_id,
            data=json.loads(row.data),
            expires_at=row.expires_at,
        )

    async def consume_auth_code(self, code: str) -> bool:
        """Delete an authorization code. Returns False if it was already used."""
        return await self._repos.auth_codes.delete(hash_secret(code))

    async def revoke_grant(self, grant_id: str) -> None:
        """Delete a grant together with its codes and tokens."""
        repos = self._repos
        async with self._db.session():
            await repos.tokens.delete_for_grant(grant_id)
            await repos.auth_codes.delete_for_grant(grant_id)
            await repos.grants.delete(grant_id)

    # Tokens -------------------------------------------------------------------

    async def issue_tokens(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        grant_id: str,
        client_id: str,
        scopes: list[str],
        access_token: str,
        access_expires_at: int,
        refresh_token: str,
        refresh_expires_at: int,
    ) -> None:
        """Store a new access/refresh token pair, replacing the grant's previous tokens."""
        tokens = self._repos.tokens
        scope_str = " ".join(scopes)
        async with self._db.session():
            await tokens.delete_for_grant(grant_id)
            await tokens.create(
                hash_secret(access_token),
                "access",
                grant_id,
                client_id,
                scope_str,
                expires_at=access_expires_at,
            )
            await tokens.create(
                hash_secret(refresh_token),
                "refresh",
                grant_id,
                client_id,
                scope_str,
                expires_at=refresh_expires_at,
            )

    async def get_token(self, token: str, kind: TokenKind) -> TokenRecord | None:
        """Load an unexpired token of the given kind joined with its grant.

        Using an access token also records the grant as used.
        """
        now = self._clock()
        async with self._db.session():
            found = await self._repos.tokens.get_active_with_grant(
                hash_secret(token), kind, now=now
            )
            if found is None:
                return None
            token_row, grant_row = found
            if kind == "access":
                await self._repos.grants.set_last_used(grant_row.grant_id, now)

        payload = self._cipher.decrypt(grant_row.credential_enc)
        intervals_token = decode_credential(payload) if payload is not None else None
        if intervals_token is None:
            if payload is not None:
                logger.info("A grant from before Intervals.icu OAuth was used; sign-in required.")
            return None
        return TokenRecord(
            grant_id=token_row.grant_id,
            client_id=token_row.client_id,
            scopes=token_row.scopes.split(),
            expires_at=token_row.expires_at,
            athlete_id=grant_row.athlete_id,
            intervals_token=intervals_token,
        )
