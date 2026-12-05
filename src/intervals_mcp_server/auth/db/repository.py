from dataclasses import dataclass
from typing import Literal, cast

from sqlalchemy import CursorResult, Delete, delete, exists, select, update

from intervals_mcp_server.auth.db.database import Database
from intervals_mcp_server.auth.db.tables import (
    AuthCodeTable,
    ClientTable,
    GrantTable,
    PendingAuthTable,
    TokenTable,
)

TokenKind = Literal["access", "refresh"]


class BaseRepository:  # pylint: disable=too-few-public-methods
    """Holds the injected ``Database`` and shared helpers."""

    def __init__(self, db: Database) -> None:
        self._db = db

    async def _delete(self, statement: Delete) -> int:
        """Run a DELETE and return the number of rows removed."""
        async with self._db.session() as session:
            result = cast(CursorResult, await session.execute(statement))
            return result.rowcount


class ClientRepository(BaseRepository):
    """Dynamically registered MCP clients (``clients``)."""

    async def save(self, client_id: str, info: str, created_at: float) -> None:
        """Insert a client, replacing any existing one with the same ID."""
        async with self._db.session() as session:
            await session.merge(
                ClientTable(
                    client_id=client_id, info=info, created_at=created_at, last_login_at=None
                )
            )

    async def get(self, client_id: str) -> ClientTable | None:
        """Return a client by ID."""
        async with self._db.session() as session:
            return await session.get(ClientTable, client_id)

    async def set_last_login(self, client_id: str, at: float) -> None:
        """Record when a user last completed a login through this client."""
        async with self._db.session() as session:
            await session.execute(
                update(ClientTable)
                .where(ClientTable.client_id == client_id)
                .values(last_login_at=at)
            )

    async def delete_unused(self, created_before: float) -> int:
        """Delete clients that never completed a login and were created before a time."""
        return await self._delete(
            delete(ClientTable).where(
                ClientTable.last_login_at.is_(None), ClientTable.created_at < created_before
            )
        )


class PendingAuthRepository(BaseRepository):
    """Logins in progress (``pending_auth``)."""

    async def create(self, pending_id: str, client_id: str, params: str, expires_at: float) -> None:
        """Store a new pending login with zero attempts."""
        async with self._db.session() as session:
            session.add(
                PendingAuthTable(
                    id=pending_id,
                    client_id=client_id,
                    params=params,
                    attempts=0,
                    expires_at=expires_at,
                )
            )

    async def get_active(self, pending_id: str, now: float) -> PendingAuthTable | None:
        """Return a pending login that hasn't expired at ``now``."""
        async with self._db.session() as session:
            return await session.scalar(
                select(PendingAuthTable).where(
                    PendingAuthTable.id == pending_id, PendingAuthTable.expires_at >= now
                )
            )

    async def increment_attempts(self, pending_id: str) -> int:
        """Add one login attempt and return the new count (0 if the login doesn't exist)."""
        async with self._db.session() as session:
            attempts = await session.scalar(
                update(PendingAuthTable)
                .where(PendingAuthTable.id == pending_id)
                .values(attempts=PendingAuthTable.attempts + 1)
                .returning(PendingAuthTable.attempts)
            )
            return attempts or 0

    async def delete(self, pending_id: str) -> bool:
        """Delete a pending login. Returns False if it didn't exist (already consumed)."""
        return (
            await self._delete(delete(PendingAuthTable).where(PendingAuthTable.id == pending_id))
            > 0
        )

    async def delete_expired(self, now: float) -> int:
        """Delete pending logins that expired before ``now``."""
        return await self._delete(delete(PendingAuthTable).where(PendingAuthTable.expires_at < now))


class GrantRepository(BaseRepository):
    """Completed logins (``grants``)."""

    async def create(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        grant_id: str,
        client_id: str,
        athlete_id: str,
        credential_enc: bytes,
        created_at: float,
    ) -> None:
        """Store a new grant. ``last_used_at`` starts at ``created_at``."""
        async with self._db.session() as session:
            session.add(
                GrantTable(
                    grant_id=grant_id,
                    client_id=client_id,
                    athlete_id=athlete_id,
                    credential_enc=credential_enc,
                    created_at=created_at,
                    last_used_at=created_at,
                )
            )

    async def get(self, grant_id: str) -> GrantTable | None:
        """Return a grant by ID."""
        async with self._db.session() as session:
            return await session.get(GrantTable, grant_id)

    async def set_last_used(self, grant_id: str, at: float) -> None:
        """Record when the grant was last used."""
        async with self._db.session() as session:
            await session.execute(
                update(GrantTable).where(GrantTable.grant_id == grant_id).values(last_used_at=at)
            )

    async def set_credential_for_athlete(self, athlete_id: str, credential_enc: bytes) -> int:
        """Replace the stored credential on every grant of an athlete."""
        async with self._db.session() as session:
            result = cast(
                CursorResult,
                await session.execute(
                    update(GrantTable)
                    .where(GrantTable.athlete_id == athlete_id)
                    .values(credential_enc=credential_enc)
                ),
            )
            return result.rowcount

    async def delete(self, grant_id: str) -> bool:
        """Delete a grant row only. Its codes and tokens are left to their repositories."""
        return await self._delete(delete(GrantTable).where(GrantTable.grant_id == grant_id)) > 0

    async def delete_orphaned(self, created_before: float) -> int:
        """Delete grants created before a time that have no tokens or codes left."""
        return await self._delete(
            delete(GrantTable).where(
                GrantTable.created_at < created_before,
                ~exists().where(TokenTable.grant_id == GrantTable.grant_id),
                ~exists().where(AuthCodeTable.grant_id == GrantTable.grant_id),
            )
        )


class AuthCodeRepository(BaseRepository):
    """One-time authorization codes (``auth_codes``), looked up by hash."""

    async def create(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self, code_hash: str, grant_id: str, client_id: str, data: str, expires_at: float
    ) -> None:
        """Store a new authorization code."""
        async with self._db.session() as session:
            session.add(
                AuthCodeTable(
                    code_hash=code_hash,
                    grant_id=grant_id,
                    client_id=client_id,
                    data=data,
                    expires_at=expires_at,
                )
            )

    async def get(self, code_hash: str) -> AuthCodeTable | None:
        """Return a code by hash, expired or not (the caller checks expiry)."""
        async with self._db.session() as session:
            return await session.get(AuthCodeTable, code_hash)

    async def delete(self, code_hash: str) -> bool:
        """Delete a code. Returns False if it didn't exist (already used)."""
        return (
            await self._delete(delete(AuthCodeTable).where(AuthCodeTable.code_hash == code_hash))
            > 0
        )

    async def delete_for_grant(self, grant_id: str) -> int:
        """Delete all codes of a grant."""
        return await self._delete(delete(AuthCodeTable).where(AuthCodeTable.grant_id == grant_id))

    async def delete_expired(self, now: float) -> int:
        """Delete codes that expired before ``now``."""
        return await self._delete(delete(AuthCodeTable).where(AuthCodeTable.expires_at < now))


class TokenRepository(BaseRepository):
    """MCP access and refresh tokens (``tokens``), looked up by hash."""

    async def create(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        token_hash: str,
        kind: TokenKind,
        grant_id: str,
        client_id: str,
        scopes: str,
        expires_at: int,
    ) -> None:
        """Store a new token. ``scopes`` is the space-separated scope list."""
        async with self._db.session() as session:
            session.add(
                TokenTable(
                    token_hash=token_hash,
                    kind=kind,
                    grant_id=grant_id,
                    client_id=client_id,
                    scopes=scopes,
                    expires_at=expires_at,
                )
            )

    async def get_active_with_grant(
        self, token_hash: str, kind: TokenKind, now: float
    ) -> tuple[TokenTable, GrantTable] | None:
        """Return an unexpired token of the given kind together with its grant."""
        async with self._db.session() as session:
            result = await session.execute(
                select(TokenTable, GrantTable)
                .join(GrantTable, GrantTable.grant_id == TokenTable.grant_id)
                .where(
                    TokenTable.token_hash == token_hash,
                    TokenTable.kind == kind,
                    TokenTable.expires_at >= now,
                )
            )
            row = result.one_or_none()
            return (row[0], row[1]) if row is not None else None

    async def delete_for_grant(self, grant_id: str) -> int:
        """Delete all tokens of a grant."""
        return await self._delete(delete(TokenTable).where(TokenTable.grant_id == grant_id))

    async def delete_expired(self, now: float) -> int:
        """Delete tokens that expired before ``now``."""
        return await self._delete(delete(TokenTable).where(TokenTable.expires_at < now))


@dataclass(frozen=True)
class Repositories:
    """One repository per table, all sharing the same ``Database``."""

    clients: ClientRepository
    pending_auth: PendingAuthRepository
    grants: GrantRepository
    auth_codes: AuthCodeRepository
    tokens: TokenRepository

    @classmethod
    def from_database(cls, db: Database) -> "Repositories":
        """Create every repository on top of ``db``."""
        return cls(
            clients=ClientRepository(db),
            pending_auth=PendingAuthRepository(db),
            grants=GrantRepository(db),
            auth_codes=AuthCodeRepository(db),
            tokens=TokenRepository(db),
        )
