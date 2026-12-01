"""
SQLAlchemy table definitions for hosted-mode OAuth state.

These mirror the schema created by ``auth/store.py`` (column names, types,
nullability, defaults, the ``tokens.kind`` check and both indexes), so they can be used
against an existing database file without a migration.

Timestamps are Unix epoch seconds: ``REAL`` (float) everywhere except
``tokens.expires_at``, which is an ``INTEGER``. Authorization codes and tokens are
stored only as SHA-256 hex digests, and ``grants.api_key_enc`` holds the
Fernet-encrypted Intervals.icu API key.
"""

from sqlalchemy import REAL, CheckConstraint, Index, Integer, LargeBinary, Text, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):  # pylint: disable=too-few-public-methods
    """Declarative base holding the metadata for all hosted-mode tables."""


class ClientTable(Base):  # pylint: disable=too-few-public-methods
    """A dynamically registered MCP client."""

    __tablename__ = "clients"

    client_id: Mapped[str] = mapped_column(Text, primary_key=True)
    # OAuthClientInformationFull serialized as JSON.
    info: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[float] = mapped_column(REAL, nullable=False)
    # Set when a user first completes a login through this client.
    last_login_at: Mapped[float | None] = mapped_column(REAL, nullable=True)


class PendingAuthTable(Base):  # pylint: disable=too-few-public-methods
    """An /authorize request waiting for the user to submit the login form."""

    __tablename__ = "pending_auth"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    client_id: Mapped[str] = mapped_column(Text, nullable=False)
    # AuthorizationParams serialized as JSON.
    params: Mapped[str] = mapped_column(Text, nullable=False)
    attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    expires_at: Mapped[float] = mapped_column(REAL, nullable=False)


class GrantTable(Base):  # pylint: disable=too-few-public-methods
    """A completed login linking a client to an athlete and their encrypted API key."""

    __tablename__ = "grants"

    grant_id: Mapped[str] = mapped_column(Text, primary_key=True)
    client_id: Mapped[str] = mapped_column(Text, nullable=False)
    athlete_id: Mapped[str] = mapped_column(Text, nullable=False)
    api_key_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[float] = mapped_column(REAL, nullable=False)
    last_used_at: Mapped[float] = mapped_column(REAL, nullable=False)


class AuthCodeTable(Base):  # pylint: disable=too-few-public-methods
    """A one-time authorization code issued for a grant."""

    __tablename__ = "auth_codes"
    __table_args__ = (Index("auth_codes_grant_idx", "grant_id"),)

    code_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    grant_id: Mapped[str] = mapped_column(Text, nullable=False)
    client_id: Mapped[str] = mapped_column(Text, nullable=False)
    # Code exchange data (PKCE challenge, redirect URI, scopes, ...) as JSON.
    data: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[float] = mapped_column(REAL, nullable=False)


class TokenTable(Base):  # pylint: disable=too-few-public-methods
    """An MCP access or refresh token issued for a grant."""

    __tablename__ = "tokens"
    __table_args__ = (
        CheckConstraint("kind IN ('access', 'refresh')"),
        Index("tokens_grant_idx", "grant_id"),
    )

    token_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    grant_id: Mapped[str] = mapped_column(Text, nullable=False)
    client_id: Mapped[str] = mapped_column(Text, nullable=False)
    # Space-separated scope list.
    scopes: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[int] = mapped_column(Integer, nullable=False)
