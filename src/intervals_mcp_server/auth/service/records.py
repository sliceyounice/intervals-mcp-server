"""
Values returned by ``AuthService``, and the hashing used for stored codes and tokens.
"""

import hashlib
from dataclasses import dataclass
from typing import Any

from mcp.server.auth.provider import AuthorizationParams  # pylint: disable=import-error


def hash_secret(value: str) -> str:
    """Return the SHA-256 hex digest used to store codes and tokens."""
    return hashlib.sha256(value.encode()).hexdigest()


@dataclass
class PendingAuthorization:
    """An /authorize request waiting for the user to sign in."""

    id: str
    client_id: str
    params: AuthorizationParams
    attempts: int
    expires_at: float


@dataclass
class AuthCodeRecord:
    """A stored authorization code."""

    grant_id: str
    client_id: str
    data: dict[str, Any]
    expires_at: float


@dataclass
class TokenRecord:
    """A stored access or refresh token joined with its grant."""

    grant_id: str
    client_id: str
    scopes: list[str]
    expires_at: int
    athlete_id: str
    intervals_token: str
