"""
Client side of Intervals.icu OAuth, used by the hosted-mode login.

The server sends the user to Intervals.icu's authorize page and exchanges the code that
comes back to ``CALLBACK_PATH`` for an Intervals.icu access token. Intervals.icu issues
no refresh tokens, and the token response names the athlete who signed in.

See https://forum.intervals.icu/t/intervals-icu-oauth-support/2759.
"""

import base64
import hashlib
import hmac
import logging
from dataclasses import dataclass
from http import HTTPStatus
from typing import Any
from urllib.parse import urlencode

import httpx  # pylint: disable=import-error

from intervals_mcp_server.api.client import get_httpx_client
from intervals_mcp_server.config import Config
from intervals_mcp_server.utils.validation import validate_athlete_id

logger = logging.getLogger("intervals_icu_mcp_server")

CALLBACK_PATH = "/oauth/callback"
AUTHORIZE_PATH = "/oauth/authorize"
TOKEN_PATH = "/api/oauth/token"


@dataclass(frozen=True)
class IntervalsToken:
    """An Intervals.icu access token and the athlete it belongs to."""

    access_token: str
    athlete_id: str
    scope: str


def callback_url(config: Config) -> str:
    """Return the redirect URI registered with the Intervals.icu OAuth app."""
    return f"{config.public_base_url}{CALLBACK_PATH}"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def pkce_verifier(secret: str, pending_id: str) -> str:
    """Derive the PKCE code verifier for a pending login (43 characters).

    Deriving it from a server secret means it never has to be stored, and it can't be
    computed from the pending ID alone.
    """
    digest = hmac.new(
        secret.encode(), b"intervals-oauth-pkce:" + pending_id.encode(), hashlib.sha256
    ).digest()
    return _b64url(digest)


def pkce_challenge(verifier: str) -> str:
    """Return the S256 code challenge for a verifier."""
    return _b64url(hashlib.sha256(verifier.encode()).digest())


def authorize_url(config: Config, pending_id: str) -> str:
    """Return the Intervals.icu authorize URL for a pending login.

    The pending login ID is the OAuth ``state``, so the callback can find it again.
    """
    verifier = pkce_verifier(config.token_encryption_key, pending_id)
    query = urlencode(
        {
            "client_id": config.intervals_oauth_client_id,
            "redirect_uri": callback_url(config),
            "scope": config.intervals_oauth_scopes,
            "state": pending_id,
            "code_challenge": pkce_challenge(verifier),
            "code_challenge_method": "S256",
        }
    )
    return f"{config.intervals_oauth_base_url}{AUTHORIZE_PATH}?{query}"


def _parse_token(body: Any) -> IntervalsToken | None:
    if not isinstance(body, dict):
        return None
    access_token = body.get("access_token")
    athlete = body.get("athlete")
    athlete_id = athlete.get("id") if isinstance(athlete, dict) else None
    if isinstance(athlete_id, int):
        athlete_id = str(athlete_id)
    if not isinstance(access_token, str) or not access_token or not isinstance(athlete_id, str):
        return None
    try:
        validate_athlete_id(athlete_id)
    except ValueError:
        return None
    if not athlete_id:
        return None
    scope = body.get("scope")
    return IntervalsToken(access_token, athlete_id, scope if isinstance(scope, str) else "")


def _missing_scopes(requested: str, granted: str) -> list[str]:
    granted_set = {s.strip() for s in granted.split(",") if s.strip()}
    missing = []
    for scope in (s.strip() for s in requested.split(",") if s.strip()):
        # WRITE implies READ.
        name, _, access = scope.partition(":")
        if scope in granted_set or (access == "READ" and f"{name}:WRITE" in granted_set):
            continue
        missing.append(scope)
    return missing


async def exchange_code(
    config: Config, code: str, pending_id: str
) -> tuple[IntervalsToken | None, str | None]:
    """Exchange an authorization code from the callback for an Intervals.icu token.

    Returns:
        Tuple of (token, error_message). Exactly one of them is None.
    """
    client = await get_httpx_client()
    try:
        response = await client.post(
            f"{config.intervals_oauth_base_url}{TOKEN_PATH}",
            data={
                "client_id": config.intervals_oauth_client_id,
                "client_secret": config.intervals_oauth_client_secret,
                "code": code,
                "code_verifier": pkce_verifier(config.token_encryption_key, pending_id),
            },
            headers={"User-Agent": config.user_agent, "Accept": "application/json"},
            timeout=15.0,
        )
    except httpx.HTTPError as exc:
        logger.warning("Token exchange could not reach Intervals.icu: %s", type(exc).__name__)
        return None, "Could not reach Intervals.icu. Please try again in a moment."

    if response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
        return None, "Intervals.icu is rate limiting requests. Please try again in a minute."
    if response.status_code >= 400:
        logger.warning("Intervals.icu token exchange failed with HTTP %s", response.status_code)
        return None, (
            "Intervals.icu did not accept the sign-in. Start the connection again from your "
            "MCP client."
        )

    try:
        token = _parse_token(response.json())
    except ValueError:
        token = None
    if token is None:
        logger.warning("Intervals.icu token response was missing the token or athlete ID")
        return None, "Intervals.icu returned an unexpected response. Please try again."

    missing = _missing_scopes(config.intervals_oauth_scopes, token.scope)
    if token.scope and missing:
        logger.warning(
            "Athlete %s did not grant scopes %s; some tools will fail",
            token.athlete_id,
            ",".join(missing),
        )
    return token, None
