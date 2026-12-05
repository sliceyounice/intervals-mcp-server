"""
Tests for the Intervals.icu OAuth client in auth/intervals_oauth.py.
"""

import asyncio
import os
import pathlib
import sys
from dataclasses import replace
from urllib.parse import parse_qs, urlparse

import httpx  # pylint: disable=import-error
import pytest
from cryptography.fernet import Fernet  # pylint: disable=import-error

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
os.environ.setdefault("API_KEY", "test")
os.environ.setdefault("ATHLETE_ID", "i1")

from intervals_mcp_server.api import client as client_module  # pylint: disable=wrong-import-position  # noqa: E402
from intervals_mcp_server.auth import intervals_oauth  # pylint: disable=wrong-import-position  # noqa: E402
from intervals_mcp_server.config import Config, validate_hosted_config  # pylint: disable=wrong-import-position  # noqa: E402

CONFIG = Config(
    api_key="",
    athlete_id="",
    intervals_api_base_url="https://intervals.icu/api/v1",
    user_agent="test-agent",
    auth_mode="hosted",
    public_base_url="https://mcp.example.com",
    token_encryption_key="server-secret",
    intervals_oauth_client_id="app-id",
    intervals_oauth_client_secret="app-secret",
    intervals_oauth_scopes="ACTIVITY:WRITE,WELLNESS:READ",
)


def test_pkce_verifier_is_deterministic_secret_bound_and_valid():
    """The verifier depends on the server secret and pending ID and meets the PKCE length rules."""
    verifier = intervals_oauth.pkce_verifier("server-secret", "req1")

    assert verifier == intervals_oauth.pkce_verifier("server-secret", "req1")
    assert verifier != intervals_oauth.pkce_verifier("server-secret", "req2")
    assert verifier != intervals_oauth.pkce_verifier("other-secret", "req1")
    assert len(verifier) == 43
    assert all(c.isalnum() or c in "-_" for c in verifier)


def test_authorize_url_contents():
    """The authorize URL carries the app, callback, scopes, state and S256 challenge."""
    url = urlparse(intervals_oauth.authorize_url(CONFIG, "req1"))
    query = parse_qs(url.query)

    assert f"{url.scheme}://{url.netloc}{url.path}" == "https://intervals.icu/oauth/authorize"
    assert query == {
        "client_id": ["app-id"],
        "redirect_uri": ["https://mcp.example.com/oauth/callback"],
        "scope": ["ACTIVITY:WRITE,WELLNESS:READ"],
        "state": ["req1"],
        "code_challenge": [
            intervals_oauth.pkce_challenge(intervals_oauth.pkce_verifier("server-secret", "req1"))
        ],
        "code_challenge_method": ["S256"],
    }


def test_missing_scopes_treats_write_as_read():
    """WRITE satisfies a requested READ; anything not granted is reported."""
    missing = intervals_oauth._missing_scopes(  # pylint: disable=protected-access
        "ACTIVITY:READ,WELLNESS:WRITE,CALENDAR:READ", "ACTIVITY:WRITE,WELLNESS:READ"
    )

    assert missing == ["WELLNESS:WRITE", "CALENDAR:READ"]


def _exchange(monkeypatch, handler, config: Config = CONFIG):
    monkeypatch.setattr(
        client_module, "httpx_client", httpx.AsyncClient(transport=httpx.MockTransport(handler))
    )
    return asyncio.run(intervals_oauth.exchange_code(config, "the-code", "req1"))


def test_exchange_code_posts_form_and_parses_token(monkeypatch):
    """The code is exchanged with form data incl. the PKCE verifier; the athlete comes from the response."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "token_type": "Bearer",
                "access_token": "tok",
                "scope": "ACTIVITY:WRITE,WELLNESS:WRITE",
                "athlete": {"id": 2049151, "name": "A"},
            },
        )

    token, error = _exchange(monkeypatch, handler)

    assert error is None
    assert token == intervals_oauth.IntervalsToken(
        "tok", "2049151", "ACTIVITY:WRITE,WELLNESS:WRITE"
    )
    request = seen[0]
    assert request.method == "POST"
    assert str(request.url) == "https://intervals.icu/api/oauth/token"
    assert parse_qs(request.content.decode()) == {
        "client_id": ["app-id"],
        "client_secret": ["app-secret"],
        "code": ["the-code"],
        "code_verifier": [intervals_oauth.pkce_verifier("server-secret", "req1")],
    }


def test_exchange_code_uses_configured_base_url(monkeypatch):
    """INTERVALS_OAUTH_BASE_URL redirects the token exchange."""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(400)

    _exchange(
        monkeypatch, handler, replace(CONFIG, intervals_oauth_base_url="https://staging.test")
    )

    assert seen == ["https://staging.test/api/oauth/token"]


@pytest.mark.parametrize(
    ("status", "body", "message"),
    [
        (400, {"error": "invalid_grant"}, "did not accept the sign-in"),
        (401, {}, "did not accept the sign-in"),
        (429, {}, "rate limiting"),
        (200, {"access_token": "tok"}, "unexpected response"),
        (200, {"access_token": "tok", "athlete": {"id": "not-an-id"}}, "unexpected response"),
        (200, {"athlete": {"id": "i42"}}, "unexpected response"),
        (200, [], "unexpected response"),
    ],
)
def test_exchange_code_errors(monkeypatch, status, body, message):
    """Failed exchanges and malformed responses become user-facing messages."""
    token, error = _exchange(monkeypatch, lambda _request: httpx.Response(status, json=body))

    assert token is None
    assert error is not None and message in error


def test_exchange_code_network_error(monkeypatch):
    """A network failure is reported instead of raised."""

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    token, error = _exchange(monkeypatch, handler)

    assert token is None
    assert error is not None and "Could not reach Intervals.icu" in error


def test_hosted_config_requires_oauth_app_credentials():
    """Hosted mode refuses to start without the Intervals.icu OAuth client ID and secret."""
    config = replace(
        CONFIG,
        token_encryption_key=Fernet.generate_key().decode(),
        intervals_oauth_client_id="",
        intervals_oauth_client_secret="",
    )

    with pytest.raises(
        ValueError, match="INTERVALS_OAUTH_CLIENT_ID, INTERVALS_OAUTH_CLIENT_SECRET"
    ):
        validate_hosted_config(config)


def test_hosted_config_accepts_complete_settings():
    """A complete hosted configuration validates."""
    validate_hosted_config(replace(CONFIG, token_encryption_key=Fernet.generate_key().decode()))
