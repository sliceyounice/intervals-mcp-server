"""
Tests for hosted (multi-user) mode: the consent page, the Intervals.icu OAuth callback
and the full OAuth flow from client registration to an authenticated tool call.

Intervals.icu (its OAuth endpoints and the API) is replaced by an httpx MockTransport so
the tests can check which athlete and token each request used.
"""

import asyncio
import base64
import hashlib
import json
import os
import pathlib
import secrets
import sqlite3
import sys
import time
from contextlib import closing
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx  # pylint: disable=import-error
import pytest  # pylint: disable=import-error
from cryptography.fernet import Fernet  # pylint: disable=import-error
from starlette.testclient import TestClient  # pylint: disable=import-error

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
os.environ.setdefault("API_KEY", "test")
os.environ.setdefault("ATHLETE_ID", "i1")

from intervals_mcp_server.api import client as client_module  # pylint: disable=wrong-import-position
from intervals_mcp_server.auth import context as context_module  # pylint: disable=wrong-import-position
from intervals_mcp_server.auth import login as login_module  # pylint: disable=wrong-import-position
from intervals_mcp_server.auth.hosted import HostedFastMCP, build_hosted_mcp  # pylint: disable=wrong-import-position
from intervals_mcp_server.auth.models import GrantAccessToken  # pylint: disable=wrong-import-position
from intervals_mcp_server.auth.container import set_container  # pylint: disable=wrong-import-position
from intervals_mcp_server.config import get_config  # pylint: disable=wrong-import-position
from intervals_mcp_server.server import get_gear_list, get_wellness_data  # pylint: disable=wrong-import-position
from intervals_mcp_server.tools import gear as gear_module  # pylint: disable=wrong-import-position
from intervals_mcp_server.utils import validation as validation_module  # pylint: disable=wrong-import-position

BASE_URL = "http://localhost:8000"
REDIRECT_URI = "http://localhost:9999/callback"
INTERVALS_URL = "https://intervals.icu"
OAUTH_CLIENT_ID = "intervals-app-id"
OAUTH_CLIENT_SECRET = "intervals-app-secret"
OAUTH_SCOPES = "ACTIVITY:WRITE,WELLNESS:WRITE"


def _challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


class FakeIntervals:
    """Records requests and answers like Intervals.icu's OAuth endpoints and API.

    Like Intervals.icu (as users report it), a new authorization invalidates the
    athlete's previous access token.
    """

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.codes: dict[str, str] = {}  # authorization code -> PKCE challenge
        self.valid_tokens: set[str] = set()
        self.current_token = ""
        self.reject_exchange = False

    def authorize(self, query: dict[str, list[str]]) -> str:
        """Approve an authorize request the way the user would on Intervals.icu."""
        assert query["client_id"] == [OAUTH_CLIENT_ID]
        assert query["code_challenge_method"] == ["S256"]
        code = secrets.token_urlsafe(16)
        self.codes[code] = query["code_challenge"][0]
        return code

    def _token(self, request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        challenge = self.codes.pop(form.get("code", ""), None)
        if (
            self.reject_exchange
            or challenge is None
            or form.get("client_id") != OAUTH_CLIENT_ID
            or form.get("client_secret") != OAUTH_CLIENT_SECRET
            or _challenge(form.get("code_verifier", "")) != challenge
        ):
            return httpx.Response(400, json={"error": "invalid_grant"})
        self.current_token = secrets.token_hex(16)
        self.valid_tokens = {self.current_token}
        return httpx.Response(
            200,
            json={
                "token_type": "Bearer",
                "access_token": self.current_token,
                "scope": OAUTH_SCOPES,
                "athlete": {"id": "i42", "name": "Test Athlete"},
            },
        )

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Answer a request the way Intervals.icu would for athlete i42."""
        self.requests.append(request)
        path = request.url.path
        if path == "/api/oauth/token" and request.method == "POST":
            return self._token(request)
        authorization = request.headers.get("authorization", "")
        if authorization.removeprefix("Bearer ") not in self.valid_tokens:
            return httpx.Response(401, text="unauthorized")
        if path.endswith("/athlete/i42/wellness"):
            return httpx.Response(200, json=[{"id": "2024-01-01", "ctl": 50, "restingHR": 48}])
        if path.endswith("/athlete/i42/gear"):
            return httpx.Response(200, json=[{"id": "b1", "name": "Road Bike", "type": "Bike"}])
        return httpx.Response(403, text="forbidden")


def _build_hosted_server(tmp_path, monkeypatch) -> tuple[HostedFastMCP, FakeIntervals]:
    """Switch the shared config to hosted mode and build a hosted server."""
    config = get_config()
    monkeypatch.setattr(config, "auth_mode", "hosted")
    monkeypatch.setattr(config, "api_key", "")
    monkeypatch.setattr(config, "athlete_id", "")
    monkeypatch.setattr(config, "public_base_url", BASE_URL)
    monkeypatch.setattr(config, "token_encryption_key", Fernet.generate_key().decode())
    monkeypatch.setattr(config, "db_path", str(tmp_path / "auth.sqlite3"))
    monkeypatch.setattr(config, "intervals_oauth_client_id", OAUTH_CLIENT_ID)
    monkeypatch.setattr(config, "intervals_oauth_client_secret", OAUTH_CLIENT_SECRET)
    monkeypatch.setattr(config, "intervals_oauth_scopes", OAUTH_SCOPES)
    monkeypatch.setattr(config, "intervals_oauth_base_url", INTERVALS_URL)

    fake = FakeIntervals()
    monkeypatch.setattr(
        client_module,
        "httpx_client",
        httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)),
    )
    monkeypatch.setattr(
        login_module,
        "_login_limiter",
        login_module._RateLimiter(1000, 60.0),  # pylint: disable=protected-access
    )
    gear_module._GEAR_RAW_CACHE.clear()  # pylint: disable=protected-access

    server = build_hosted_mcp(config)  # also creates the tables and installs the container
    server.add_tool(get_wellness_data)
    server.add_tool(get_gear_list)
    return server, fake


@pytest.fixture(name="hosted")
def hosted_fixture(tmp_path, monkeypatch):
    """Run a hosted server; leaving the TestClient runs the app's shutdown, which disposes the database."""
    server, fake = _build_hosted_server(tmp_path, monkeypatch)
    try:
        with TestClient(server.streamable_http_app()) as http:
            yield http, fake, server.container.auth_service
    finally:
        set_container(None)


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    return verifier, _challenge(verifier)


def _register(http: TestClient) -> str:
    response = http.post(
        "/register",
        json={
            "redirect_uris": [REDIRECT_URI],
            "client_name": "Test Client",
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["client_id"]


def _start_login(http: TestClient, client_id: str, challenge: str) -> str:
    """Call /authorize and return the pending login id from the redirect."""
    response = http.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "client-state",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302, response.text
    location = urlparse(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == f"{BASE_URL}/login"
    return parse_qs(location.query)["req"][0]


def _submit_consent(http: TestClient, req: str, action: str = "continue") -> httpx.Response:
    return http.post("/login", data={"req": req, "action": action}, follow_redirects=False)


def _intervals_authorize_query(http: TestClient, req: str) -> dict[str, list[str]]:
    """Continue on the consent page and return the Intervals.icu authorize query."""
    response = _submit_consent(http, req)
    assert response.status_code == 302, response.text
    location = urlparse(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == (
        f"{INTERVALS_URL}/oauth/authorize"
    )
    return parse_qs(location.query)


def _callback(http: TestClient, **params: str) -> httpx.Response:
    return http.get("/oauth/callback", params=params, follow_redirects=False)


def _approve_on_intervals(http: TestClient, fake: FakeIntervals, req: str) -> httpx.Response:
    """Continue, approve on (fake) Intervals.icu and return the callback response."""
    query = _intervals_authorize_query(http, req)
    code = fake.authorize(query)
    return _callback(http, code=code, state=query["state"][0])


def _login(http: TestClient, fake: FakeIntervals) -> dict[str, Any]:
    """Run the whole flow and return the token response plus the client id."""
    client_id = _register(http)
    verifier, challenge = _pkce()
    req = _start_login(http, client_id, challenge)
    response = _approve_on_intervals(http, fake, req)
    assert response.status_code == 302, response.text
    query = parse_qs(urlparse(response.headers["location"]).query)
    assert query["state"] == ["client-state"]
    token_response = http.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": query["code"][0],
            "redirect_uri": REDIRECT_URI,
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert token_response.status_code == 200, token_response.text
    return {
        **token_response.json(),
        "client_id": client_id,
        "code": query["code"][0],
        "verifier": verifier,
    }


def _call_tool(
    http: TestClient, token: str, name: str, arguments: dict[str, Any] | None = None
) -> httpx.Response:
    return http.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        },
    )


def _tool_text(response: httpx.Response) -> str:
    assert response.status_code == 200, response.text
    for line in response.text.splitlines():
        if line.startswith("data: "):
            payload = json.loads(line[len("data: ") :])
            return payload["result"]["content"][0]["text"]
    raise AssertionError(f"No tool result in response: {response.text}")


def _grant_count(tmp_path) -> int:
    with closing(sqlite3.connect(tmp_path / "auth.sqlite3")) as conn:
        return conn.execute("SELECT COUNT(*) FROM grants").fetchone()[0]


def test_full_flow_uses_signed_in_users_token(hosted):
    """A tool call made with the issued token uses that user's Intervals.icu token and athlete."""
    http, fake, _store = hosted
    tokens = _login(http, fake)

    text = _tool_text(_call_tool(http, tokens["access_token"], "get_wellness_data"))

    assert "Wellness Data" in text
    wellness_request = fake.requests[-1]
    assert wellness_request.url.path == "/api/v1/athlete/i42/wellness"
    assert wellness_request.headers["authorization"] == f"Bearer {fake.current_token}"


def test_consent_page_shows_client_and_security_headers(hosted):
    """The consent page names the requesting client and can't be framed."""
    http, _fake, _store = hosted
    req = _start_login(http, _register(http), _pkce()[1])

    response = http.get("/login", params={"req": req})

    assert response.status_code == 200
    assert "Test Client" in response.text
    assert "localhost:9999" in response.text
    assert "api_key" not in response.text
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"
    assert (
        f"form-action 'self' {INTERVALS_URL} http://localhost:9999"
        in response.headers["content-security-policy"]
    )


def test_continue_redirects_to_intervals_authorize(hosted):
    """Continuing sends the user to Intervals.icu with the app, scopes, state and PKCE."""
    http, _fake, _store = hosted
    req = _start_login(http, _register(http), _pkce()[1])

    query = _intervals_authorize_query(http, req)

    assert query["client_id"] == [OAUTH_CLIENT_ID]
    assert query["redirect_uri"] == [f"{BASE_URL}/oauth/callback"]
    assert query["scope"] == [OAUTH_SCOPES]
    assert query["state"] == [req]
    assert query["code_challenge_method"] == ["S256"]
    assert len(query["code_challenge"][0]) == 43


def test_foreign_athlete_is_rejected(hosted):
    """A signed-in user can't read another athlete's data."""
    http, fake, _store = hosted
    tokens = _login(http, fake)
    requests_before = len(fake.requests)

    text = _tool_text(
        _call_tool(http, tokens["access_token"], "get_wellness_data", {"athlete_id": "i99"})
    )

    assert "only access the athlete you signed in with (i42)" in text
    assert len(fake.requests) == requests_before


def test_mcp_requires_token(hosted):
    """Unauthenticated MCP requests get a 401 pointing at the resource metadata."""
    http, _fake, _store = hosted

    response = _call_tool(http, "not-a-token", "get_wellness_data")

    assert response.status_code == 401
    assert "resource_metadata" in response.headers["www-authenticate"]
    metadata = http.get("/.well-known/oauth-protected-resource/mcp").json()
    assert metadata["resource"] == f"{BASE_URL}/mcp"


def test_refresh_rotates_tokens(hosted):
    """Refreshing issues new tokens and invalidates the old ones."""
    http, fake, _store = hosted
    tokens = _login(http, fake)

    refreshed = http.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": tokens["client_id"],
        },
    )

    assert refreshed.status_code == 200, refreshed.text
    new_tokens = refreshed.json()
    assert _call_tool(http, tokens["access_token"], "get_wellness_data").status_code == 401
    assert "Wellness Data" in _tool_text(
        _call_tool(http, new_tokens["access_token"], "get_wellness_data")
    )
    reused = http.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": tokens["client_id"],
        },
    )
    assert reused.status_code == 400


def test_authorization_code_is_single_use(hosted):
    """Exchanging the same code twice fails."""
    http, fake, _store = hosted
    tokens = _login(http, fake)

    second = http.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": tokens["code"],
            "redirect_uri": REDIRECT_URI,
            "client_id": tokens["client_id"],
            "code_verifier": tokens["verifier"],
        },
    )

    assert second.status_code == 400
    assert second.json()["error"] == "invalid_grant"


def test_rejected_intervals_token_revokes_grant(hosted):
    """When Intervals.icu rejects the stored token, the user is told to reconnect and the token stops working."""
    http, fake, _store = hosted
    tokens = _login(http, fake)
    fake.valid_tokens.clear()  # e.g. the user disconnected the app on Intervals.icu

    text = _tool_text(_call_tool(http, tokens["access_token"], "get_wellness_data"))

    assert "Reconnect the Intervals.icu connector" in text
    assert _call_tool(http, tokens["access_token"], "get_wellness_data").status_code == 401


def test_second_client_keeps_first_client_working(hosted):
    """Signing in again for the same athlete moves the new Intervals.icu token to older grants."""
    http, fake, _store = hosted
    first = _login(http, fake)
    first_intervals_token = fake.current_token
    _login(http, fake)
    assert fake.current_token != first_intervals_token

    text = _tool_text(_call_tool(http, first["access_token"], "get_wellness_data"))

    assert "Wellness Data" in text
    assert fake.requests[-1].headers["authorization"] == f"Bearer {fake.current_token}"


def test_legacy_api_key_grant_must_sign_in_again(hosted, tmp_path):
    """Grants created before Intervals.icu OAuth (holding a bare API key) are no longer accepted."""
    http, fake, _store = hosted
    tokens = _login(http, fake)
    cipher = Fernet(get_config().token_encryption_key.encode())
    with closing(sqlite3.connect(tmp_path / "auth.sqlite3")) as conn:
        with conn:
            conn.execute("UPDATE grants SET api_key_enc = ?", (cipher.encrypt(b"old-api-key"),))

    assert _call_tool(http, tokens["access_token"], "get_wellness_data").status_code == 401


def test_declined_on_intervals_redirects_with_access_denied(hosted):
    """Declining on Intervals.icu sends the user back to the client with access_denied."""
    http, _fake, _store = hosted
    req = _start_login(http, _register(http), _pkce()[1])

    response = _callback(http, error="access_denied", state=req)

    assert response.status_code == 302
    query = parse_qs(urlparse(response.headers["location"]).query)
    assert query["error"] == ["access_denied"]
    assert query["state"] == ["client-state"]
    assert http.get("/login", params={"req": req}).status_code == 400


def test_failed_token_exchange_creates_no_grant(hosted, tmp_path):
    """If Intervals.icu rejects the code, the user sees an error page and nothing is stored."""
    http, fake, _store = hosted
    req = _start_login(http, _register(http), _pkce()[1])
    fake.reject_exchange = True

    response = _approve_on_intervals(http, fake, req)

    assert response.status_code == 502
    assert "did not accept the sign-in" in response.text
    assert _grant_count(tmp_path) == 0


def test_callback_without_code_or_with_unknown_state(hosted):
    """A callback must carry a code and the state of a live pending login."""
    http, _fake, _store = hosted
    req = _start_login(http, _register(http), _pkce()[1])

    assert _callback(http, state=req).status_code == 400
    assert _callback(http, code="c", state="missing").status_code == 400
    assert _callback(http, code="c").status_code == 400


def test_callback_cannot_be_replayed(hosted, tmp_path):
    """A pending login completes once; replaying the callback doesn't create another grant."""
    http, fake, _store = hosted
    req = _start_login(http, _register(http), _pkce()[1])
    query = _intervals_authorize_query(http, req)
    code = fake.authorize(query)
    assert _callback(http, code=code, state=req).status_code == 302

    replay = _callback(http, code=fake.authorize(query), state=req)

    assert replay.status_code == 400
    assert _grant_count(tmp_path) == 1


def test_cancel_redirects_with_access_denied(hosted):
    """Cancelling on the consent page sends the user back to the client with access_denied."""
    http, _fake, _store = hosted
    req = _start_login(http, _register(http), _pkce()[1])

    response = _submit_consent(http, req, action="cancel")

    assert response.status_code == 302
    query = parse_qs(urlparse(response.headers["location"]).query)
    assert query["error"] == ["access_denied"]
    assert query["state"] == ["client-state"]
    assert http.get("/login", params={"req": req}).status_code == 400


def test_unknown_login_request(hosted):
    """An unknown or expired sign-in link shows an error page."""
    http, _fake, _store = hosted

    assert http.get("/login", params={"req": "missing"}).status_code == 400
    assert _submit_consent(http, "missing").status_code == 400


def test_ip_rate_limit(hosted, monkeypatch):
    """Too many consent posts and callbacks from one IP are throttled."""
    http, _fake, _store = hosted
    monkeypatch.setattr(
        login_module,
        "_login_limiter",
        login_module._RateLimiter(2, 60.0),  # pylint: disable=protected-access
    )

    assert _submit_consent(http, "missing").status_code == 400
    assert _callback(http, code="c", state="missing").status_code == 400
    assert _submit_consent(http, "missing").status_code == 429
    assert _callback(http, code="c", state="missing").status_code == 429


def test_store_never_holds_plaintext_secrets(hosted, tmp_path):
    """Intervals.icu tokens are encrypted and MCP tokens are only stored as hashes."""
    http, fake, _store = hosted
    tokens = _login(http, fake)

    raw = b"".join(path.read_bytes() for path in tmp_path.glob("auth.sqlite3*"))

    assert fake.current_token.encode() not in raw
    assert tokens["access_token"].encode() not in raw
    assert tokens["refresh_token"].encode() not in raw


def test_app_lifespan_purges_at_startup(tmp_path, monkeypatch):
    """Starting the app runs the housekeeping task, which deletes already-expired rows."""
    server, _fake = _build_hosted_server(tmp_path, monkeypatch)
    db_path = tmp_path / "auth.sqlite3"
    with closing(sqlite3.connect(db_path)) as conn:
        with conn:  # commits the insert
            conn.execute(
                "INSERT INTO pending_auth (id, client_id, params, expires_at) VALUES ('old', 'c1', '{}', 1)"
            )

    def _pending_ids() -> list[tuple[str]]:
        with closing(sqlite3.connect(db_path)) as conn:
            return conn.execute("SELECT id FROM pending_auth").fetchall()

    try:
        with TestClient(server.streamable_http_app()):
            for _ in range(200):
                if not _pending_ids():
                    break
                time.sleep(0.01)
            assert not _pending_ids()
    finally:
        set_container(None)


def test_healthz(hosted):
    """The health check is public."""
    http, _fake, _store = hosted

    assert http.get("/healthz").json() == {"status": "ok"}


def _principal(grant_id: str, athlete_id: str = "i42") -> GrantAccessToken:
    return GrantAccessToken(
        token="t",
        client_id="c",
        scopes=["intervals"],
        grant_id=grant_id,
        athlete_id=athlete_id,
        intervals_token="user-oauth-token",
    )


def test_hosted_request_without_principal_never_uses_server_key(monkeypatch):
    """Hosted mode refuses to fall back to the server's API_KEY."""
    config = get_config()
    monkeypatch.setattr(config, "auth_mode", "hosted")
    monkeypatch.setattr(config, "api_key", "server-key")

    _url, _auth, _headers, error = client_module._prepare_request_config(  # pylint: disable=protected-access
        "/athlete/i1/wellness", "explicit-key", "GET"
    )

    assert error is not None and "Not authenticated" in error


def test_hosted_request_uses_principal_token(monkeypatch):
    """Hosted mode sends the signed-in user's OAuth token, ignoring the api_key argument."""
    config = get_config()
    monkeypatch.setattr(config, "auth_mode", "hosted")
    monkeypatch.setattr(client_module, "current_principal", lambda: _principal("g1"))

    _url, auth, headers, error = client_module._prepare_request_config(  # pylint: disable=protected-access
        "/athlete/i42/wellness", "explicit-key", "GET"
    )

    assert error is None
    assert auth is None
    assert headers["Authorization"] == "Bearer user-oauth-token"


def test_resolve_athlete_id_with_principal(monkeypatch):
    """The principal's athlete wins; other athletes are rejected; i-prefix is ignored."""
    monkeypatch.setattr(validation_module, "current_principal", lambda: _principal("g1"))

    assert validation_module.resolve_athlete_id(None, "i1") == ("i42", None)
    assert validation_module.resolve_athlete_id("42", "i1") == ("i42", None)
    athlete_id, error = validation_module.resolve_athlete_id("i99", "i1")
    assert athlete_id == "" and error is not None


def test_gear_cache_is_isolated_per_grant(monkeypatch):
    """Two signed-in users never share cached gear, even for the same athlete id."""
    gear_module._GEAR_RAW_CACHE.clear()  # pylint: disable=protected-access
    calls: list[str] = []

    async def fake_request(*_args, **_kwargs):
        calls.append("call")
        return [{"id": "b1", "name": f"Bike {len(calls)}"}]

    monkeypatch.setattr(gear_module, "make_intervals_request", fake_request)
    monkeypatch.setattr(validation_module, "current_principal", lambda: _principal("g1"))

    monkeypatch.setattr(gear_module, "current_principal", lambda: _principal("g1"))
    first = asyncio.run(gear_module.get_gear_raw(athlete_id="i42"))
    assert asyncio.run(gear_module.get_gear_raw(athlete_id="i42")) == first

    monkeypatch.setattr(gear_module, "current_principal", lambda: _principal("g2"))
    second = asyncio.run(gear_module.get_gear_raw(athlete_id="i42"))

    assert len(calls) == 2
    assert second != first
    gear_module._GEAR_RAW_CACHE.clear()  # pylint: disable=protected-access


def test_current_principal_outside_request():
    """Outside of an MCP request there is no principal."""
    assert context_module.current_principal() is None
