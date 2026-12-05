"""
Consent page and Intervals.icu OAuth callback for hosted mode.

``GET /login?req=<id>`` shows which MCP client is asking for access. ``POST /login``
either cancels or sends the user to Intervals.icu to authorize this server.
Intervals.icu then redirects to ``GET /oauth/callback``, which exchanges the code for an
Intervals.icu token, creates a grant and redirects back to the MCP client with an
authorization code.
"""

import html
import logging
import time
from collections import defaultdict, deque
from http import HTTPStatus
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP  # pylint: disable=import-error
from starlette.requests import Request  # pylint: disable=import-error
from starlette.responses import HTMLResponse, RedirectResponse, Response  # pylint: disable=import-error

from intervals_mcp_server.auth.intervals_oauth import CALLBACK_PATH, authorize_url, exchange_code
from intervals_mcp_server.auth.provider import LOGIN_PATH, HostedOAuthProvider
from intervals_mcp_server.auth.service.records import PendingAuthorization
from intervals_mcp_server.config import get_config

logger = logging.getLogger("intervals_icu_mcp_server")

MAX_REQUESTS_PER_IP_PER_MINUTE = 10


class _RateLimiter:  # pylint: disable=too-few-public-methods
    """In-memory sliding-window limiter keyed by client IP."""

    def __init__(self, limit: int, window_seconds: float) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        """Record a hit for ``key`` and return whether it is within the limit."""
        now = time.monotonic()
        hits = self._hits[key]
        while hits and now - hits[0] > self.window_seconds:
            hits.popleft()
        if len(hits) >= self.limit:
            return False
        hits.append(now)
        if len(self._hits) > 10_000:
            # Drop idle keys so the table can't grow without bound.
            for idle in [
                k for k, v in self._hits.items() if not v or now - v[-1] > self.window_seconds
            ]:
                del self._hits[idle]
        return True


# Shared by the consent form POST and the OAuth callback (which calls Intervals.icu).
_login_limiter = _RateLimiter(MAX_REQUESTS_PER_IP_PER_MINUTE, 60.0)


def _client_ip(request: Request) -> str:
    """Return the client IP, preferring the address appended by the reverse proxy."""
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


def _redirect_source(redirect_uri: str) -> str:
    """Return the CSP source expression for the client's redirect URI."""
    parsed = urlparse(redirect_uri)
    if parsed.scheme in ("http", "https"):
        return f"{parsed.scheme}://{parsed.netloc}"
    return f"{parsed.scheme}:"


def _security_headers(*form_targets: str) -> dict[str, str]:
    # Browsers apply form-action to the redirect that follows a form POST, so the
    # Intervals.icu and client redirect origins have to be allowed alongside 'self'.
    form_action = " ".join(("'self'", *form_targets))
    return {
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": (
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
            f"frame-ancestors 'none'; form-action {form_action}"
        ),
    }


_STYLE = """
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#f4f5f7;color:#1d2330;
margin:0;padding:16px;display:flex;justify-content:center}
main{background:#fff;max-width:420px;width:100%;margin-top:6vh;padding:28px;border-radius:12px;
box-shadow:0 1px 3px rgba(0,0,0,.08)}
h1{font-size:1.3rem;margin:0 0 8px}p{line-height:1.45;margin:0 0 14px}
label{display:block;font-weight:600;margin:14px 0 6px}
input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #c5cad3;border-radius:8px;font-size:1rem}
.hint{color:#5b6475;font-size:.85rem;margin-top:6px}
.error{background:#fdecec;color:#8a1c1c;padding:10px 12px;border-radius:8px}
.actions{display:flex;gap:10px;margin-top:22px}
button{flex:1;padding:11px;border-radius:8px;border:0;font-size:1rem;cursor:pointer}
.primary{background:#2457d6;color:#fff}.secondary{background:#e7e9ee;color:#1d2330}
@media (prefers-color-scheme:dark){body{background:#14171c;color:#e6e8ec}
main{background:#1d2128;box-shadow:none}input{background:#14171c;color:#e6e8ec;border-color:#3a404b}
.hint{color:#9aa3b2}.secondary{background:#2c313a;color:#e6e8ec}.error{background:#3d1c1c;color:#f3b4b4}}
"""


def _page(title: str, body: str) -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{html.escape(title)}</title><style>{_STYLE}</style></head>"
        f"<body><main>{body}</main></body></html>"
    )


def _message_response(title: str, message: str, status_code: int) -> HTMLResponse:
    body = f"<h1>{html.escape(title)}</h1><p>{html.escape(message)}</p>"
    return HTMLResponse(_page(title, body), status_code=status_code, headers=_security_headers())


def _consent_response(pending: PendingAuthorization, client_name: str) -> HTMLResponse:
    redirect_uri = str(pending.params.redirect_uri)
    redirect_host = urlparse(redirect_uri).netloc or urlparse(redirect_uri).scheme
    body = f"""
<h1>Connect Intervals.icu</h1>
<p><strong>{html.escape(client_name)}</strong> ({html.escape(redirect_host)}) is asking to read and
modify your Intervals.icu data. Only continue if you started this connection yourself.</p>
<p class="hint">You'll sign in on Intervals.icu and approve access there. You can disconnect
this server at any time in your Intervals.icu settings.</p>
<form method="post" action="{LOGIN_PATH}">
<input type="hidden" name="req" value="{html.escape(pending.id)}">
<div class="actions">
<button class="secondary" type="submit" name="action" value="cancel">Cancel</button>
<button class="primary" type="submit" name="action" value="continue">Continue with Intervals.icu</button>
</div>
</form>"""
    return HTMLResponse(
        _page("Connect Intervals.icu", body),
        headers=_security_headers(
            _redirect_source(get_config().intervals_oauth_base_url),
            _redirect_source(redirect_uri),
        ),
    )


def _redirect(url: str, *form_targets: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=302, headers=_security_headers(*form_targets))


_EXPIRED_TITLE = "Sign-in link expired"
_EXPIRED_MESSAGE = (
    "This sign-in link is invalid or has expired. Start the connection again from your MCP client."
)


def register_login_routes(mcp: FastMCP, provider: HostedOAuthProvider) -> None:
    """Register the consent page and OAuth callback routes on the FastMCP server."""

    async def _load(pending_id: str) -> tuple[PendingAuthorization, str] | None:
        pending = await provider.get_pending(pending_id) if pending_id else None
        if pending is None:
            return None
        client = await provider.get_client(pending.client_id)
        if client is None:
            return None
        return pending, client.client_name or "An MCP client"

    def _too_many_requests() -> HTMLResponse:
        return _message_response(
            "Too many attempts",
            "Too many sign-in attempts. Wait a minute and try again.",
            HTTPStatus.TOO_MANY_REQUESTS,
        )

    @mcp.custom_route(LOGIN_PATH, methods=["GET"], include_in_schema=False)
    async def login_page(request: Request) -> Response:
        loaded = await _load(request.query_params.get("req", ""))
        if loaded is None:
            return _message_response(_EXPIRED_TITLE, _EXPIRED_MESSAGE, HTTPStatus.BAD_REQUEST)
        return _consent_response(*loaded)

    @mcp.custom_route(LOGIN_PATH, methods=["POST"], include_in_schema=False)
    async def login_submit(request: Request) -> Response:
        if not _login_limiter.allow(_client_ip(request)):
            return _too_many_requests()

        form = await request.form()
        loaded = await _load(str(form.get("req", "")))
        if loaded is None:
            return _message_response(_EXPIRED_TITLE, _EXPIRED_MESSAGE, HTTPStatus.BAD_REQUEST)
        pending, _client_name = loaded

        if form.get("action") == "cancel":
            redirect_uri = str(pending.params.redirect_uri)
            return _redirect(await provider.deny_login(pending), _redirect_source(redirect_uri))

        config = get_config()
        return _redirect(
            authorize_url(config, pending.id), _redirect_source(config.intervals_oauth_base_url)
        )

    @mcp.custom_route(CALLBACK_PATH, methods=["GET"], include_in_schema=False)
    async def oauth_callback(request: Request) -> Response:  # pylint: disable=too-many-return-statements
        if not _login_limiter.allow(_client_ip(request)):
            return _too_many_requests()

        params = request.query_params
        loaded = await _load(params.get("state", ""))
        if loaded is None:
            return _message_response(_EXPIRED_TITLE, _EXPIRED_MESSAGE, HTTPStatus.BAD_REQUEST)
        pending, _client_name = loaded

        if params.get("error"):
            # The user declined on Intervals.icu (error=access_denied) or it failed there.
            return _redirect(await provider.deny_login(pending))

        code = params.get("code", "")
        if not code:
            return _message_response(
                "Sign-in failed",
                "Intervals.icu did not return an authorization code. Start the connection "
                "again from your MCP client.",
                HTTPStatus.BAD_REQUEST,
            )

        token, error = await exchange_code(get_config(), code, pending.id)
        if token is None:
            return _message_response(
                "Sign-in failed", error or "Sign-in failed.", HTTPStatus.BAD_GATEWAY
            )

        redirect_url = await provider.complete_login(pending, token.athlete_id, token.access_token)
        if redirect_url is None:
            return _message_response(
                "Sign-in link already used",
                "This sign-in link was already used. Start the connection again from your MCP client.",
                HTTPStatus.BAD_REQUEST,
            )
        logger.info("Hosted login completed for athlete %s", token.athlete_id)
        return _redirect(redirect_url)
