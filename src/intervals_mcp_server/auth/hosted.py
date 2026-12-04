"""
FastMCP server construction for hosted (multi-user) mode.
"""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import Any

from mcp.server.auth.settings import (  # pylint: disable=import-error
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from mcp.server.fastmcp import FastMCP  # pylint: disable=import-error
from mcp.server.transport_security import TransportSecuritySettings  # pylint: disable=import-error
from starlette.applications import Starlette  # pylint: disable=import-error
from starlette.requests import Request  # pylint: disable=import-error
from starlette.responses import JSONResponse, Response  # pylint: disable=import-error

from intervals_mcp_server.auth.login import register_login_routes
from intervals_mcp_server.auth.models import MCP_SCOPE
from intervals_mcp_server.auth.container import Container, init_container
from intervals_mcp_server.auth.provider import HostedOAuthProvider
from intervals_mcp_server.config import Config, validate_hosted_config


class HostedFastMCP(FastMCP):
    """FastMCP whose HTTP app runs hosted-mode housekeeping for the life of the process.

    FastMCP's own ``lifespan`` can't be used for this: with stateless HTTP it runs once
    per request. The Starlette app's lifespan runs once per process, so the purge task
    is started there and the database is disposed when the app shuts down.
    """

    def __init__(self, *args: Any, container: Container, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.container = container

    def streamable_http_app(self) -> Starlette:
        """Return the SDK's streamable HTTP app with housekeeping added to its lifespan."""
        app = super().streamable_http_app()
        sdk_lifespan = app.router.lifespan_context
        container = self.container

        @asynccontextmanager
        async def lifespan(starlette_app: Starlette) -> AsyncIterator[None]:
            purge_task = asyncio.create_task(container.housekeeper.run_forever())
            try:
                async with sdk_lifespan(starlette_app):
                    yield
            finally:
                purge_task.cancel()
                with suppress(asyncio.CancelledError):
                    await purge_task
                await container.dispose()

        app.router.lifespan_context = lifespan
        return app


def build_hosted_mcp(config: Config) -> HostedFastMCP:
    """Create the FastMCP instance with OAuth, the login page and a health check.

    Uses stateless streamable HTTP so every request carries its own bearer token and
    restarts don't invalidate client sessions. No FastMCP lifespan is set: with
    stateless HTTP it runs once per request, so closing shared resources there would
    break concurrent requests. Process-wide work lives in ``HostedFastMCP`` instead.
    """
    validate_hosted_config(config)
    container = init_container(config)
    provider = HostedOAuthProvider(container.auth_service, config.public_base_url)

    server = HostedFastMCP(
        "intervals-icu",
        container=container,
        host=config.host,
        port=config.port,
        stateless_http=True,
        auth_server_provider=provider,
        auth=AuthSettings(
            issuer_url=config.public_base_url,  # type: ignore[arg-type]
            resource_server_url=f"{config.public_base_url}/mcp",  # type: ignore[arg-type]
            required_scopes=[MCP_SCOPE],
            client_registration_options=ClientRegistrationOptions(
                enabled=True,
                valid_scopes=[MCP_SCOPE],
                default_scopes=[MCP_SCOPE],
            ),
            revocation_options=RevocationOptions(enabled=True),
        ),
        # Newer SDKs turn on Host/Origin checks when bound to localhost, which rejects
        # the public Host header a reverse proxy forwards. Every /mcp request needs a
        # bearer token, so DNS-rebinding protection adds nothing here.
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    register_login_routes(server, provider)

    @server.custom_route("/healthz", methods=["GET"], include_in_schema=False)
    async def healthz(_request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    return server
