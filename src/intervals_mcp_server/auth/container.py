"""
Composition root for hosted-mode persistence.

This is the only module that builds the ``Database``, the repositories, the
``AuthService`` and the ``Housekeeper``. ``build_hosted_mcp()`` calls
``init_container(config)`` once at startup, which also creates any missing tables.
Code that runs later (such as ``api/client.py`` revoking a grant) calls
``get_container()``, and tests install their own container with ``set_container()``.
"""

from intervals_mcp_server.auth.db.database import Database
from intervals_mcp_server.auth.db.repository import Repositories
from intervals_mcp_server.auth.db.schema import create_schema
from intervals_mcp_server.auth.service.auth_service import AuthService
from intervals_mcp_server.auth.service.crypto import SecretCipher
from intervals_mcp_server.auth.service.housekeeping import Housekeeper
from intervals_mcp_server.config import Config


class Container:  # pylint: disable=too-few-public-methods
    """Holds the hosted-mode database connection, repositories and services."""

    def __init__(self, db: Database, cipher: SecretCipher) -> None:
        self.db = db
        self.repositories = Repositories.from_database(db)
        self.auth_service = AuthService(db, self.repositories, cipher)
        self.housekeeper = Housekeeper(db, self.repositories)

    async def dispose(self) -> None:
        """Close the database connections."""
        await self.db.dispose()


_container: Container | None = None  # pylint: disable=invalid-name


def init_container(config: Config) -> Container:
    """Create the tables for ``config.db_path`` and install the process-wide container."""
    create_schema(config.db_path)
    container = Container(
        Database.from_path(config.db_path), SecretCipher(config.token_encryption_key)
    )
    set_container(container)
    return container


def get_container() -> Container:
    """Return the container installed by ``init_container()`` or ``set_container()``."""
    if _container is None:
        raise RuntimeError("The hosted-mode container isn't initialized; call init_container().")
    return _container


def set_container(container: Container | None) -> None:
    """Replace the process-wide container (used by tests). ``None`` removes it."""
    global _container  # pylint: disable=global-statement  # noqa: PLW0603 - singleton pattern
    _container = container
