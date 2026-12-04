"""
Tests for the hosted-mode composition root in auth/container.py and the startup schema
creation in auth/db/schema.py.
"""

import asyncio
import os
import pathlib
import sqlite3
import sys
from contextlib import closing

import pytest
from cryptography.fernet import Fernet  # pylint: disable=import-error

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
os.environ.setdefault("API_KEY", "test")
os.environ.setdefault("ATHLETE_ID", "i1")

from intervals_mcp_server.auth.container import (  # pylint: disable=wrong-import-position  # noqa: E402
    Container,
    get_container,
    init_container,
    set_container,
)
from intervals_mcp_server.auth.db.database import Database  # pylint: disable=wrong-import-position  # noqa: E402
from intervals_mcp_server.auth.db.schema import create_schema  # pylint: disable=wrong-import-position  # noqa: E402
from intervals_mcp_server.auth.service.crypto import SecretCipher  # pylint: disable=wrong-import-position  # noqa: E402
from intervals_mcp_server.config import get_config  # pylint: disable=wrong-import-position  # noqa: E402

KEY = Fernet.generate_key().decode()
TABLES = {"clients", "pending_auth", "grants", "auth_codes", "tokens"}


def _sqlite_names(db_path: pathlib.Path, kind: str) -> set[str]:
    with closing(sqlite3.connect(db_path)) as conn:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type = ?", (kind,)).fetchall()
    return {name for (name,) in rows if not name.startswith("sqlite_")}


def test_create_schema_creates_tables_indexes_and_wal(tmp_path):
    """create_schema() makes the folder, every table and index, and turns on WAL."""
    db_path = tmp_path / "sub" / "auth.sqlite3"
    create_schema(str(db_path))

    assert _sqlite_names(db_path, "table") == TABLES
    assert _sqlite_names(db_path, "index") == {"tokens_grant_idx", "auth_codes_grant_idx"}
    with closing(sqlite3.connect(db_path)) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone() == ("wal",)


def test_create_schema_keeps_existing_data(tmp_path):
    """Running create_schema() on an existing database leaves its rows alone."""
    db_path = tmp_path / "auth.sqlite3"
    create_schema(str(db_path))
    with closing(sqlite3.connect(db_path)) as conn:
        with conn:  # commits the insert
            conn.execute("INSERT INTO clients (client_id, info, created_at) VALUES ('c1', '{}', 1)")

    create_schema(str(db_path))

    with closing(sqlite3.connect(db_path)) as conn:
        assert conn.execute("SELECT client_id FROM clients").fetchall() == [("c1",)]


def test_repositories_share_the_container_database():
    """Every repository is built on the container's Database, so they can share a session."""

    async def _main() -> None:
        container = Container(Database.in_memory(), SecretCipher(KEY))
        await container.db.create_tables()
        try:
            repos = container.repositories
            async with container.db.session():
                await repos.grants.create("g1", "c1", "i42", b"enc", 100.0)
                await repos.auth_codes.create("h", "g1", "c1", "{}", 200.0)
            assert await repos.grants.get("g1") is not None
            assert await repos.auth_codes.get("h") is not None
        finally:
            await container.dispose()

    asyncio.run(_main())


def test_init_container_creates_schema_and_installs_container(monkeypatch, tmp_path):
    """init_container() creates the tables and makes the container available to get_container()."""
    db_path = tmp_path / "auth.sqlite3"
    config = get_config()
    monkeypatch.setattr(config, "db_path", str(db_path))
    monkeypatch.setattr(config, "token_encryption_key", KEY)
    container = init_container(config)
    try:
        assert get_container() is container
        assert str(container.db.engine.url.database) == str(db_path)
        assert _sqlite_names(db_path, "table") == TABLES
    finally:
        set_container(None)
        asyncio.run(container.dispose())


def test_get_container_requires_initialization():
    """get_container() fails clearly instead of building a container on its own."""
    set_container(None)
    with pytest.raises(RuntimeError, match="init_container"):
        get_container()


def test_set_container_overrides_singleton():
    """Tests can inject their own container."""
    injected = Container(Database.in_memory(), SecretCipher(KEY))
    set_container(injected)
    try:
        assert get_container() is injected
    finally:
        set_container(None)
        asyncio.run(injected.dispose())
