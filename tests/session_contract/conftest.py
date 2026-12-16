"""Fixtures for the session-contract tests.

The agent and schema tests need no database. The crud tests need Team 1's package, its libraries and a
PostgreSQL server; they use a **separate temporary database** (default ``trc_test_contract`` on the
session-database container) and never touch ``trc_session``. Every test runs inside a transaction that
is rolled back, so no test row is left behind. The database itself is created if it is missing and is
not dropped by the tests.

Settings (all optional): ``TRC_SESSION_TEST_DATABASE_URL`` for another server, ``TEAM1_APP_PATH`` for
Team 1's folder. If the libraries Team 1 needs are not in the active environment but a ``.venv_session``
exists, its packages are added at the END of the search path (they never replace what is installed).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
TEAM1 = Path(os.environ.get("TEAM1_APP_PATH") or ROOT / "external" / "ai-threat-modelling")
TEST_DB = "trc_test_contract"


def _env_value(key: str) -> str | None:
    env = TEAM1 / ".env"
    if not env.is_file():
        return None
    for line in env.read_text(encoding="utf-8").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip().strip('"')
    return None


def _database_urls() -> tuple[str, str] | None:
    """(server URL for creating the database, URL of the test database)."""
    explicit = os.environ.get("TRC_SESSION_TEST_DATABASE_URL")
    if explicit:
        base = explicit.rsplit("/", 1)[0]
        return base + "/postgres", explicit
    user, password = _env_value("POSTGRES_USER"), _env_value("POSTGRES_PASSWORD")
    if not (user and password):
        return None
    base = f"postgresql://{user}:{password}@localhost:5435"
    return f"{base}/postgres", f"{base}/{TEST_DB}"


def _team1_modules() -> Any:
    if not (TEAM1 / "app").is_dir():
        pytest.skip("Team 1's package is not available")
    sys.path.insert(0, str(TEAM1))
    venv_libs = ROOT / ".venv_session" / "Lib" / "site-packages"
    try:
        import sqlalchemy  # noqa: F401
    except ModuleNotFoundError:
        if venv_libs.is_dir():
            sys.path.append(str(venv_libs))
    try:
        import psycopg2  # noqa: F401
        import sqlalchemy  # noqa: F401,F811
    except ModuleNotFoundError:
        pytest.skip("sqlalchemy and psycopg2 are not installed")
    os.environ.setdefault("DATABASE_URL", "postgresql://unused:unused@localhost:5435/unused")
    from app.db import models
    from app.db.database import Base

    return models, Base


@pytest.fixture(scope="session")
def team1() -> Any:
    """Team 1's models and base, importable (or the test is skipped)."""
    return _team1_modules()


@pytest.fixture(scope="session")
def engine(team1: Any) -> Iterator[Any]:
    urls = _database_urls()
    if urls is None:
        pytest.skip("no test database configured")
    models, base = team1
    import psycopg2
    from sqlalchemy import create_engine

    server_url, test_url = urls
    try:
        admin = psycopg2.connect(server_url)
    except psycopg2.OperationalError:
        pytest.skip("the test PostgreSQL server is not running")
    admin.autocommit = True
    with admin.cursor() as cur:
        cur.execute("select 1 from pg_database where datname = %s", (test_url.rsplit("/", 1)[1],))
        if cur.fetchone() is None:
            cur.execute(f'create database "{test_url.rsplit("/", 1)[1]}"')
    admin.close()
    eng = create_engine(test_url)
    base.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture()
def db(engine: Any) -> Iterator[Any]:
    """A session whose commits are savepoints inside one transaction that is rolled back at the end."""
    from sqlalchemy.orm import Session

    connection = engine.connect()
    outer = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        outer.rollback()
        connection.close()


@pytest.fixture()
def team1_session(db: Any) -> str:
    """One Team 1 session row, so that the artefact rows have something to point at."""
    from app.db import models

    row = models.TARAsession(title="contract test", product="test product", created_by="test")
    db.add(row)
    db.commit()  # a savepoint inside the test's outer transaction, so a later rollback keeps this row
    return str(row.id)

