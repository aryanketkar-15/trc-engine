"""The version label of the standards passages: count and a hash of the text, like the pattern fingerprint."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any

import pytest

from common import kb_version


class _Cursor:
    def __init__(self, row: tuple[Any, ...] | None, fail: bool) -> None:
        self.row, self.fail = row, fail

    def execute(self, sql: str) -> None:
        if self.fail:
            raise RuntimeError("no table")
        assert "FROM standards_chunks" in sql and "ORDER BY doc, locator" in sql

    def fetchone(self) -> tuple[Any, ...] | None:
        return self.row

    def __enter__(self) -> _Cursor:
        return self

    def __exit__(self, *_: object) -> None:
        return None


def _patch(monkeypatch: pytest.MonkeyPatch, row: tuple[Any, ...] | None, fail: bool = False) -> None:
    class Conn:
        def cursor(self) -> _Cursor:
            return _Cursor(row, fail)

        def __enter__(self) -> Conn:
            return self

        def __exit__(self, *_: object) -> None:
            return None

    @contextmanager
    def connect() -> Any:
        yield Conn()

    monkeypatch.setattr(kb_version, "get_db_connection", connect)
    kb_version.standards_fingerprint.cache_clear()


def test_the_label_names_the_count_and_the_start_of_the_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, (5097, "dc4730d6c2774b0e9f3a"))
    assert kb_version.standards_fingerprint() == "standards-5097-dc4730d6c277"


@pytest.mark.parametrize(("row", "fail"), [(None, False), ((0, "x"), False), ((5, "x"), True)])
def test_no_table_or_no_rows_or_no_database_gives_none_and_never_raises(
    monkeypatch: pytest.MonkeyPatch, row: tuple[Any, ...] | None, fail: bool
) -> None:
    _patch(monkeypatch, row, fail)
    assert kb_version.standards_fingerprint() is None
