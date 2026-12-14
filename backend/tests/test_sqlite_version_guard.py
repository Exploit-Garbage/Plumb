"""Keep the runtime database guard aligned with the documented WAL safety floor."""

import sqlite3

import pytest

from plumb.persistence.repository import _require_supported_sqlite


@pytest.mark.parametrize('version', [(3, 35, 0), (3, 50, 4), (3, 51, 2)])
def test_rejects_sqlite_below_documented_minimum(monkeypatch, version):
    monkeypatch.setattr(sqlite3, 'sqlite_version_info', version)
    with pytest.raises(RuntimeError, match='SQLite 3.51.3 or newer'):
        _require_supported_sqlite()


@pytest.mark.parametrize('version', [(3, 51, 3), (3, 53, 4)])
def test_accepts_sqlite_at_or_above_documented_minimum(monkeypatch, version):
    monkeypatch.setattr(sqlite3, 'sqlite_version_info', version)
    _require_supported_sqlite()
