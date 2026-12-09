"""authn's health(): the counts the Health page shows, and a database that does not answer."""

import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace

import arc
import pytest

from authn import AuthnProvider


def _relay(monkeypatch, *, row=None, error=None):
    seen = {}

    async def sql_one(statement, *params):
        seen["statement"], seen["params"] = statement, params
        if error:
            raise error
        return row

    monkeypatch.setattr(arc, "relay", SimpleNamespace(sql_one=sql_one), raising=False)
    monkeypatch.setattr(arc, "tz", SimpleNamespace(utcnow=lambda: datetime(2026, 12, 9, tzinfo=timezone.utc)), raising=False)
    return seen


def test_the_report_gives_the_four_counts_and_counts_only_what_still_works(monkeypatch):
    seen = _relay(monkeypatch, row={"users": 7, "roles": 3, "sessions": 12, "access_keys": 4})
    report = asyncio.run(AuthnProvider(None).health())
    assert report["ok"] is True
    assert {m["label"]: m["value"] for m in report["metrics"]} == {
        "Active users": 7, "Roles": 3, "Active sessions": 12, "Access keys": 4,
    }
    assert report["checks"][0]["status"] == "ok"
    # users are the Active ones; sessions and keys exclude revoked and expired ones
    assert seen["params"][0] == "Active"
    for needle in ("revoked_at IS NULL", "expires_at >"):
        assert needle in seen["statement"]


def test_an_empty_database_reads_as_zeros_not_a_failure(monkeypatch):
    _relay(monkeypatch, row={"users": 0, "roles": 0, "sessions": 0, "access_keys": 0})
    report = asyncio.run(AuthnProvider(None).health())
    assert report["ok"] is True and all(m["value"] == 0 for m in report["metrics"])


def test_a_database_that_fails_makes_the_card_down_with_the_reason(monkeypatch):
    _relay(monkeypatch, error=RuntimeError("connection refused"))
    report = asyncio.run(AuthnProvider(None).health())
    assert report["ok"] is False and report["checks"][0]["status"] == "down"
    assert "connection refused" in report["checks"][0]["detail"]
