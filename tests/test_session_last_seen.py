"""A session's last_seen_at: written when the session is used, at most once a minute per session across processes,
and never in the way of the request (a failed write or throttle check only skips it)."""

import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace

import arc
import pytest

import authn as authn_module
from authn import SESSION_TOUCH_THROTTLE_SECONDS, AuthnProvider

TOKEN = "t" * 43  # the shape _SESSION_TOKEN_RE accepts (secrets.token_urlsafe(32))


class FakeRedix:
    """The two calls the throttle makes, shared between providers like one redis between processes."""

    def __init__(self, fail=False):
        self.data, self.fail = {}, fail

    async def get(self, key):
        if self.fail:
            raise ConnectionError("redis down")
        return self.data.get(key)

    async def set(self, key, value, ex=None):
        self.data[key] = (value, ex)


@pytest.fixture
def world(monkeypatch):
    writes = []

    async def sql(statement, *params):
        writes.append((statement, params))
        return []

    clock = {"now": 1000.0}
    monkeypatch.setattr(authn_module.time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(arc, "relay", SimpleNamespace(sql=sql, log=lambda *a, **k: None), raising=False)
    monkeypatch.setattr(arc, "tz", SimpleNamespace(utcnow=lambda: datetime(2026, 12, 13, tzinfo=timezone.utc)), raising=False)
    monkeypatch.setattr(arc, "hash", lambda token: f"h:{token}", raising=False)
    return SimpleNamespace(writes=writes, clock=clock)


def _signed_in(provider):
    """A provider whose session cache already knows TOKEN (the usual request: no database read)."""

    async def cached(token_hash):
        return {"status": "Active", "user_id": "u1", "username": "ann", "email": "a@example.com", "roles": ["Staff"]}

    provider._cache_get_session = cached
    return provider


async def _requests(provider, n):
    for _ in range(n):
        identity = await provider._resolve_session(TOKEN, {"headers": []})
        assert identity is not None and identity.user_id == "u1"
    await asyncio.gather(*provider._background_tasks)


def test_using_a_session_writes_last_seen_once_a_minute(world):
    provider = _signed_in(AuthnProvider(None))
    asyncio.run(_requests(provider, 5))
    [(statement, params)] = world.writes
    assert 'UPDATE "_sessions" SET last_seen_at = $1' in statement and "revoked_at IS NULL" in statement
    assert params[1] == f"h:{TOKEN}"
    world.clock["now"] += SESSION_TOUCH_THROTTLE_SECONDS - 1
    asyncio.run(_requests(provider, 1))
    assert len(world.writes) == 1
    world.clock["now"] += 1
    asyncio.run(_requests(provider, 1))
    assert len(world.writes) == 2


def test_two_processes_sharing_redis_write_once_and_ask_redis_only_once_each(world):
    redis = FakeRedix()
    asked = []
    original = redis.get

    async def counting_get(key):
        asked.append(key)
        return await original(key)

    redis.get = counting_get
    first, second = _signed_in(AuthnProvider(None, redix=redis)), _signed_in(AuthnProvider(None, redix=redis))
    asyncio.run(_requests(first, 3))
    asyncio.run(_requests(second, 3))
    assert len(world.writes) == 1  # the second process found the first one's mark
    assert len(asked) == 2  # later requests were decided in memory
    assert redis.data[f"session_touch:h:{TOKEN}"][1] == SESSION_TOUCH_THROTTLE_SECONDS


def test_a_failing_throttle_or_write_never_fails_the_request(world, monkeypatch):
    provider = _signed_in(AuthnProvider(None, redix=FakeRedix(fail=True)))
    asyncio.run(_requests(provider, 2))
    assert world.writes == []  # skipped, not raised

    async def broken(statement, *params):
        raise RuntimeError("database gone")

    logged = []
    monkeypatch.setattr(arc, "relay", SimpleNamespace(sql=broken, log=lambda m, **k: logged.append(m)), raising=False)
    provider = _signed_in(AuthnProvider(None))
    asyncio.run(_requests(provider, 1))
    assert logged and "last_seen_at" in logged[0]


def test_a_session_that_is_refused_is_not_marked_seen(world):
    provider = AuthnProvider(None)

    async def inactive(token_hash):
        return {"status": "Disabled", "user_id": "u1", "username": "ann", "email": "a@example.com", "roles": []}

    provider._cache_get_session = inactive
    assert asyncio.run(provider._resolve_session(TOKEN, {"headers": []})) is None
    assert world.writes == []
