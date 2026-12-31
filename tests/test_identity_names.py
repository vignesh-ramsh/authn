"""The signed-in user's username and full name travel on the identity, from the same `_users` read as their roles and
from the cache afterwards; a change to them clears the cache. An API key carries only its own roles."""

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import arc
import pytest
from authn import AuthnProvider

from test_access_key_ips import ROOT, _load

TOKEN = "t" * 43
RAW = "ak_" + "k" * 43
NOW = datetime(2026, 12, 23, tzinfo=timezone.utc)


class FakeRedix:
    def __init__(self):
        self.data = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, ex=None, nx=False):
        self.data[key] = value
        return True


@pytest.fixture
def world(monkeypatch):
    reads = []
    rows = {
        "_sessions": {"revoked_at": None, "expires_at": NOW + timedelta(days=1), "user": "u1"},
        "_access_keys": {"id": "k1", "user": "u1", "revoked_at": None, "expires_at": None, "key_hash": arc.hash(RAW),
                         "scopes": ["R1", "R2", "R3"], "allowed_ips": None},
        "_users": {"id": "u1", "email": "ada@x.io", "username": "ada", "full_name": "Ada L", "status": "Active",
                   "has_roles": [f"R{n}" for n in range(1, 11)], "allowed_ips": None},
    }

    async def get(table, where, fields=None):
        reads.append(table)
        return {name: rows[table][name] for name in fields}

    monkeypatch.setattr(arc, "relay", SimpleNamespace(get=get), raising=False)
    monkeypatch.setattr(arc, "tz", SimpleNamespace(utcnow=lambda: NOW), raising=False)
    provider = AuthnProvider(None)
    provider._redix = FakeRedix()

    async def nothing(*args):
        return False

    provider._touch_session = provider._should_touch_last_used = nothing
    return SimpleNamespace(provider=provider, rows=rows, reads=reads)


def _resolve(world, kind):
    if kind == "session":
        return asyncio.run(world.provider._resolve_session(TOKEN, {"headers": []}))
    return asyncio.run(world.provider._resolve_api_key(RAW.encode(), {"headers": []}))


@pytest.mark.parametrize("kind", ["session", "api_key"])
def test_names_come_with_the_user_and_then_from_the_cache(world, kind):
    first = _resolve(world, kind)
    assert (first.email, first.username, first.full_name) == ("ada@x.io", "ada", "Ada L")
    assert world.reads.count("_users") == 1  # no read of its own
    world.reads.clear()
    assert _resolve(world, kind) == first and world.reads == []


@pytest.mark.parametrize("kind", ["session", "api_key"])
def test_an_entry_cached_before_the_names_were_is_read_again(world, kind):
    _resolve(world, kind)
    [(key, value)] = world.provider._redix.data.items()
    old = {k: v for k, v in arc.codec.decode(value).items() if k not in ("username", "full_name")}
    world.provider._redix.data[key] = arc.codec.encode(old)
    assert _resolve(world, kind).username == "ada"


def test_an_api_key_has_its_own_roles_not_its_owners(world):
    assert len(_resolve(world, "session").roles) == 10
    assert _resolve(world, "api_key").roles == ["R1", "R2", "R3"]


def test_an_api_key_loses_a_role_its_owner_lost(world):
    world.rows["_users"]["has_roles"].remove("R2")
    assert _resolve(world, "api_key").roles == ["R1", "R3"]


@pytest.mark.parametrize("field", ["has_roles", "full_name", "username", "email"])
def test_a_changed_user_is_cleared_from_the_cache(monkeypatch, field):
    hooks = _load(ROOT / "hooks" / "_users.py", monkeypatch)
    cleared = []

    async def invalidate_user_cache(user_id):
        cleared.append(user_id)

    monkeypatch.setattr(arc, "authn", SimpleNamespace(invalidate_user_cache=invalidate_user_cache), raising=False)
    old, new = {"id": "u1", field: "a"}, {"id": "u1", field: "b"}

    class Doc(dict):
        pass

    doc = Doc(new)
    doc.old = old
    ctx = SimpleNamespace(old=old, new=new, doc=doc)
    asyncio.run(hooks.invalidate_cache_on_change(ctx))
    assert cleared == ["u1"]
    cleared.clear()
    asyncio.run(hooks.invalidate_cache_after_commit(ctx))
    assert cleared == ["u1"]
