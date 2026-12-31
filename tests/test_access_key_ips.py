"""An access key's own IP list, and who may create a key."""

import asyncio
import importlib.util
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from authn import AuthnProvider

import arc

ROOT = Path(__file__).resolve().parents[1]
RAW = "ak_" + "k" * 43
OFFICE, SERVER = "10.0.0.0/8", "203.0.113.7"


class Thrown(Exception):
    def __init__(self, message, status=400, code=None, **kw):
        super().__init__(message)
        self.status, self.code = status, code


def _throw(message, status=400, code=None, **kw):
    raise Thrown(message, status, code)


def _load(path, monkeypatch, **relay):
    hook = lambda fn: fn  # noqa: E731
    fake = SimpleNamespace(
        throw=_throw, validate=hook, after_save=hook, after_commit=hook, whitelist=lambda **kw: hook, **relay
    )
    monkeypatch.setattr(arc, "relay", fake, raising=False)
    spec = importlib.util.spec_from_file_location(f"_t_{path.stem}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _signs_in(monkeypatch, *, key_ips, user_ips, client_ip):
    """Whether the key is accepted from `client_ip`, read from the database (no cache)."""
    rows = {
        "_access_keys": {"id": "k1", "user": "u1", "revoked_at": None, "expires_at": None,
                         "key_hash": arc.hash(RAW), "scopes": [], "allowed_ips": key_ips},
        "_users": {"id": "u1", "username": "a", "email": "a@x.io", "full_name": None, "has_roles": [], "status": "Active", "allowed_ips": user_ips},
    }

    async def get(table, where, fields=None):
        return {name: rows[table][name] for name in fields}

    monkeypatch.setattr(arc, "relay", SimpleNamespace(get=get), raising=False)
    provider = AuthnProvider.__new__(AuthnProvider)
    provider._redix = None

    async def no_touch(access_key_id):
        return False

    provider._should_touch_last_used = no_touch
    scope = {"type": "http", "state": {"arc_client_ip": client_ip}, "headers": []}
    return asyncio.run(provider._resolve_api_key(RAW.encode(), scope)) is not None


@pytest.mark.parametrize("key_ips,user_ips,client_ip,accepted", [
    (None, None, "198.51.100.1", True),           # no list anywhere: open
    ([], None, "198.51.100.1", True),
    ([SERVER], None, SERVER, True),
    ([SERVER], None, "198.51.100.1", False),
    ([SERVER], [OFFICE], SERVER, True),           # the key's list does not have to be inside the owner's
    ([SERVER], [OFFICE], "10.1.2.3", False),      # and the owner's no longer counts for this key
    (None, [OFFICE], "10.1.2.3", True),           # a key without a list keeps the owner's
    (None, [OFFICE], SERVER, False),
    ([SERVER], None, None, False),
])
def test_which_addresses_a_key_is_accepted_from(monkeypatch, key_ips, user_ips, client_ip, accepted):
    assert _signs_in(monkeypatch, key_ips=key_ips, user_ips=user_ips, client_ip=client_ip) is accepted


def _validated(monkeypatch, entries):
    hooks = _load(ROOT / "hooks" / "_access_keys.py", monkeypatch)
    ctx = SimpleNamespace(payload={"allowed_ips": entries})
    asyncio.run(hooks.check_access_key(ctx))
    return ctx.payload["allowed_ips"]


@pytest.mark.parametrize("entries,stored", [
    (None, None),
    ([], None),
    (["  ", ""], None),
    ([" 203.0.113.7 ", "10.0.0.0/8", "2001:db8::/32"], ["203.0.113.7", "10.0.0.0/8", "2001:db8::/32"]),
])
def test_an_ip_list_is_tidied_before_it_is_stored(monkeypatch, entries, stored):
    assert _validated(monkeypatch, entries) == stored


@pytest.mark.parametrize("entries", [["office"], ["10.0.0.300"], ["10.0.0.0/40"], "203.0.113.7", [7]])
def test_a_bad_ip_list_is_refused(monkeypatch, entries):
    with pytest.raises(Thrown) as refused:
        _validated(monkeypatch, entries)
    assert refused.value.code == "invalid_ip"


@pytest.mark.parametrize("old,new,cleared", [([SERVER], None, True), (None, [SERVER], True), ([SERVER], [SERVER], False)])
def test_a_changed_list_clears_the_cached_key(monkeypatch, old, new, cleared):
    hooks = _load(ROOT / "hooks" / "_access_keys.py", monkeypatch)
    dropped = []

    async def invalidate(prefix):
        dropped.append(prefix)

    monkeypatch.setattr(arc, "authn", SimpleNamespace(invalidate_access_key_cache=invalidate), raising=False)
    ctx = SimpleNamespace(old={"allowed_ips": old}, new={"allowed_ips": new, "key_prefix": "ak_abc"})
    asyncio.run(hooks.invalidate_cache_on_ip_change(ctx))
    asyncio.run(hooks.invalidate_cache_after_commit(ctx))
    assert dropped == (["ak_abc", "ak_abc"] if cleared else [])


@pytest.mark.parametrize("auth_method", ["session", "api_key"])
def test_only_a_signed_in_person_can_create_a_key(monkeypatch, auth_method):
    saved = []

    async def save(table, row):
        saved.append(row)
        return {"id": "k2"}

    api = _load(ROOT / "api" / "auth_api.py", monkeypatch, save=save)
    who = SimpleNamespace(user_id="u1", roles=["Viewer"], auth_method=auth_method)
    call = api.create_access_key(label="x", scopes=["Viewer"], allowed_ips=[SERVER], identity=who)
    if auth_method == "session":
        assert asyncio.run(call)["id"] == "k2" and saved[0]["allowed_ips"] == [SERVER]
    else:
        with pytest.raises(Thrown) as refused:
            asyncio.run(call)
        assert (refused.value.status, refused.value.code, saved) == (403, "session_required", [])
