"""What every write to _access_keys is held to, and the cache clearing that goes with it.

Scopes must be a subset of the owning user's has_roles (the subset check is shared with api/auth_api.py's
create_access_key() via authn.has_roles_subset). allowed_ips must be a list of IP addresses or CIDR ranges."""

import asyncio
import ipaddress

import arc

from authn import SUPERUSER_ROLE_NAME, has_roles_subset


_COMMIT_CLEAR_ATTEMPTS = 3


def _clean_allowed_ips(entries):
    """`entries` trimmed, with blank ones dropped; None when nothing is left, which means the key has no list of
    its own. A mistyped entry is refused here: at request time it would just never match."""
    if entries is None:
        return None
    if not isinstance(entries, list) or not all(isinstance(entry, str) for entry in entries):
        arc.relay.throw("Allowed IPs must be a list of IP addresses or CIDR ranges.", code="invalid_ip")
    cleaned = [entry.strip() for entry in entries if entry.strip()]
    for entry in cleaned:
        try:
            ipaddress.ip_network(entry, strict=False) if "/" in entry else ipaddress.ip_address(entry)
        except ValueError:
            arc.relay.throw(f"'{entry}' is not a valid IP address or CIDR range.", code="invalid_ip")
    return cleaned or None


@arc.relay.validate
async def check_access_key(ctx):
    if "allowed_ips" in ctx.payload:
        ctx.payload["allowed_ips"] = _clean_allowed_ips(ctx.payload["allowed_ips"])
    if "scopes" not in ctx.payload:
        return
    scopes = ctx.payload.get("scopes") or []
    # Enforced HERE, not only at the two HTTP call sites (auth_api.py's
    # own create_access_key, admin's access_keys_api.py) — this hook is
    # the one gate every write to _access_keys crosses (CLI, a direct
    # arc.relay.save, either HTTP endpoint), and the invariant is
    # absolute: a Superuser's own identity.roles legitimately contains
    # "*" (resolve_identity injects it for a session), which makes
    # has_roles_subset(["Superuser"], identity.roles) pass the check
    # below — an access key is a weaker, more exposed credential than a
    # session and must never be able to carry the bypass regardless of
    # how privileged the creating user is.
    if "*" in scopes or SUPERUSER_ROLE_NAME in scopes:
        arc.relay.throw(
            "Scopes cannot include the Superuser bypass — access keys may never carry it.",
            code="scopes_forbidden",
        )
    user_id = ctx.doc.user
    user = await arc.relay.get("_users", user_id, ["id", "has_roles"])
    if user is None:
        arc.relay.throw("Access key must reference an existing user.", code="unknown_user")
    if not has_roles_subset(scopes, user.get("has_roles")):
        arc.relay.throw(
            "Scopes must be a subset of the owning user's has_roles.", code="invalid_scopes"
        )


def _allowed_ips_changed(old, new) -> bool:
    return old is not None and new is not None and old.get("allowed_ips") != new.get("allowed_ips")


@arc.relay.after_save
async def invalidate_cache_on_ip_change(ctx):
    """The cached key carries the list it was checked against, so a changed list has to clear it."""
    if _allowed_ips_changed(ctx.old, ctx.new):
        await arc.authn.invalidate_access_key_cache(ctx.new["key_prefix"])


@arc.relay.after_commit
async def invalidate_cache_after_commit(ctx):
    """Clears it again once the change is durable: a request that landed between the clear above and the commit
    re-cached the old list. See hooks/_users.py's function of the same name."""
    if not _allowed_ips_changed(ctx.old, ctx.new):
        return
    for attempt in range(1, _COMMIT_CLEAR_ATTEMPTS + 1):
        try:
            await arc.authn.invalidate_access_key_cache(ctx.new["key_prefix"])
            return
        except Exception as exc:  # noqa: BLE001 - after_commit cannot fail the write; retry, then report
            if attempt == _COMMIT_CLEAR_ATTEMPTS:
                arc.relay.log(
                    f"authn: could not clear the cache for access key {ctx.new['key_prefix']} after commit "
                    f"({type(exc).__name__}: {exc}); its old IP list may be honored until its TTL",
                    level="error",
                )
                return
            await asyncio.sleep(0.2 * attempt)
