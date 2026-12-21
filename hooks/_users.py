"""has_roles validation — every role name a user is granted must exist in
_roles. Same pattern as example_hr/hooks/Employee.py's check_salary.

Also: cache invalidation for authn's session/access-key caches (see
authn/__init__.py's module docstring) — those caches hold a snapshot of
has_roles/status/allowed_ips, so a change to any of those on a user has to
invalidate every cache entry for that user, or a revoked role (etc.) stays
silently honored until the cache entry's TTL expires."""

import asyncio

import arc

# Case-insensitive — checked against the lowercased, stripped value below,
# so "Admin"/"ADMIN"/" admin " are all caught too. These are the identities
# a self-hosted deployment's own bootstrap/ops tooling and conventions
# already assume are special; letting a user claim one as their login
# username would be confusing at best.
_RESERVED_USERNAMES = frozenset({"admin", "administrator", "guest"})


@arc.relay.validate
async def check_has_roles(ctx):
    for role_name in ctx.payload.get("has_roles") or []:
        if await arc.relay.get("_roles", {"name": role_name}, ["id"]) is None:
            arc.relay.throw(f"No role named '{role_name}'.", code="unknown_role")


@arc.relay.validate
async def check_username(ctx):
    """Normalizes and validates `username` whenever it's part of this
    write. Lowercased the same way `email` already is (auth_api.login) —
    both are login identifiers, and case-insensitive-by-convention avoids
    "JohnDoe" and "johndoe" silently being different rows. Unique at the DB
    level (schemas/_users.json) tolerates any number of NULLs, so a user
    with no username set is unaffected — this only runs when a write
    actually touches the field."""
    if "username" not in ctx.payload:
        return
    username = ctx.payload["username"]
    if username is None:
        return  # explicit clear — fine
    username = username.strip()
    if not username:
        arc.relay.throw(
            "Username cannot be blank — omit the field (or send null) to leave it unset.",
            code="invalid_username",
        )
    if any(ch.isspace() for ch in username):
        arc.relay.throw("Username cannot contain whitespace.", code="invalid_username")
    if username.lower() in _RESERVED_USERNAMES:
        arc.relay.throw(
            f"'{username}' is a reserved username and cannot be used.", code="reserved_username"
        )
    ctx.payload["username"] = username.lower()


@arc.relay.after_save
async def invalidate_cache_on_change(ctx):
    if ctx.doc.old is None:
        return  # brand new user — no session/access-key cache entries could exist yet
    changed = any(
        ctx.doc.old.get(field) != ctx.doc.get(field)
        for field in ("has_roles", "status", "allowed_ips")
    )
    if changed:
        await arc.authn.invalidate_user_cache(ctx.new["id"])


_CACHED_FIELDS = ("has_roles", "status", "allowed_ips")
_COMMIT_CLEAR_ATTEMPTS = 3


@arc.relay.after_commit
async def invalidate_cache_after_commit(ctx):
    """The second invalidation, once the change is DURABLE.

    after_save (above) clears the caches inside the write, before the transaction commits. A request
    that lands between that clear and the commit still reads the OLD row from Postgres and
    re-caches the old roles/status/allowed_ips for the rest of the session's TTL. Clearing again
    after the commit closes the window: from here on any read sees the new row.

    Kept alongside the pre-commit clear on purpose: that one makes a Redis failure roll the write
    back, so a change never commits with a cache it could not clear. This one cannot roll anything
    back (relay logs and swallows after_commit errors), so it retries a few times and logs loudly if
    Redis stays unreachable, because then a stale entry can survive until its TTL."""
    if ctx.old is None or ctx.new is None:
        return  # a new user has no cache entries; a delete is not a role/status change
    if not any(ctx.old.get(field) != ctx.new.get(field) for field in _CACHED_FIELDS):
        return
    for attempt in range(1, _COMMIT_CLEAR_ATTEMPTS + 1):
        try:
            await arc.authn.invalidate_user_cache(ctx.new["id"])
            return
        except Exception as exc:  # noqa: BLE001 - after_commit cannot fail the write; retry, then report
            if attempt == _COMMIT_CLEAR_ATTEMPTS:
                arc.relay.log(
                    f"authn: could not clear the session/key cache for user {ctx.new['id']} after commit "
                    f"({type(exc).__name__}: {exc}); a stale entry may be honored until its TTL",
                    level="error",
                )
                return
            await asyncio.sleep(0.2 * attempt)
