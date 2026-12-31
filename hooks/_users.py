"""has_roles validation — every role name a user is granted must exist in
_roles. Same pattern as example_hr/hooks/Employee.py's check_salary.

And the rules of `username`, the name ARC records for everything a person does (created_by, the audit trail, who
owns a file or a saved view): every new user has one, and it never changes once set.

Also: cache invalidation for authn's session/access-key caches (see
authn/__init__.py's module docstring) — those caches hold a snapshot of
username/email/full_name/has_roles/status/allowed_ips, so a change to any of those on a user has to
invalidate every cache entry for that user, or a revoked role (etc.) stays
silently honored until the cache entry's TTL expires."""

import asyncio

import arc

from authn import RESERVED_USERNAMES
from authn._names import email_problem, username_problem


@arc.relay.validate
async def check_has_roles(ctx):
    for role_name in ctx.payload.get("has_roles") or []:
        if await arc.relay.get("_roles", {"name": role_name}, ["id"]) is None:
            arc.relay.throw(f"No role named '{role_name}'.", code="unknown_role")


@arc.relay.validate
async def check_username(ctx):
    """A new user needs a username, and a username never changes: records name people by it, so a changed one would
    leave them naming nobody, or whoever takes the name next. Someone without one (an account from before it was
    required) may still be given one.

    Saved in small letters, so "JohnDoe" and "johndoe" are one name. Which characters it may have: authn/_names.py.
    `@` and `:` are not among them, so it can never read as somebody's email address or as `cron:<task>` /
    `cli:<user>`, which are recorded in the same columns."""
    if "username" not in ctx.payload and not ctx.doc._is_new:
        return
    typed = (ctx.payload.get("username") or "").strip()
    username = typed.lower()
    current = None if ctx.old is None else ctx.old.get("username")
    if current is not None:
        if username != current:
            arc.relay.throw("A username can't be changed.", code="username_fixed")
        ctx.payload["username"] = current
        return
    if not username:
        if not ctx.doc._is_new and ctx.payload["username"] is None:
            return  # a form that sends every field back, for an account that has none yet
        arc.relay.throw("Username is required.", code="username_required")
    problem = username_problem(typed)
    if problem:
        arc.relay.throw(problem, code="invalid_username")
    if username in RESERVED_USERNAMES:
        arc.relay.throw(
            f"'{username}' is a reserved username and cannot be used.", code="reserved_username"
        )
    ctx.payload["username"] = username


@arc.relay.validate
async def check_email(ctx):
    """An email is saved in small letters, as signing in looks for it, whoever saves it. Its characters: authn/_names.py.
    An address from before this rule may be sent back unchanged, or its owner's other details could not be saved."""
    email = ctx.payload.get("email")
    if not isinstance(email, str) or (ctx.old is not None and email == ctx.old.get("email")):
        return  # a missing one is pgdb's to refuse
    email = email.strip()
    problem = email_problem(email)
    if problem:
        arc.relay.throw(problem, code="invalid_email")
    ctx.payload["email"] = email.lower()


@arc.relay.after_save
async def invalidate_cache_on_change(ctx):
    if ctx.doc.old is None:
        return  # brand new user — no session/access-key cache entries could exist yet
    changed = any(ctx.doc.old.get(field) != ctx.doc.get(field) for field in _CACHED_FIELDS)
    if changed:
        await arc.authn.invalidate_user_cache(ctx.new["id"])


_CACHED_FIELDS = ("username", "email", "full_name", "has_roles", "status", "allowed_ips")
_COMMIT_CLEAR_ATTEMPTS = 3


@arc.relay.after_commit
async def invalidate_cache_after_commit(ctx):
    """The second invalidation, once the change is DURABLE.

    after_save (above) clears the caches inside the write, before the transaction commits. A request
    that lands between that clear and the commit still reads the OLD row from Postgres and
    re-caches the old roles/status/allowed_ips for the rest of the session's TTL. Clearing again
    after the commit closes the window: from here on any read sees the new row.

    A Redis that does not answer is authn's to deal with (AuthnProvider._clear_cached): the entries are
    deleted as soon as it is back. What is retried here is the read of the user's sessions and keys."""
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
