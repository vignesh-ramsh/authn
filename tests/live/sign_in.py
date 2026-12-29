"""Signing in, through the gateway: what must be kept although the request is refused, and what must happen only once."""

import asyncio
import contextlib
import contextvars
import secrets
import time

import arc
from arc.testing import http_client, run_arc, run_checks, until

PASSWORD = "Corr3ct-horse-" + secrets.token_hex(6)


async def new_user(name, **fields):
    email = f"{name}@example.com"
    fields = {"status": "Active", "has_roles": [], **fields}
    row = await arc.relay.save("_users", {"username": name, "email": email, "password_hash": await arc.authn.hash_password(PASSWORD), **fields})
    return email, row["id"]


async def read_user(id):
    return dict((await arc.pgdb.fetch('SELECT * FROM "_users" WHERE id = $1', id))[0])


async def live_sessions(id):
    return await arc.pgdb.fetch_val('SELECT count(*) FROM "_sessions" WHERE "user" = $1 AND revoked_at IS NULL', id)


async def sign_in(client, email, password=PASSWORD):
    return await client.post("/login", json={"email": email, "password": password})


def csrf(client):
    return {"arc-csrf-token": client.cookies.get("csrf_token") or ""}


async def lockout(check):
    email, id = await new_user("lock")
    tries = arc.authn.lockout_threshold()
    for _ in range(tries):
        async with http_client() as client:
            await sign_in(client, email, "wrong")
    user = await read_user(id)
    check("wrong passwords are counted and lock the account", user["failed_login_count"] == tries and user["locked_until"], user)
    async with http_client() as client:
        response = await sign_in(client, email)
    check("a locked account refuses the right password", response.status_code == 429, response.text)

    email, id = await new_user("expired", failed_login_count=5, locked_until=arc.tz.ago(seconds=60))
    started = time.monotonic()
    async with http_client() as client:
        await sign_in(client, email, "wrong")
    user = await read_user(id)
    got = user["failed_login_count"], user["locked_until"], time.monotonic() - started
    check("a wrong password after the lock ended counts from 1, no hang", got[:2] == (1, None) and got[2] < 4, got)


async def sessions(check):
    email, id = await new_user("fine", failed_login_count=1)
    async with http_client() as client:
        response = await sign_in(client, email)
        user = await read_user(id)
        got = response.status_code, user["failed_login_count"], bool(user["last_login_at"]), await live_sessions(id)
        check("signing in clears the counter and opens one session", got == (200, 0, True, 1), got)
        response = await client.post("/refresh", json={}, headers=csrf(client))
        got = response.status_code, await live_sessions(id)
        check("a refresh swaps the session", got == (200, 1), got)

    email, id = await new_user("cap", max_sessions=1)
    clients = [http_client() for _ in range(5)]
    answers = sorted(r.status_code for r in await asyncio.gather(*(sign_in(client, email) for client in clients)))
    got = answers, await live_sessions(id)
    check("5 sign-ins at once where 1 session is allowed: one gets in", got == ([200] + [403] * 4, 1), got)


async def second_factor(check):
    email, id = await new_user("mfa", enable_mfa=True, signing_public_key="AAAA")
    await arc.relay.save(
        "_sessions",
        {"user": id, "token_hash": arc.hash("another device"), "session_type": "Fixed", "expires_at": arc.tz.add(seconds=999)},
    )
    async with http_client() as client:
        challenge = (await sign_in(client, email)).json()["challenge"]
        response = await client.post("/login/verify-mfa", json={"challenge": challenge, "signature": "bad"})
        used = await arc.pgdb.fetch_val('SELECT used_at FROM "_mfa_challenges" WHERE nonce = $1', challenge)
        check("a wrong signature is refused and uses the challenge up", response.status_code == 401 and used, response.text)
        challenge = (await sign_in(client, email)).json()["challenge"]
        response = await client.post(
            "/login/verify-mfa", json={"challenge": challenge, "signature": "bad", "public_key": "BBBB"}
        )
    got = response.status_code, (await read_user(id))["status"], await live_sessions(id)
    check("another key: refused, yet the account is flagged and signed out", got == (401, "Flagged", 0), got)


async def reset_link(check):
    _, id = await new_user("reset")
    token = secrets.token_urlsafe(32)
    await arc.relay.save("_password_resets", {"user": id, "token_hash": arc.hash(token), "expires_at": arc.tz.add(seconds=600)})

    async def use():
        async with http_client() as client:
            return await client.post("/reset-password", json={"token": token, "new_password": "N3w-" + secrets.token_hex(9)})

    got = sorted(r.status_code for r in await asyncio.gather(use(), use()))
    check("a reset link used twice at once works once", got == [200, 400], got)


async def signing_out(check):
    """Another request uses the session after sign-out cleared it from the cache and before the commit: it must not
    bring the session back."""
    email, id = await new_user("leaving")
    async with http_client() as client:
        await sign_in(client, email)
        token = client.cookies.get("arc_session")
        clear = arc.authn.invalidate_session_cache
        seen = []

        async def other_request():
            async with http_client() as other:
                other.cookies.set("arc_session", token)
                seen.append((await other.get("/whoami")).status_code)

        async def clear_then_other_request(token_hash):
            await clear(token_hash)
            # A context of its own: it is another request, outside this one's transaction.
            await asyncio.get_running_loop().create_task(other_request(), context=contextvars.Context())

        arc.authn.invalidate_session_cache = clear_then_other_request
        response = await client.post("/logout", json={}, headers=csrf(client))
        arc.authn.invalidate_session_cache = clear
    got = response.status_code, seen, await arc.redix.get(f"session:{arc.hash(token)}"), await live_sessions(id)
    check("a session used while signing out does not stay alive", got == (200, [200], None, 0), got)


@contextlib.asynccontextmanager
async def redis_away():
    """Redis does not answer: nothing listens where this process looks for it. What it held stays there."""
    from redis.asyncio import Redis

    client, url = arc.redix._client, arc.redix.url
    arc.redix.url = "redis://127.0.0.1:1/0"
    arc.redix._client = Redis.from_url(arc.redix.url, socket_connect_timeout=1)
    try:
        yield
    finally:
        await arc.redix._client.aclose()
        arc.redix._client, arc.redix.url = client, url
        await until(lambda: asyncio.sleep(0, arc.redix._breaker.is_down), lambda down: not down)


async def without_redis(check):
    email, id = await new_user("outage", max_sessions=2)
    async with http_client() as leaves, http_client() as stays, http_client() as late:
        for client in (leaves, stays):
            await sign_in(client, email)
            await client.get("/whoami")  # its session is in the cache now
        keys = [f"session:{arc.hash(c.cookies['arc_session'])}" for c in (leaves, stays)]
        check("the sessions are cached", all([await arc.redix.get(k) for k in keys]))
        gone, old = leaves.cookies["arc_session"], stays.cookies["arc_session"]
        async with redis_away():
            started = time.monotonic()
            got = (await leaves.post("/logout", json={}, headers=csrf(leaves))).status_code, await live_sessions(id)
            check("signing out without Redis works", got == (200, 1), got)
            got = (await stays.post("/refresh", json={}, headers=csrf(stays))).status_code, (await stays.get("/whoami")).status_code
            check("a refresh without Redis works", got == (200, 200), got)
            answers = sorted(r.status_code for r in await asyncio.gather(*(sign_in(late, email) for _ in range(4))))
            got = answers, await live_sessions(id)
            check("signing in without Redis works, and the session limit holds", got == ([200] + [403] * 3, 2), got)
            check("and nobody waits long", time.monotonic() - started < 10, time.monotonic() - started)

        async def cached():
            return [bool(await arc.redix.get(k)) for k in keys]

        got = await until(cached, lambda found: not any(found), 5)
        check("Redis is back: the ended sessions leave the cache", got == [False, False], got)
        got = []
        for token in (gone, old):
            async with http_client() as other:
                other.cookies.set("arc_session", token)
                got.append((await other.get("/whoami")).status_code)
        check("and do not let anybody in", got == [401, 401], got)
        check("nothing is left to clear", not arc.authn._uncleared, arc.authn._uncleared)
    ttl = await arc.redix._client.ttl(arc.redix.key_prefix + f"session:{arc.hash(stays.cookies['arc_session'])}")
    check("a session is cached for 5 minutes at most", ttl <= 300, ttl)


async def own_account(check):
    """What somebody does with their own account needs a sign-in: an access key is not enough. And the list of sessions."""
    email, id = await new_user("owner", has_roles=[])
    async with http_client() as client, http_client() as with_key:
        await sign_in(client, email)
        made = (await client.post("/access-keys", json={"label": "a", "scopes": []}, headers=csrf(client))).json()
        with_key.headers["arc-api-key"] = made["key"]
        check("the key works", (await with_key.get("/sessions")).status_code == 200)
        for i in range(25):
            await arc.relay.save("_sessions", {"user": id, "token_hash": f"dead{i}", "session_type": "Fixed", "expires_at": arc.tz.add(days=99), "revoked_at": arc.tz.utcnow()})
        listed = (await client.get("/sessions")).json()
        check("only the live session is listed, however many ended ones there are", len(listed) == 1 and listed[0]["revoked_at"] is None, listed)
        calls = (("/sessions/revoke", {"session_id": listed[0]["id"]}), ("/access-keys/revoke", {"key_id": made["id"]}), ("/me/theme", {"theme": "Dark"}))
        for path, body in calls:
            answer = await with_key.post(path, json=body)
            check(f"{path} with an access key is refused", (answer.status_code, answer.json().get("code")) == (403, "session_required"), answer.text)
        for path, body in reversed(calls):
            answer = await client.post(path, json=body, headers=csrf(client))
            check(f"{path} when signed in works", answer.status_code == 200, answer.text)


async def too_many_sessions(check):
    email, id = await new_user("crowded", max_sessions=1)
    async with http_client() as first, http_client() as second:
        await sign_in(first, email)
        full = (await sign_in(second, email)).json()
        second.cookies.set("arc_session", "left-over")  # an old cookie in the browser
        body = {"email": email, "password": PASSWORD, "session_id": full["sessions"][0]["id"]}
        answer = await second.post("/login/terminate-session", json=body)
        check("a session can be ended from the sign-in page, whatever cookie is left", answer.status_code == 200, answer.text)
        check("and then signing in works", (await sign_in(second, email)).status_code == 200)


async def delete_role(check):
    await arc.relay.save("_roles", {"name": "Trial"})
    for i in range(3):
        await new_user(f"role{i}", has_roles=["Trial"])
    await arc.pgdb.execute(
        """CREATE FUNCTION t_block() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        IF new.email = 'role2@example.com' THEN RAISE EXCEPTION 'blocked'; END IF; RETURN new; END $$"""
    )
    await arc.pgdb.execute("CREATE TRIGGER t_block BEFORE UPDATE ON _users FOR EACH ROW EXECUTE FUNCTION t_block()")

    async def holders():
        return await arc.pgdb.fetch_val("SELECT count(*) FROM _users WHERE has_roles ? 'Trial'")

    code, out = await run_arc("authn", "delete-role", "Trial", "--yes")
    got = await holders(), code != 0
    check("arc authn delete-role fails on the third user: nobody lost the role", got == (3, True), (got, out))
    await arc.pgdb.execute("DROP TRIGGER t_block ON _users")
    code, out = await run_arc("authn", "delete-role", "Trial", "--yes")
    got = await holders(), code, await arc.relay.exists("_roles", {"name": "Trial"})
    check("the same command then works", got == (0, 0, False), (got, out))


async def main(check):
    for part in (lockout, sessions, second_factor, reset_link, signing_out, without_redis, own_account, too_many_sessions, delete_role):
        await part(check)


run_checks(main)
