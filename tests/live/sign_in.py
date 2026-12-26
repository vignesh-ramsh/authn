"""Signing in, through the gateway: what must be kept although the request is refused, and what must happen only once."""

import asyncio
import contextvars
import secrets
import time

import arc
from arc.testing import http_client, run_arc, run_checks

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
    for part in (lockout, sessions, second_factor, reset_link, signing_out, delete_role):
        await part(check)


run_checks(main)
