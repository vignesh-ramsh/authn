"""Every `arc authn` command that is about a person: by username, or by email, exactly one of the two."""

import asyncio
import os
import secrets

import arc
from arc.testing import arc_command, http_client, run_arc, run_checks

FIRST, SECOND = ("Corr3ct-horse-" + secrets.token_hex(6) for _ in range(2))


async def typed(*args, answers):
    """A command that asks for a password: (exit code, output). Without a terminal it reads the answers from its input."""
    process = await asyncio.create_subprocess_exec(
        arc_command(), "authn", *args, start_new_session=True,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    out, _ = await process.communicate("".join(f"{a}\n" for a in answers).encode())
    return process.returncode, out.decode()


async def person(username):
    return await arc.relay.get("_users", {"username": username}, ["id", "username", "email", "status", "has_roles", "updated_by"])


async def signs_in(password, **who):
    async with http_client() as client:
        return (await client.post("/login", json={**who, "password": password})).status_code == 200


async def creating(check):
    await arc.relay.save("_roles", {"name": "Clerk"})
    for missing, args in (("--username", ("--email", "new@example.com")), ("--email", ("--username", "new"))):
        code, out = await run_arc("authn", "create-user", *args, "--random-password")
        check(f"create-user without {missing} is refused", code != 0 and missing in out, out)

    code, out = await typed("create-user", "--username", "New", "--email", "New@example.com", "--role", "Clerk", answers=[FIRST, FIRST])
    row = await person("new")
    check("create-user makes the user", code == 0 and row and (row["email"], row["has_roles"]) == ("new@example.com", ["Clerk"]), (row, out))
    check("and names them by username", "created user new " in out, out)
    got = await signs_in(FIRST, username="new"), await signs_in(FIRST, email="new@example.com")
    check("who signs in with the username or the email", got == (True, True), got)

    refused = {
        "username 'new' already exists": ("NEW", "other@example.com"),
        "email 'new@example.com' already exists": ("other", "new@example.com"),
        "letters a-z": ("a@b", "other@example.com"),
        "reserved": ("admin", "other@example.com"),
    }
    for reason, (username, email) in refused.items():
        code, out = await run_arc("authn", "create-user", "--username", username, "--email", email, "--random-password")
        check(f"create-user refuses {username} / {email}", code != 0 and reason in " ".join(out.split()) and "Traceback" not in out, out)

    code, out = await run_arc("authn", "create-user", "--username", "chief", "--email", "chief@example.com", "--superuser", "--random-password")
    check("create-user --superuser", code == 0 and (await person("chief"))["has_roles"] == ["Superuser"], out)


async def changing(check):
    code, out = await run_arc("authn", "set-status", "--username", "NEW", "Inactive")
    got = (await person("new"))["status"], await signs_in(FIRST, username="new")
    check("set-status Inactive: they can't sign in", (code, got) == (0, ("Inactive", False)) and "new: status set to Inactive" in out, (got, out))
    code, out = await run_arc("authn", "set-status", "--email", "new@example.com", "active")
    got = (await person("new"))["status"], await signs_in(FIRST, username="new")
    check("set-status Active, by email: they can again", (code, got) == (0, ("Active", True)) and "new: status set to Active" in out, (got, out))

    code, out = await run_arc("authn", "add-role", "--username", "new", "--role", "Superuser")
    check("add-role", code == 0 and (await person("new"))["has_roles"] == ["Clerk", "Superuser"] and "new: added" in out, out)
    code, out = await run_arc("authn", "remove-role", "--username", "new", "--role", "Superuser")
    check("remove-role", code == 0 and (await person("new"))["has_roles"] == ["Clerk"] and "new: removed" in out, out)
    by = (await person("new"))["updated_by"]
    check("a command is recorded as the person at the terminal", by.startswith("cli:"), by)
    code, out = await typed("set-password", "--username", "new", answers=[SECOND, SECOND])
    got = await signs_in(FIRST, username="new"), await signs_in(SECOND, username="new")
    check("set-password", (code, got) == (0, (False, True)) and "new: password updated" in out, (got, out))


async def signed_in(check):
    id = (await person("new"))["id"]

    async def live(table):
        return await arc.pgdb.fetch_val(f'SELECT count(*) FROM {table} WHERE "user" = $1 AND revoked_at IS NULL', id)

    await signs_in(SECOND, username="new")
    before = await live("_sessions")
    code, out = await run_arc("authn", "clear-sessions", "--username", "new", "--yes")
    check("clear-sessions", code == 0 and before > 0 and await live("_sessions") == 0 and "for new." in out, (before, out))

    await arc.relay.save("_access_keys", {"user": id, "key_prefix": "ak_test", "key_hash": arc.hash("ak_test"), "label": "test", "scopes": ["Clerk"]})
    code, out = await run_arc("authn", "clear-access-key", "--username", "new", "--yes")
    check("clear-access-key", code == 0 and await live("_access_keys") == 0 and "new's access keys" in out, out)

    code, out = await run_arc("settings", "set", "authn_public_url", "http://127.0.0.1:1")
    os.environ["BROWSER"] = "true"  # the program of that name: it opens nothing
    code, out = await run_arc("authn", "browse-as", "--username", "new")
    tickets = await arc.pgdb.fetch_val('SELECT count(*) FROM _impersonation_tickets WHERE "user" = $1', id)
    check("browse-as", (code, tickets) == (0, 1) and "as new" in out, (tickets, out))

    for query in ("ne", "new@ex"):
        code, out = await run_arc("authn", "list-users", "-q", query)
        check(f"list-users -q {query}", code == 0 and "Clerk" in out and "1 user(s)" in out and "chief" not in out, out)


async def naming(check):
    """Refused before anything is read, so the commands can run side by side."""
    commands = {
        "set-status": ["Inactive"], "add-role": ["--role", "Clerk"], "remove-role": ["--role", "Clerk"], "set-password": [],
        "browse-as": [], "clear-sessions": ["--yes"], "clear-access-key": ["--yes"],
    }
    both = ["--username", "new", "--email", "new@example.com"]
    calls = [(name, who) for name in commands for who in ([], both)]
    some = asyncio.Semaphore(4)

    async def call(name, who):
        async with some:
            return await run_arc("authn", name, *who, *commands[name])

    results = await asyncio.gather(*(call(*c) for c in calls))
    wrong = [(c, out) for c, (code, out) in zip(calls, results) if code == 0 or "specify exactly one" not in out]
    check("every command asks for exactly one of the two", not wrong, wrong)
    code, out = await run_arc("authn", "set-status", "--username", "nobody", "Inactive")
    check("an unknown username is named", code != 0 and "no user with username 'nobody'" in " ".join(out.split()), out)
    row = await person("new")
    check("and nothing changed", (row["status"], row["has_roles"]) == ("Active", ["Clerk"]), dict(row))


async def main(check):
    for part in (creating, changing, signed_in, naming):
        await part(check)


run_checks(main)
