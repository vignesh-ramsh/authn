"""Usernames: every new user has one, it never changes, and it is what gets recorded. Then moving a project that recorded
emails: `arc authn fill-usernames` and `arc authn convert-records`."""

import secrets

import arc
from arc.testing import http_client, run_arc, run_checks
from pgdb.validation import ValidationError

PASSWORD = "Corr3ct-horse-" + secrets.token_hex(6)


async def save_user(**fields):
    """The saved row, or the code it was refused with."""
    try:
        return await arc.relay.save("_users", {"password_hash": "x", **fields}, output=["username", "full_name"])
    except arc.relay.RelayError as refused:
        return refused.code


async def old_user(email):
    """An account from before usernames were required: only SQL can still make one."""
    return await arc.pgdb.fetch_val(
        "INSERT INTO _users (email, password_hash, status, has_roles) VALUES ($1, $2, 'Active', '[]'::jsonb) RETURNING id",
        email, await arc.authn.hash_password(PASSWORD),
    )


async def recorded(client, id):
    """Who the database names after this signed-in client changed something."""
    response = await client.post("/me/theme", json={"theme": "T" + secrets.token_hex(3)}, headers={"arc-csrf-token": client.cookies.get("csrf_token") or ""})
    assert response.status_code == 200, response.text
    return await arc.pgdb.fetch_val("SELECT updated_by FROM _users WHERE id = $1", id)


async def rules(check):
    got = [
        await save_user(email="a@example.com"),
        *[await save_user(email="a@example.com", username=name) for name in (None, " ", "a b", "a@b", "cron:x", "josé", "r\u0430vi", "ravi\u200b", ".ravi", "Guest", "system")],
    ]
    wanted = ["username_required"] * 3 + ["invalid_username"] * 7 + ["reserved_username"] * 2
    check("a new user needs a proper username", got == wanted, got)
    try:
        await arc.relay.save_many("_users", [{"email": "bulk@example.com", "password_hash": "x"}])
        got = "saved"
    except arc.relay.RelayError as refused:
        got = refused.code
    check("saving many at once asks for it too", got == "username_required", got)

    row = await save_user(email="kim@example.com", username=" Kim ")
    check("it is kept in lowercase", row["username"] == "kim", row)
    got = [await save_user(id=row["id"], username=name) for name in ("kim2", None, "")]
    check("it can't be changed or removed", got == ["username_fixed"] * 3, got)
    saved = await save_user(id=row["id"], username="KIM", full_name="Kim")
    check("a form that sends it back unchanged is fine", saved["username"] == "kim" and saved["full_name"] == "Kim", saved)


async def emails(check):
    got = [await save_user(email=email, username="mia") for email in ("mi\u0430@example.com", "mia@b\u00fccher.de", "mia\u200b@example.com")]
    check("an email has plain characters only", got == ["invalid_email"] * 3, got)
    password = await arc.authn.hash_password(PASSWORD)
    row = await arc.relay.save("_users", {"username": "mia", "email": " Mia+Work@Example.com ", "password_hash": password, "status": "Active", "full_name": "மியா"}, output=["email", "full_name"])
    check("it is saved in small letters, + is fine, and a full name may be in any language", (row["email"], row["full_name"]) == ("mia+work@example.com", "மியா"), row)
    async with http_client() as client:
        got = [(await client.post("/login", json={**who, "password": PASSWORD})).status_code for who in ({"email": "MIA+work@example.com"}, {"username": "Mia"})]
    check("either one signs in, however it is typed", got == [200, 200], got)
    try:
        got = await save_user(email="no-address", username="nora")
    except ValidationError as refused:
        got = refused.public_message
    check("what is no address at all is still refused", "not a valid email" in str(got), got)

    old = await arc.pgdb.fetch_val("INSERT INTO _users (username, email, password_hash, has_roles) VALUES ('jose', 'José@example.com', 'x', '[]'::jsonb) RETURNING id")
    got = await save_user(id=old, email="José@example.com", full_name="José")
    check("an address from before the rule can be sent back unchanged", got["full_name"] == "José", got)
    got = await save_user(id=old, email="josé2@example.com")
    check("but not changed to another such one", got == "invalid_email", got)
    await arc.pgdb.execute("DELETE FROM _users WHERE id = $1", old)


async def moving(check):
    # as in the database of a project from before: the column was not required yet
    await arc.pgdb.execute("ALTER TABLE _users ALTER COLUMN username DROP NOT NULL")
    kim = await save_user(email="lee@example.com", username="lee")
    await arc.pgdb.execute("UPDATE _users SET password_hash = $1, status = 'Active' WHERE id = $2", await arc.authn.hash_password(PASSWORD), kim["id"])
    await save_user(email="made@example.com", username="made")
    await arc.pgdb.execute("UPDATE _users SET created_by = 'ann@example.com' WHERE username = 'made'")
    ann, _, _ = [await old_user(email) for email in ("ann@example.com", "ann@example.org", "guest@example.com")]
    async with http_client() as lee_client, http_client() as ann_client:
        await lee_client.post("/login", json={"username": "lee", "password": PASSWORD})
        await ann_client.post("/login", json={"email": "ann@example.com", "password": PASSWORD})
        got = await recorded(lee_client, kim["id"]), await recorded(ann_client, ann)
        check("the username is recorded, the email for somebody who has none", got == ("lee", "ann@example.com"), got)

        async def note(title, who):
            row = await arc.relay.save("trialnote", {"title": title})
            await arc.pgdb.execute("UPDATE trialnote SET created_by = $2, updated_by = $2 WHERE id = $1", row["id"], who)
            return row["id"]

        kept, gone, stranger = await note("kept", "ann@example.com"), await note("gone", "Ann@example.com"), await note("stranger", "left@example.com")
        await arc.relay.delete("trialnote", gone)
        await arc.pgdb.execute("UPDATE _trash SET deleted_by = 'ann@example.org' WHERE snapshot->>'title' = 'gone'")
        stamp = await arc.pgdb.fetch_val("SELECT updated_at FROM trialnote WHERE id = $1", kept)

        code, out = await run_arc("authn", "convert-records", "--yes")
        check("records can't be converted while somebody has no username", code != 0 and "fill-usernames" in out, out)
        code, out = await run_arc("authn", "fill-usernames")
        left = await arc.pgdb.fetch_val("SELECT count(*) FROM _users WHERE username IS NULL")
        check("fill-usernames saves nothing without a yes", code != 0 and left == 3, (code, left, out))
        code, out = await run_arc("authn", "fill-usernames", "--yes")
        names = {r["email"]: r["username"] for r in await arc.pgdb.fetch("SELECT email, username FROM _users")}
        got = names["ann@example.com"], names["ann@example.org"], names["guest@example.com"]
        check("fill-usernames: from the email, numbered when taken or reserved", (code, got) == (0, ("ann", "ann2", "guest2")), (got, out))
        got = await recorded(ann_client, ann)
        check("somebody already signed in is recorded by username at once", got == "ann", got)

    audits = await arc.pgdb.fetch_val("SELECT count(*) FROM _audit_authn")
    code, out = await run_arc("authn", "convert-records", "--yes")
    rows = {r["title"]: (r["created_by"], r["updated_by"]) for r in await arc.pgdb.fetch("SELECT * FROM trialnote")}
    check("convert-records: emails became usernames, a stranger's stayed", (code, rows) == (0, {"kept": ("ann",) * 2, "stranger": ("left@example.com",) * 2}), (rows, out))
    got = await arc.pgdb.fetch_val("SELECT updated_at FROM trialnote WHERE id = $1", kept) == stamp, await arc.pgdb.fetch_val("SELECT count(*) FROM _audit_authn") == audits
    check("it is not an edit: updated_at and the audit trail stay as they were", got == (True, True), got)
    row = await arc.pgdb.fetch_one("SELECT deleted_by, snapshot->>'created_by' AS made, snapshot->>'title' AS title FROM _trash WHERE snapshot->>'title' = 'gone'")
    check("a deleted row too, and what it is restored from", dict(row) == {"deleted_by": "ann2", "made": "ann", "title": "gone"}, dict(row))
    got = await arc.pgdb.fetch_val("SELECT created_by FROM _users WHERE email = 'made@example.com'")
    check("and _users itself", got == "ann", got)
    emails = await arc.pgdb.fetch_val("SELECT count(*) FROM _audit_authn WHERE changed_by LIKE '%@example.com' AND changed_by NOT LIKE 'cli:%'")
    check("the audit trail as well", emails == 0, emails)
    off = await arc.pgdb.fetch_val("SELECT count(*) FROM pg_trigger WHERE tgenabled <> 'O'")
    await arc.relay.save("trialnote", {"id": stranger, "notes": "edited"})
    after = await arc.pgdb.fetch_val("SELECT updated_at > created_at FROM trialnote WHERE id = $1", stranger)
    check("the triggers are on again", (off, after) == (0, True), (off, after))
    code, out = await run_arc("authn", "convert-records", "--yes")
    check("a second run finds nothing", code == 0 and "nothing to convert" in out, out)


async def main(check):
    for part in (rules, emails, moving):
        await part(check)


run_checks(main)
