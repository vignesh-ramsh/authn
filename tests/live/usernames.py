"""Usernames: every new user has one, it never changes, and it is what gets recorded."""

import secrets

import arc
from arc.testing import http_client, run_checks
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


async def old_account(check):
    # as in the database of a project from before: the column was not required yet
    await arc.pgdb.execute("ALTER TABLE _users ALTER COLUMN username DROP NOT NULL")
    lee = await save_user(email="lee@example.com", username="lee")
    await arc.pgdb.execute("UPDATE _users SET password_hash = $1, status = 'Active' WHERE id = $2", await arc.authn.hash_password(PASSWORD), lee["id"])
    ann = await old_user("ann@example.com")
    async with http_client() as lee_client, http_client() as ann_client:
        await lee_client.post("/login", json={"username": "lee", "password": PASSWORD})
        await ann_client.post("/login", json={"email": "ann@example.com", "password": PASSWORD})
        got = await recorded(lee_client, lee["id"]), await recorded(ann_client, ann)
        check("the username is recorded, the email for somebody who has none", got == ("lee", "ann@example.com"), got)
        await save_user(id=ann, username="ann")
        got = await recorded(ann_client, ann)
        check("given a username while signed in, they are recorded by it at once", got == "ann", got)
    await arc.pgdb.execute("ALTER TABLE _users ALTER COLUMN username SET NOT NULL")


async def main(check):
    for part in (rules, emails, old_account):
        await part(check)


run_checks(main)
