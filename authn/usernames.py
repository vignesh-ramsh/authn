"""authn.usernames — moving a project that recorded people by email to usernames.

Two one-time steps, run by `arc authn fill-usernames` and `arc authn convert-records`: give every account a username,
then put that username where the database still holds the person's email as who did something.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ._names import username_from_email

#: `_users.username`'s own length
_MAX_LENGTH = 32

#: The columns holding who did something, besides the created_by / updated_by of every table.
_OTHER_COLUMNS = {("_trash", "deleted_by"), ("_job_log", "triggered_by"), ("_table_views", "owner")}

#: How long to wait for a table somebody is writing to, and (in seconds) for one table's rows to be changed.
_LOCK_TIMEOUT = "10s"
_TABLE_TIMEOUT = 3600.0


def propose(users: Iterable[dict], taken: Iterable[str], reserved: Iterable[str]) -> dict[Any, str]:
    """{user id: username} for `users`: the part of their email before the `@`, as far as a username may have it,
    with a number behind it when that is reserved or somebody has it already (`ann`, `ann2`, `ann3`)."""
    used = {*taken, *reserved}
    names: dict[Any, str] = {}
    for user in users:
        wanted = username_from_email(user["email"])
        name, number = wanted[:_MAX_LENGTH].rstrip("._-"), 2
        while name in used:
            name = f"{wanted[: _MAX_LENGTH - len(str(number))]}{number}"
            number += 1
        used.add(name)
        names[user["id"]] = name
    return names


def _quoted(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


async def _columns(conn: Any) -> dict[str, list[str]]:
    """{table: [the columns that hold who did something]}. A plugin's own columns (an `approver`) are not touched:
    only the plugin knows what they hold."""
    rows = await conn.fetch(
        "SELECT c.table_name, c.column_name FROM information_schema.columns c "
        "JOIN information_schema.tables t USING (table_schema, table_name) "
        "WHERE c.table_schema = current_schema() AND t.table_type = 'BASE TABLE' "
        "AND c.data_type IN ('text', 'character varying') ORDER BY 1, 2"
    )
    found: dict[str, list[str]] = {}
    for table, column in rows:
        if (
            column in ("created_by", "updated_by")
            or (table, column) in _OTHER_COLUMNS
            or (table.startswith("_audit_") and column == "changed_by")
        ):
            found.setdefault(table, []).append(column)
    return found


_KNOWN = "(SELECT lower(email) FROM _users WHERE username IS NOT NULL)"


def _holds_email(table: str, columns: list[str]) -> str:
    """The WHERE clause: rows that name somebody with a username by their email."""
    parts = [f"lower({_quoted(c)}) IN {_KNOWN}" for c in columns]
    if table == "_trash":  # a deleted row is put back from its snapshot, so that has to name them too
        parts += [f"(drop_type = 'Row' AND lower(snapshot->>'{key}') IN {_KNOWN})" for key in ("created_by", "updated_by")]
    return " OR ".join(parts)


def _username_of(value: str) -> str:
    """`value` names its table (`"note"."created_by"`): `_users` has the same columns, and would win inside the SELECT."""
    return f"COALESCE((SELECT u.username FROM _users u WHERE lower(u.email) = lower({value})), {value})"


async def count_records(conn: Any) -> dict[str, int]:
    """{table: rows that still name somebody by email}, only the tables that have any."""
    counts = {}
    for table, columns in (await _columns(conn)).items():
        counts[table] = await conn.fetchval(
            f"SELECT count(*) FROM {_quoted(table)} WHERE {_holds_email(table, columns)}", timeout=_TABLE_TIMEOUT
        )
    return {table: count for table, count in counts.items() if count}


async def convert_records(conn: Any) -> dict[str, int]:
    """Replaces those emails with usernames. All tables or none: call it inside a transaction. {table: rows changed}.

    The tables' triggers are off meanwhile. It is not an edit anybody made, so `updated_at` stays as it was and the
    audit trail gets no entries. An email that belongs to nobody any more is left as it is."""
    await conn.execute(f"SET LOCAL lock_timeout = '{_LOCK_TIMEOUT}'")
    await conn.execute("SET LOCAL statement_timeout = 0")
    changed = {}
    for table, columns in (await _columns(conn)).items():
        name = _quoted(table)
        triggers = await conn.fetch(
            "SELECT tgname FROM pg_trigger WHERE tgrelid = $1::regclass AND NOT tgisinternal AND tgenabled = 'O'", name
        )
        for (trigger,) in triggers:
            await conn.execute(f"ALTER TABLE {name} DISABLE TRIGGER {_quoted(trigger)}")
        changes = [f"{_quoted(c)} = {_username_of(f'{name}.{_quoted(c)}')}" for c in columns]
        if table == "_trash":
            pairs = ", ".join(f"'{key}', {_username_of(f'{name}.snapshot->>{key!r}')}" for key in ("created_by", "updated_by"))
            changes.append(
                "snapshot = CASE WHEN drop_type = 'Row' AND snapshot ?| ARRAY['created_by', 'updated_by'] "
                f"THEN snapshot || jsonb_build_object({pairs}) ELSE snapshot END"
            )
        done = await conn.execute(
            f"UPDATE {name} SET {', '.join(changes)} WHERE {_holds_email(table, columns)}", timeout=_TABLE_TIMEOUT
        )
        for (trigger,) in triggers:
            await conn.execute(f"ALTER TABLE {name} ENABLE TRIGGER {_quoted(trigger)}")
        changed[table] = int(done.split()[-1])
    return {table: count for table, count in changed.items() if count}
