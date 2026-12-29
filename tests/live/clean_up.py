"""The nightly clean-up of finished sessions and links: each batch is saved by itself, so one failure does not undo the batches before it."""

import arc
from arc.testing import run_checks
from authn import retention


class Stop(Exception):
    pass


async def third_batch_fails(job, table):
    """Run `job` as the worker does; its third DELETE on `table` fails. How many rows are left."""
    sql = arc.relay.sql
    batches = 0

    async def fails(statement, *params, **options):
        nonlocal batches
        if statement.startswith(f'DELETE FROM "{table}"'):
            batches += 1
            if batches == 3:
                raise Stop
        return await sql(statement, *params, **options)

    arc.relay.sql = fails
    try:
        await arc.relay.run_in_transaction(job)
    except Stop:
        pass
    finally:
        arc.relay.sql = sql
    return await arc.pgdb.fetch_val(f'SELECT count(*) FROM "{table}"')


async def main(check):
    retention.BATCH_SIZE = 10
    user = await arc.relay.save("_users", {"username": "old", "email": "old@example.com", "password_hash": "x"})
    for i in range(35):
        await arc.relay.save("_password_resets", {"user": user["id"], "token_hash": f"h{i}", "expires_at": arc.tz.ago(days=900)})
    await arc.relay.save("_password_resets", {"user": user["id"], "token_hash": "new", "expires_at": arc.tz.add(seconds=600)})
    left = await third_batch_fails(retention.purge_finished_auth_rows, "_password_resets")
    check("the third batch fails: the first two stay deleted", left == 16, left)
    await arc.relay.run_in_transaction(retention.purge_finished_auth_rows)
    left = await arc.pgdb.fetch_val("SELECT count(*) FROM _password_resets")
    check("the next run deletes the rest, and keeps a link that can still be used", left == 1, left)

    for nonce, expires, used in (("live", arc.tz.add(seconds=60), None), ("old", arc.tz.ago(days=900), None), ("used", arc.tz.add(seconds=60), arc.tz.ago(days=900))):
        await arc.relay.save("_mfa_challenges", {"user": user["id"], "nonce": nonce, "expires_at": expires, "used_at": used})
    await arc.relay.run_in_transaction(retention.purge_finished_auth_rows)
    left = [row["nonce"] for row in await arc.pgdb.fetch("SELECT nonce FROM _mfa_challenges")]
    check("finished sign-in challenges go too", left == ["live"], left)


run_checks(main)
