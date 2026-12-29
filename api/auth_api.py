"""authn's HTTP-reachable surface — explicit paths (relay.whitelist's
path= override, docs/arc.MD §3.11) rather than the auto-derived
/api/v1/... convention, per the proposal this plugin was built from.

Known limitation, not an oversight: whitelisted functions receive only the
JSON body as **kwargs (plus `identity`/`client_ip`, when the function's own
signature asks for them — see relay.WhitelistedFunction.wants_identity/
wants_client_ip) — never the raw Request. So login() has no way to capture
the caller's real User-Agent for _sessions.user_agent today; that column
stays nullable and unset here. Query-string-to-kwargs mapping has the same
shape of gap for GET (docs/arc.MD §3.11) — this is the same class of "not
built yet", not a new one.
"""

import asyncio
import secrets
from datetime import datetime
from typing import Any

import arc

from authn import (
    KEY_PREFIX_LEN,
    MAX_IDENTIFIER_LENGTH,
    MAX_LOGIN_PASSWORD_LENGTH,
    MFA_NONCE_MAX_LEN,
    MFA_PUBLIC_KEY_MAX_LEN,
    MFA_SIGNATURE_MAX_LEN,
    SUPERUSER_ROLE_NAME,
    UI_PREFIX,
    PasswordPolicyError,
    PasswordTooLongError,
    _ip_allowed,
    check_password_length,
    has_roles_subset,
    validate_password_strength,
    verify_signing_key_signature,
)
from authn.hashing import HashingBusy

def _require_identity(identity):
    if identity is None:
        arc.relay.throw("Authentication required.", status=401, code="unauthorized")
    return identity


def _require_session(identity: Any, what: str) -> None:
    """For what a person does with their own account. An access key is given to a program for its work: whoever gets
    hold of one must not be able to sign its owner out or end their other keys."""
    if identity.auth_method != "session":
        arc.relay.throw(f"Sign in to {what}. An access key cannot do this.", status=403, code="session_required")


def _profile(user: dict) -> dict:
    """The shape login()/whoami() both return — never the raw session
    token (that only ever travels via the httpOnly Set-Cookie itself, not
    the JSON body a script or an XSS payload could read back out)."""
    return {
        "email": user["email"],
        "username": user.get("username"),
        "full_name": user.get("full_name"),
        "theme": user.get("theme") or "Paper",
    }


def _cookie_secure() -> bool:
    """A Secure cookie is silently refused by the browser entirely over
    plain HTTP — `arc run` without a reverse proxy in front serves plain
    HTTP by default, so this has to follow whatever gateway_force_https is
    actually set to, not just default on and quietly break local dev.

    gateway.register() declares this key `type=bool`, so settings.get()
    already returns a real bool — no string parsing needed. (A bool has
    no .lower(), so the old `(... or "").lower() in (...)` shape crashed
    with an AttributeError the instant the setting was actually True —
    the one config that matters for a production TLS deployment.)"""
    return bool(arc.settings.get("gateway_force_https"))


def _session_response(content: dict, *, token: str, ttl_seconds: int):
    """Wraps `content` in a gateway.request.Response that sets the real
    session cookie (HttpOnly) plus a paired, JS-readable CSRF cookie — only
    when gateway is actually installed; a direct arc.relay.call() has no
    HTTP response to carry a Set-Cookie over, so it just gets `content`
    back plain, same as any other whitelisted function's direct-call path.
    Deliberately no raw-token field anywhere in `content` either way —
    programmatic (non-browser) access to a live session was never this
    plugin's job; that's what API access keys (arc-api-key) are for."""
    if not hasattr(arc, "gateway"):
        return content
    from gateway.request import Cookie, Response

    secure = _cookie_secure()
    return Response(
        content=content,
        cookies=[
            Cookie("arc_session", token, max_age=ttl_seconds, http_only=True, secure=secure),
            Cookie(
                # HMAC-SHA256 of the session token (arc.authn.
                # sign_csrf_token), not a bare random value — see that
                # method's own docstring for why binding it to the
                # session is what actually closes the CSRF gap, rather
                # than a plain double-submit value an attacker who can
                # merely WRITE a cookie for this origin (never having to
                # READ the real one) could already forge.
                "csrf_token",
                arc.authn.sign_csrf_token(token),
                max_age=ttl_seconds,
                http_only=False,
                secure=secure,
            ),
        ],
    )


def _cleared_session_response(content: dict):
    if not hasattr(arc, "gateway"):
        return content
    from gateway.request import Cookie, Response

    secure = _cookie_secure()
    return Response(
        content=content,
        cookies=[
            Cookie.cleared("arc_session", secure=secure),
            Cookie.cleared("csrf_token", secure=secure),
        ],
    )


async def _active_sessions_summary(user_id: str) -> list[dict]:
    """The caller's own currently-active sessions, shaped for a client to
    render a "log one of these out" picker — used only when max_sessions
    is what's blocking a login (login()'s own max_sessions_reached branch).
    Never includes token_hash — nothing here is a credential, just enough
    to tell sessions apart (docs/arc.MD §3.3's usual "return a curated
    shape, never the raw row" rule)."""
    rows = await arc.relay.list(
        "_sessions",
        filters={"user": user_id, "revoked_at": {"is_null": True}, "expires_at": {"gt": arc.tz.utcnow()}},
        fields=["id", "session_type", "ip_address", "user_agent", "expires_at"],
        limit=50,  # a generous backstop, not a real cap — max_sessions itself
        # is always some small number in practice; this only exists so a
        # pathological account somehow far past its own cap can't make this
        # list unbounded.
    )
    return [
        {
            "id": str(r["id"]),
            "session_type": r["session_type"],
            "ip_address": r["ip_address"],
            "user_agent": r["user_agent"],
            "expires_at": r["expires_at"].isoformat() if r["expires_at"] else None,
        }
        for r in rows
    ]


async def _authenticate_credentials(
    email: str | None, username: str | None, password: str, client_ip: str | None
) -> dict:
    """The lookup/rate-limit/password/lockout gate login() and
    terminate_login_session() both need, ahead of whatever each does
    next — factored out once rather than duplicated: two independently-
    maintained copies of security-sensitive verification logic is exactly
    how they quietly drift apart (one path checks locked status, the other
    forgets to). Returns the verified user row (every column,
    arc.relay.all_columns) on success; raises the same generic
    invalid_credentials RelayError either caller would raise anyway on any
    failure — unknown identifier, wrong password, locked, or inactive.

    What it writes (attempt counters, the last sign-in) is saved on its own
    (new_transaction): it stands whatever the rest of the API call does, and
    a refused sign-in is answered with an error, which undoes the rest."""
    if not email and not username:
        arc.relay.throw("Email or username is required.", code="identifier_required")

    # Nothing legitimate is this long, so it is turned away before anything is spent on it - no rate-limit key
    # built from it (the identifier is part of one: an unbounded identifier planted a Redis key as big as the
    # request), no lookup, no Argon2. It is answered and counted like any wrong password: same message, same
    # pause, one more failure against the source address's budget - so it also tells nobody anything.
    if len(email or username or "") > MAX_IDENTIFIER_LENGTH or len(password) > MAX_LOGIN_PASSWORD_LENGTH:
        await _reject_credentials(client_ip)

    # Two lookup fields, one auth path — a real second capability (not
    # every "add a field" also means "and let it authenticate with"), added
    # because it was explicitly asked for. Either one signs a person in;
    # whichever they type, their username is what ARC records (Identity).
    if email:
        email = email.strip().lower()
        lookup, identifier = {"email": email}, email
    else:
        # Same normalization the _users validate hook applies on write
        # (hooks/_users.py's check_username) — a case-mismatched lookup
        # would otherwise never match the stored (lowercased) value.
        username = username.strip().lower()
        lookup, identifier = {"username": username}, username

    # The typed name's own attempt counter (_login_failures), kept the same way whether or not the
    # name has an account, so what it tells the sign-in page ("2 of 3 attempts left", "locked for
    # 14 minutes") is the same for both.
    failure_key = arc.authn.login_failure_key(email=email) if email else arc.authn.login_failure_key(username=username)

    # An address that has failed too many logins in this window (authn_login_throttle) is turned
    # away here, before the lookup and before any hashing is spent on it. Only FAILURES count
    # against it, so an office of hundreds behind one address, who nearly all succeed, never meets
    # this - an attacker who fails nearly every time does.
    if await arc.authn.login_throttle.is_blocked(client_ip):
        arc.relay.throw(
            "Too many failed sign-in attempts from this network. Try again shortly.",
            status=429,
            code="too_many_failures",
        )

    # Keyed on (client_ip, identifier), not identifier alone — a self-hosted
    # deployment where every legitimate user shares one public IP would
    # otherwise make the per-identifier budget the same as a single-attacker
    # budget. The account lockout below is unchanged and stays the real
    # defense against a targeted guesser; this only bounds request *volume*
    # per source.
    rate_key = f"login:{client_ip or 'unknown'}:{identifier}"
    if not await arc.authn.rate_limit(rate_key, limit=10, window_seconds=60):
        arc.relay.throw(
            "Too many sign-in attempts. Try again shortly.", status=429, code="rate_limited"
        )

    # A locked name is turned away before the lookup and before any hashing, real or made up alike:
    # nothing about the account is consulted, so nothing about it can show.
    name_locked_until = await arc.authn.login_failure_lock(failure_key)
    if name_locked_until is not None:
        await _reject_credentials(client_ip, locked_until=name_locked_until)

    # Internal use only — verified against, never returned directly
    # (see _profile()'s own curated shape below, the only thing a caller
    # ever hands back).
    user = await arc.relay.get("_users", lookup, arc.relay.all_columns("_users"))

    # Always pay exactly one Argon2 verify — against the real hash if the
    # user exists, a throwaway one otherwise (verify_password(None, ...)) — so
    # response timing can't be used to enumerate valid emails
    # (docs/review-2026-07-14.md S3). arc.authn runs it on a thread of its own, at
    # most authn_argon2.max_concurrent at a time per worker: Argon2id costs
    # deliberate memory, and an unbounded number at once (every login attempt,
    # including the unknown-user ones an attacker generates freely) used to
    # grow the workers by gigabytes. Beyond a short queue it raises HashingBusy,
    # which the gateway answers 503 + Retry-After.
    password_ok = await arc.authn.verify_password(
        user["password_hash"] if user is not None else None, password
    )

    if user is None:
        await _reject_credentials(client_ip, failure_key=failure_key)

    # A lock that has already expired clears the strike counter before this
    # attempt is evaluated — otherwise a single wrong password right after
    # expiry immediately re-locks the account (1-strike-relock, docs
    # review-2026-07-14.md L2), and failed_login_count grows without bound across
    # repeated lockouts instead of resetting to a fresh N-attempt budget.
    if user["locked_until"] is not None and user["locked_until"] <= arc.tz.utcnow():
        await arc.relay.save(
            "_users",
            {"id": user["id"], "failed_login_count": 0, "locked_until": None},
            new_transaction=True,
        )
        user = {**user, "failed_login_count": 0, "locked_until": None}

    locked = user["locked_until"] is not None and user["locked_until"] > arc.tz.utcnow()
    inactive = user["status"] != "Active"

    if locked or inactive or not password_ok:
        # Only a genuine wrong password is new evidence of a guessing
        # attack — an already-locked account being hit again isn't (the
        # rate limiter above already bounds attempt volume), so this
        # doesn't pile strikes on top of an existing lock.
        if not password_ok and not locked:
            # Counted by the database in one statement (it also sets locked_until once the count
            # reaches the threshold): a read-then-save here let parallel guesses count as one.
            await arc.authn.record_failed_login(user["id"])
        # One generic message regardless of WHY this failed (unknown email,
        # wrong password, locked, inactive) — a distinct message per case
        # is itself an account-enumeration/state-disclosure oracle (docs
        # review-2026-07-14.md S3). A genuinely locked/inactive user sees the same
        # message as a wrong password, by design. The name's counter goes down for every one
        # of these, the right password on a locked account included: counting only wrong
        # passwords would let a guesser tell the right one by the counter not moving.
        await _reject_credentials(client_ip, failure_key=failure_key)

    update = {
        "id": user["id"],
        "failed_login_count": 0,
        "locked_until": None,
        "last_login_at": arc.tz.utcnow(),
    }
    # A hash made with other parameters than authn_argon2's current ones (the setting was lowered
    # for a small machine, or raised) is replaced now, while the password is at hand - without
    # this, lowering memory_mb would not ease the load of verifying the hashes already stored.
    # A busy server skips it: the next login does it. A login that is correct never fails here.
    if arc.authn.password_needs_rehash(user["password_hash"]):
        try:
            update["password_hash"] = await arc.authn.hash_password(password)
        except HashingBusy:
            pass
    await arc.relay.save("_users", update, new_transaction=True)
    await arc.authn.clear_login_failures(user, new_transaction=True)
    return user


async def _reject_credentials(
    client_ip: str | None, *, failure_key: str | None = None, locked_until: datetime | None = None
) -> None:
    """Every failed login ends here - unknown account, wrong password, locked, inactive - and is
    treated identically: counted against the source address's failure budget, held for the same
    pause, answered with the same message. Any difference between the cases (a longer pause for an
    unknown account, say) would let a caller tell which accounts exist.

    With `failure_key` it is also counted against the typed name, and the answer carries what the
    sign-in page shows (attempts left out of how many, or how long the name is locked); with
    `locked_until` the name was already locked and is answered as such. Both are the same for a
    name with an account and one without, which is what makes them safe to send."""
    await arc.authn.login_throttle.record_failure(client_ip)
    state = None
    if locked_until is not None:
        state = arc.authn.lock_state(locked_until)
    elif failure_key is not None:
        state = await arc.authn.record_login_failure(failure_key)
    await arc.authn.login_throttle.pause()
    if state is not None and state["retry_after"]:
        arc.relay.throw(
            "Too many failed sign-in attempts. Try again later.", status=429, code="login_locked", extra=state
        )
    arc.relay.throw("Invalid credentials.", status=401, code="invalid_credentials", extra=state)


def _check_allowed_source(user: dict, client_ip: str | None) -> None:
    """Shared by login() and terminate_login_session() — a genuinely
    correct password from a disallowed network. resolve_identity()'s own
    _authorize() already enforces allowed_ips on every request AFTER a
    session exists — the bug this closes is that neither pre-auth endpoint
    checked it themselves, so a disallowed caller got a real, working
    session cookie back (200, looks like success) that then failed on the
    very next request it tried to use, with no explanation of why. A
    distinct message here (unlike the generic invalid_credentials one) is
    deliberate, not an oversight: it only ever fires post-correct-password,
    so it can't be used to enumerate accounts the way a distinct
    locked/inactive message would."""
    if user["allowed_ips"] and not _ip_allowed(client_ip, user["allowed_ips"]):
        arc.relay.throw(
            "Sign-in isn't allowed from this network — contact an administrator if this is unexpected.",
            status=403,
            code="invalid_source",
        )


async def _mint_session(
    user: dict,
    session_type: str,
    client_ip: str | None,
    headers: dict[str, str] | None,
    *,
    mfa_method: str = "None",
) -> dict:
    """The actual session-minting block — max_sessions enforced and a
    real session row created. Shared by login() (no MFA in the way) and
    verify_mfa() (MFA passed), so the cap and the race guard around it
    are written once, not kept in sync by hand between two call sites."""
    # Count-then-insert is a race without this: two concurrent logins for
    # the same user could both see "under the cap" and both insert,
    # exceeding max_sessions (docs/review-2026-07-14.md L4). A lock of the
    # database, not arc.relay.lock(): it lasts until this call's own commit,
    # when the next one can see the session, it holds for every server, and
    # people can still sign in while Redis is away.
    await arc.relay.sql("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", f"login:sessions:{user['id']}")
    active_sessions = await arc.relay.count(
        "_sessions",
        filters={
            "user": user["id"],
            "revoked_at": {"is_null": True},
            "expires_at": {"gt": arc.tz.utcnow()},
        },
    )
    if user["max_sessions"] is not None and active_sessions >= user["max_sessions"]:
        # extra.sessions rides along on the SAME error a plain client
        # already handles (parseError's existing {error, code} path
        # still works unchanged) — a client that knows to look for it
        # can offer "log one of these out and retry" instead of a dead-
        # end message; one that doesn't just shows the message as
        # before. See RelayError.extra's own docstring for why this is
        # a response field, not a second round trip.
        arc.relay.throw(
            "Maximum active sessions reached — log out an existing session first.",
            status=403,
            code="max_sessions_reached",
            extra={"sessions": await _active_sessions_summary(user["id"])},
        )

    token = secrets.token_urlsafe(32)
    ttl = arc.authn.session_ttl_seconds(session_type)
    expires_at = arc.tz.add(seconds=ttl)
    await arc.relay.save(
        "_sessions",
        {
            "user": user["id"],
            "token_hash": arc.hash(token),
            "session_type": session_type,
            "expires_at": expires_at,
            "ip_address": client_ip,
            "user_agent": (headers or {}).get("user-agent"),
            "last_seen_at": arc.tz.utcnow(),
            "mfa_method": mfa_method,
        },
    )
    return _session_response(
        _profile(user),
        token=token,
        ttl_seconds=ttl,
    )


@arc.relay.whitelist(methods=["POST"], roles=["Guest"], path="/login")
async def login(
    email: str | None = None,
    username: str | None = None,
    *,
    password: str,
    session_type: str = "Fixed",
    client_ip: str | None = None,
    headers: dict[str, str] | None = None,
) -> dict:
    if session_type not in ("Fixed", "Extended"):
        arc.relay.throw("session_type must be 'Fixed' or 'Extended'.", code="bad_session_type")

    user = await _authenticate_credentials(email, username, password, client_ip)
    _check_allowed_source(user, client_ip)

    if await arc.authn.mfa_required_for(user):
        # No session yet — the caller signs this challenge and hands it
        # (plus the new public key, only if enroll is true) to
        # verify_mfa() below, which is what actually mints one.
        nonce = await arc.authn.issue_mfa_challenge(user["id"], session_type)
        return {
            "mfa_required": True,
            "method": "signing_key",
            "challenge": nonce,
            "enroll": user["signing_public_key"] is None,
            # Safe to hand back here specifically: the password already checked
            # out above, so there's no enumeration oracle in it — the browser
            # needs it to key its locally-stored signing key by account.
            "email": user["email"],
            # The account's row id (UUIDv7): names the .arcid backup file, and is written into it
            # so an import can check the file belongs to this account — not the email, which a
            # file name left lying in a Downloads folder would otherwise give away.
            "user_id": str(user["id"]),
            # The challenge's lifetime (authn_mfa_challenge_ttl_seconds), relative rather than an
            # absolute time so a device clock that is off doesn't matter: the sign-in page counts
            # it down while someone picks a backup file, and starts over when it runs out.
            "expires_in": arc.authn.mfa_challenge_ttl_seconds(),
        }

    return await _mint_session(user, session_type, client_ip, headers)


@arc.relay.whitelist(methods=["POST"], roles=["Guest"], path="/login/verify-mfa")
async def verify_mfa(
    challenge: str,
    signature: str,
    public_key: str | None = None,
    *,
    client_ip: str | None = None,
    headers: dict[str, str] | None = None,
) -> dict:
    """The second step of a signing-key login — consumes the challenge
    login()'s mfa_required response handed back, verifies the browser's
    Ed25519 signature over its nonce, and only then mints the session
    login() would have minted directly had MFA not been required.

    Enrollment and an ordinary login share this one endpoint; which mode
    a challenge resolves to is read off `_users.signing_public_key` at
    verify time, not stored on the challenge itself. A null key means
    this is the user's first key (or a Rotate cleared it) — `public_key`
    here is the new key being proven and trusted for the first time. A
    key already on file means an ordinary login, and `public_key` must
    be omitted: the client already proved possession at enrollment and
    has nothing left to send but the signature. Sending one anyway, now
    that a key already exists, isn't treated as a validation mistake —
    it's exactly what a swapped-in key looks like, so it's handled as a
    live security incident instead (flag the account, end every session
    it has right now), not a declined login.

    Consumes the challenge up front, win or lose — a wrong signature (or
    an incident) is a login failure, same one-shot-per-attempt posture
    as a wrong password; the caller goes back to /login for a fresh
    challenge rather than retrying this one."""
    if (
        len(challenge) > MFA_NONCE_MAX_LEN
        or len(signature) > MFA_SIGNATURE_MAX_LEN
        or len(public_key or "") > MFA_PUBLIC_KEY_MAX_LEN
    ):
        await _reject_credentials(client_ip)

    row = await arc.authn.consume_mfa_challenge(challenge)
    if row is None:
        await _reject_credentials(client_ip)

    user = await arc.relay.get("_users", row["user"], arc.relay.all_columns("_users"))
    if user is None or user["status"] != "Active":
        await _reject_credentials(client_ip)

    stored_key = user["signing_public_key"]

    if stored_key is not None and public_key is not None:
        # Saved on their own: the refusal below is an error, which undoes everything else.
        await arc.relay.save("_users", {"id": user["id"], "status": "Flagged"}, new_transaction=True)
        await arc.authn.revoke_user_sessions(user["id"], new_transaction=True)
        await _reject_credentials(client_ip)

    verify_against = stored_key if stored_key is not None else public_key
    if not verify_against or not verify_signing_key_signature(
        verify_against, challenge, signature
    ):
        await _reject_credentials(client_ip)

    if stored_key is None:
        # First confirmed proof of possession for this key — trust it now,
        # write-once (the incident branch above is what guards this field
        # once it's set; nothing else may overwrite it from here on).
        await arc.relay.save("_users", {"id": user["id"], "signing_public_key": verify_against})

    return await _mint_session(
        user, row["session_type"], client_ip, headers, mfa_method="signing_key"
    )


@arc.relay.whitelist(methods=["POST"], roles=["Guest"], path="/login/terminate-session")
async def terminate_login_session(
    session_id: str,
    email: str | None = None,
    username: str | None = None,
    *,
    password: str,
    client_ip: str | None = None,
) -> dict:
    """Lets a caller who's hit max_sessions on /login pick one of their OWN
    active sessions (the list login()'s max_sessions_reached error hands
    back in extra.sessions) to revoke, then retry /login — the "you're
    already signed in on N devices, log one out" flow.

    Re-verifies email/password itself, through the exact same gate login()
    uses — there's no session to trust for "who is this" here at all, the
    caller isn't authenticated yet. Only ever revokes a session confirmed
    to belong to THIS credential-verified user (the {"id":..., "user":...}
    filter below, not id alone) — a session_id for someone else's session
    is indistinguishable from one that doesn't exist, same non-enumeration
    posture login() itself already takes on a bad identifier."""
    user = await _authenticate_credentials(email, username, password, client_ip)
    _check_allowed_source(user, client_ip)

    session = await arc.relay.get(
        "_sessions", {"id": session_id, "user": user["id"]}, ["id", "revoked_at", "token_hash"]
    )
    if session is None or session["revoked_at"] is not None:
        arc.relay.throw("Session not found.", status=404, code="not_found")

    await arc.relay.save("_sessions", {"id": session["id"], "revoked_at": arc.tz.utcnow()})
    # Every other revoke path (logout/revoke_session/refresh/
    # reset_password) pairs the write with this — without it, a cached
    # session (redix installed) stays fully authenticated until its cache
    # entry's TTL expires (up to authn_extended_session_ttl_days), since
    # _resolve_session's cache hit never re-reads revoked_at at all.
    await arc.authn.invalidate_session_cache(session["token_hash"])
    return {"ok": True}


@arc.relay.whitelist(methods=["POST"], roles=["Guest"], path="/logout")
async def logout(cookies: dict[str, str] | None = None) -> dict:
    token = (cookies or {}).get("arc_session")
    if token:
        token_hash = arc.hash(token)
        session = await arc.relay.get(
            "_sessions", {"token_hash": token_hash}, ["id", "revoked_at"]
        )
        if session is not None and session["revoked_at"] is None:
            await arc.relay.save("_sessions", {"id": session["id"], "revoked_at": arc.tz.utcnow()})
            await arc.authn.invalidate_session_cache(token_hash)
    return _cleared_session_response({"ok": True})


@arc.relay.whitelist(methods=["GET"], roles=["*"], path="/whoami")
async def whoami(identity=None) -> dict:
    identity = _require_identity(identity)
    user = await arc.relay.get(
        "_users", identity.user_id, ["email", "username", "full_name", "theme"]
    )
    if user is None:
        arc.relay.throw("Authentication required.", status=401, code="unauthorized")
    return _profile(user)


@arc.relay.whitelist(methods=["POST"], roles=["*"], path="/me/theme")
async def set_my_theme(theme: str, identity=None) -> dict:
    """`theme` is an open-ended preset NAME (e.g. "Late Night"), not a
    fixed light/dark enum — admin's console owns the actual known set
    (admin/ui/src/theme/presets.ts) and is meant to be extendable there
    with no change needed here. This only enforces shape (matches
    _users.theme's own STRING(60) column), never a specific value list —
    same "DB/API tier enforces shape, app tier enforces meaning" split
    pgdb's SELECT fields already use elsewhere."""
    identity = _require_identity(identity)
    _require_session(identity, "change the theme")
    theme = theme.strip()
    if not theme or len(theme) > 60:
        arc.relay.throw("Theme must be a non-empty name, 60 characters or fewer.", code="invalid_theme")
    await arc.relay.save("_users", {"id": identity.user_id, "theme": theme})
    return {"ok": True, "theme": theme}


_IMPERSONATE_HTML = (
    '<!doctype html><html><head><meta charset="utf-8">'
    "<title>Signing in…</title></head><body>"
    "<p>Signing you in…</p>"
    '<script src="/impersonate.js"></script>'
    "</body></html>"
)

_IMPERSONATE_JS = (
    # Reads `ticket` straight off the URL itself — never server-embedded —
    # so this stays a genuinely static, same-origin script (a CSP
    # script-src with no 'unsafe-inline'/nonce still allows it, unlike the
    # inline <script> this replaces) and there's no HTML/JS-escaping of
    # attacker-controlled input left to get right on the server side;
    # JSON.stringify below does that safely on the client instead.
    "var ticket=new URLSearchParams(window.location.search).get('ticket');"
    # A stray, leftover arc_session cookie from some earlier/unrelated
    # session (this browser doesn't have to be "fresh") makes
    # gateway's csrf_middleware demand a matching arc-csrf-token the
    # instant one's present — same double-submit rule client.ts's own
    # headers() helper already follows for every mutating call, echoed
    # here by hand since this page has no bundle to share it from.
    "var m=document.cookie.match(/(?:^|;\\s*)csrf_token=([^;]+)/);"
    "var h={'Content-Type':'application/json'};"
    "if(m)h['arc-csrf-token']=decodeURIComponent(m[1]);"
    "fetch('/impersonate/consume',{method:'POST',credentials:'same-origin',headers:h,"
    "body:JSON.stringify({ticket:ticket})})"
    ".then(function(res){if(!res.ok)throw new Error('invalid');window.location.replace('/');})"
    ".catch(function(){document.body.textContent="
    "'This impersonation link is invalid or has expired.';});"
)


@arc.relay.whitelist(methods=["GET"], roles=["Guest"], path="/impersonate")
async def impersonate(ticket: str) -> Any:
    """Serves the self-submitting shell above — reached by a plain browser
    navigation (the CLI opens this URL directly, and a browser can only
    ever GET a typed/clicked link). `ticket` is required here only to keep
    this route's contract (arc authn browse-as builds exactly this URL
    shape) and fail fast on a malformed link; the shell page itself never
    embeds it anywhere — impersonate.js below reads it straight off the
    URL client-side, so this handler's own response never touches
    attacker-controlled input. Deliberately does NO writes itself: relay
    treats every GET as dry-run for arc.relay.save/delete calls
    (_wire_gateway_route's own safety net, see relay/__init__.py) — an
    earlier version of this endpoint tried to consume the ticket and
    create the session directly here, and relay silently rolled both
    writes back, leaving a Set-Cookie pointing at a session that was
    never actually persisted. The real work happens from impersonate.js's
    own POST to /impersonate/consume below, which is a genuine, non-dry-run
    write."""
    if not hasattr(arc, "gateway"):
        arc.relay.throw(
            "This feature is not available.", status=501, code="not_implemented"
        )
    from gateway.request import Response

    return Response(content=_IMPERSONATE_HTML, media_type="text/html")


@arc.relay.whitelist(methods=["GET"], roles=["Guest"], path="/impersonate.js")
async def impersonate_js() -> Any:
    """The static script impersonate()'s shell page loads — same-origin,
    so a strict CSP script-src still allows it with no 'unsafe-inline' or
    nonce. Fixed content, no per-request templating: nothing here is
    caller-controlled, so this could just as well be served from a CDN or
    static host with zero behavior change if this app ever grows one."""
    if not hasattr(arc, "gateway"):
        arc.relay.throw(
            "This feature is not available.", status=501, code="not_implemented"
        )
    from gateway.request import Response

    return Response(content=_IMPERSONATE_JS, media_type="text/javascript")


@arc.relay.whitelist(methods=["POST"], roles=["Guest"], path="/impersonate/consume")
async def impersonate_consume(ticket: str) -> Any:
    """Consumes a single-use ticket minted by `arc authn browse-as` and
    establishes a real session for the target user. Deliberately skips
    login()'s own max_sessions check — this is an admin/support action
    against another account's session budget, not a login on that user's
    own behalf, and shouldn't be blocked by however many sessions that
    user already has open elsewhere."""
    # Checked AND marked used by one statement, before the session is created — a ticket is
    # single-use regardless of whether session creation below succeeds, and two requests
    # presenting the same ticket at once cannot both get through (a failure partway through must
    # never leave a still-consumable ticket behind either).
    row = await arc.authn.consume_one_time_token(
        "_impersonation_tickets", arc.hash(ticket)
    )
    if row is None:
        arc.relay.throw("Invalid or expired impersonation link.", status=400, code="invalid_ticket")

    user = await arc.relay.get("_users", row["user"], ["id", "status"])
    if user is None or user["status"] != "Active":
        arc.relay.throw("Invalid or expired impersonation link.", status=400, code="invalid_ticket")

    token = secrets.token_urlsafe(32)
    ttl = arc.authn.session_ttl_seconds("Fixed")
    expires_at = arc.tz.add(seconds=ttl)
    await arc.relay.save(
        "_sessions",
        {
            "user": user["id"],
            "token_hash": arc.hash(token),
            "session_type": "Fixed",
            "expires_at": expires_at,
            "last_seen_at": arc.tz.utcnow(),
            "mfa_method": "impersonation",
        },
    )
    return _session_response({"ok": True}, token=token, ttl_seconds=ttl)


_MAIL_NOT_CONFIGURED = "This feature is not available."


@arc.relay.whitelist(methods=["POST"], roles=["Guest"], path="/forgot-password")
async def forgot_password(email: str, client_ip: str | None = None) -> dict:
    """Requires the optional `mail` plugin AND an explicitly-set
    `authn_public_url` setting (used to build the emailed reset link) — with
    neither, this throws a clean 501 the same shape as this endpoint's old
    stub, rather than emailing a broken link. `arc authn set-password`
    remains the real interim recovery path either way.

    Always returns the same generic response regardless of whether `email`
    actually has an account — same "one message regardless of why" posture
    login() already takes (docs/review-2026-07-14.md S3). Deliberately NOT extended to
    exact timing-parity for a nonexistent email the way login()'s
    `_dummy_hash()` is: skipping the token/DB-write/email-send for a
    nonexistent user is a real, measurable timing difference, but "does
    this email have an account" is a much lower-severity oracle than
    login's own credential-guessing surface, and closing it fully would
    mean spending a real email send on every guess. A deliberate, flagged
    simplification, not an oversight."""
    # Before the rate-limit key below is built from it: no address is this long (see MAX_IDENTIFIER_LENGTH).
    if len(email) > MAX_IDENTIFIER_LENGTH:
        arc.relay.throw("Email is too long.", status=400, code="invalid_email")
    email = email.strip().lower()

    # Keyed the same (client_ip, identifier) shape as login()'s own rate
    # limit, and for the same reason — bounds request volume per source
    # without collapsing every legitimate user behind one shared IP into a
    # single attacker's budget.
    rate_key = f"forgot-password:{client_ip or 'unknown'}:{email}"
    if not await arc.authn.rate_limit(rate_key, limit=5, window_seconds=300):
        arc.relay.throw("Too many requests. Try again shortly.", status=429, code="rate_limited")

    if not hasattr(arc, "mail"):
        arc.relay.throw(_MAIL_NOT_CONFIGURED, status=501, code="not_implemented")

    public_url = arc.authn.public_url()
    if not public_url:
        arc.relay.throw(_MAIL_NOT_CONFIGURED, status=501, code="not_implemented")

    generic = {"ok": True, "message": "If that email has an account, a reset link has been sent."}

    user = await arc.relay.get("_users", {"email": email}, ["id", "status"])
    if user is None or user["status"] != "Active":
        return generic

    raw_token = secrets.token_urlsafe(32)
    ttl_seconds = arc.authn.reset_token_ttl_seconds()
    await arc.relay.save(
        "_password_resets",
        {
            "user": user["id"],
            "token_hash": arc.hash(raw_token),
            "expires_at": arc.tz.add(seconds=ttl_seconds),
        },
    )

    # Imported here, not at module top — `mail` is only an optional_requires
    # dependency of authn (plugin.toml), so this module must stay importable
    # with `mail` absent; the hasattr() check above guarantees it's actually
    # installed by the time this line runs. Same narrow, precedented shape
    # as authn.cli importing pgdb.validation.ValidationError directly.
    from mail import AccountNotFoundError, TemplateNotFoundError, TemplateValueError

    reset_url = f"{public_url.rstrip('/')}/{UI_PREFIX}/reset-password?token={raw_token}"
    try:
        await arc.mail.send(
            [email],
            template="password_reset",
            context={"email": email, "reset_url": reset_url, "ttl_minutes": ttl_seconds // 60},
        )
    except (AccountNotFoundError, TemplateNotFoundError, TemplateValueError):
        # A real operator-configuration gap (no default MailAccount, no
        # "password_reset" MailTemplate row, or one that uses other names) — not something a caller's
        # input caused, so it's safe to surface distinctly rather than
        # folding it into the generic response above.
        arc.relay.throw(_MAIL_NOT_CONFIGURED, status=501, code="not_implemented")

    return generic


@arc.relay.whitelist(methods=["POST"], roles=["Guest"], path="/reset-password")
async def reset_password(token: str, new_password: str, client_ip: str | None = None) -> dict:
    """Consumes a token minted by forgot_password(). One generic error for
    "no such token" / "already used" / "expired" — same reasoning as
    login()'s one generic "invalid credentials", so a caller can't
    distinguish which case they hit."""
    # Light defense-in-depth only — the real defense is the token's own
    # 32-byte entropy (secrets.token_urlsafe(32)), which makes guessing it
    # computationally infeasible regardless of rate limiting. This just
    # blunts noisy automated scanning.
    rate_key = f"reset-password:{client_ip or 'unknown'}"
    if not await arc.authn.rate_limit(rate_key, limit=20, window_seconds=300):
        arc.relay.throw("Too many requests. Try again shortly.", status=429, code="rate_limited")

    # Before the token lookup and before zxcvbn: this endpoint is open to anyone holding a reset link, and the
    # strength check's cost grows faster than the password's length.
    try:
        check_password_length(new_password)
    except PasswordTooLongError as exc:
        arc.relay.throw(str(exc), status=400, code="password_too_long")

    token_hash = arc.hash(token)
    # A first, cheap look so a token that is plainly wrong never costs a zxcvbn score and an
    # Argon2 hash. It decides nothing: the token is only really spent by consume_one_time_token()
    # below, which re-checks it atomically.
    reset = await arc.relay.get(
        "_password_resets",
        {"token_hash": token_hash},
        ["id", "used_at", "expires_at", "user"],
    )
    if reset is None or reset["used_at"] is not None or reset["expires_at"] <= arc.tz.utcnow():
        arc.relay.throw("Invalid or expired reset link.", status=400, code="invalid_reset_token")

    user = await arc.relay.get("_users", reset["user"], ["id", "email", "username"])
    if user is None:
        arc.relay.throw("Invalid or expired reset link.", status=400, code="invalid_reset_token")

    try:
        # to_thread for the same event-loop reason as login()'s verify —
        # zxcvbn scoring is real CPU on a Guest-reachable path.
        await asyncio.to_thread(
            validate_password_strength,
            new_password,
            min_score=arc.authn.min_password_score(),
            user_inputs=[user["email"], user["username"] or ""],
        )
    except PasswordPolicyError as exc:
        arc.relay.throw(str(exc), status=400, code="weak_password")

    new_hash = await arc.authn.hash_password(new_password)

    # The token is spent here, after the slow work and before anything is changed: of two
    # requests presenting the same link only one gets past this line.
    if await arc.authn.consume_one_time_token("_password_resets", token_hash) is None:
        arc.relay.throw("Invalid or expired reset link.", status=400, code="invalid_reset_token")

    await arc.relay.save(
        "_users",
        {
            "id": user["id"],
            "password_hash": new_hash,
            "failed_login_count": 0,
            "locked_until": None,
        },
    )
    await arc.authn.clear_login_failures(user)

    # Sessions only — access keys deliberately left alone: a leaked
    # password compromises interactive sessions, not a separately-issued
    # API credential the user chose to create and scope themselves. ALL of
    # the user's sessions end, however many there are (see revoke_user_sessions).
    await arc.authn.revoke_user_sessions(user["id"])

    return {"ok": True}


@arc.relay.whitelist(methods=["POST"], roles=["Guest"], path="/refresh")
async def refresh(cookies: dict[str, str] | None = None) -> dict:
    token = (cookies or {}).get("arc_session")
    if not token:
        arc.relay.throw("Invalid or expired session.", status=401, code="invalid_session")
    token_hash = arc.hash(token)
    session = await arc.relay.get(
        "_sessions",
        {"token_hash": token_hash},
        ["id", "revoked_at", "expires_at", "user", "session_type", "mfa_method"],
    )
    if session is None or session["revoked_at"] is not None or session["expires_at"] <= arc.tz.utcnow():
        arc.relay.throw("Invalid or expired session.", status=401, code="invalid_session")

    # The user must still be Active to keep the chain alive — without this,
    # a disabled/locked account could rotate a valid session indefinitely
    # (resolve_identity blocks actual use meanwhile, but a stolen token
    # chain kept warm survives until the account is re-activated). Same
    # generic error as an invalid token, deliberately — no state oracle.
    user = await arc.relay.get("_users", session["user"], ["id", "status"])
    if user is None or user["status"] != "Active":
        arc.relay.throw("Invalid or expired session.", status=401, code="invalid_session")

    # Rotate rather than extend in place — _sessions stays an honest log of
    # distinct sessions, and a stolen old token stops working immediately.
    await arc.relay.save("_sessions", {"id": session["id"], "revoked_at": arc.tz.utcnow()})
    await arc.authn.invalidate_session_cache(token_hash)

    new_token = secrets.token_urlsafe(32)
    ttl = arc.authn.session_ttl_seconds(session["session_type"])
    expires_at = arc.tz.add(seconds=ttl)
    await arc.relay.save(
        "_sessions",
        {
            "user": session["user"],
            "token_hash": arc.hash(new_token),
            "session_type": session["session_type"],
            "expires_at": expires_at,
            "last_seen_at": arc.tz.utcnow(),
            # Carried forward, same reasoning as session_type just above —
            # a refreshed session is still the same login, so it should
            # still show how that login was actually verified.
            "mfa_method": session["mfa_method"],
        },
    )
    return _session_response({"ok": True}, token=new_token, ttl_seconds=ttl)


@arc.relay.whitelist(methods=["POST"], roles=["*"], path="/access-keys")
async def create_access_key(
    label: str, scopes: list[str], allowed_ips: list[str] | None = None, identity=None
) -> dict:
    identity = _require_identity(identity)
    # A key that could make keys could make one without its own IP list or expiry, and whoever held it would be out
    # from under both.
    _require_session(identity, "create an access key")
    # Unconditional, checked BEFORE the subset check below — a Superuser's
    # own identity.roles legitimately contains "*" (injected by
    # resolve_identity's session path), which would otherwise make
    # has_roles_subset(["*"], identity.roles) pass. An access key is a
    # weaker, more exposed credential than a session; it must never be able
    # to carry the bypass regardless of how privileged the creating user is.
    if "*" in scopes or SUPERUSER_ROLE_NAME in scopes:
        arc.relay.throw(
            "Scopes cannot include the Superuser bypass — access keys may never carry it.",
            code="scopes_forbidden",
        )
    if not has_roles_subset(scopes, identity.roles):
        arc.relay.throw("Scopes must be a subset of your own roles.", code="invalid_scopes")

    raw_key = f"ak_{secrets.token_urlsafe(32)}"
    prefix = raw_key[:KEY_PREFIX_LEN]
    row = await arc.relay.save(
        "_access_keys",
        {
            "user": identity.user_id,
            "key_prefix": prefix,
            "key_hash": arc.hash(raw_key),
            "label": label,
            "scopes": scopes,
            # Checked and tidied by hooks/_access_keys.py, like every write to this table.
            "allowed_ips": allowed_ips,
        },
    )
    return {"key": raw_key, "key_prefix": prefix, "id": str(row["id"])}


@arc.relay.whitelist(methods=["POST"], roles=["*"], path="/access-keys/revoke")
async def revoke_access_key(key_id: str, identity=None) -> dict:
    identity = _require_identity(identity)
    _require_session(identity, "revoke an access key")
    row = await arc.relay.get("_access_keys", key_id, ["user", "key_prefix"])
    if row is None or str(row["user"]) != identity.user_id:
        arc.relay.throw("Access key not found.", status=404, code="not_found")
    await arc.relay.save("_access_keys", {"id": key_id, "revoked_at": arc.tz.utcnow()})
    await arc.authn.invalidate_access_key_cache(row["key_prefix"])
    return {"ok": True}


@arc.relay.whitelist(methods=["GET"], roles=["*"], path="/sessions")
async def list_sessions(identity=None) -> list[dict]:
    """The caller's sessions that are signed in now, all of them. `revoked_at` is therefore always null; it stays in the
    answer for clients that read it."""
    identity = _require_identity(identity)
    rows = await arc.relay.list(
        "_sessions",
        fields=["id", "session_type", "expires_at", "revoked_at", "ip_address"],
        filters={"user": identity.user_id, "revoked_at": {"is_null": True}, "expires_at": {"gt": arc.tz.utcnow()}},
        order_by=["-expires_at"],
        limit=None,
    )
    return [
        {
            "id": str(r["id"]),
            "session_type": r["session_type"],
            "expires_at": r["expires_at"].isoformat(),
            "revoked_at": r["revoked_at"].isoformat() if r["revoked_at"] else None,
            "ip_address": r["ip_address"],
        }
        for r in rows
    ]


@arc.relay.whitelist(methods=["POST"], roles=["*"], path="/sessions/revoke")
async def revoke_session(session_id: str, identity=None) -> dict:
    identity = _require_identity(identity)
    _require_session(identity, "end a session")
    row = await arc.relay.get("_sessions", session_id, ["user", "token_hash"])
    if row is None or str(row["user"]) != identity.user_id:
        arc.relay.throw("Session not found.", status=404, code="not_found")
    await arc.relay.save("_sessions", {"id": session_id, "revoked_at": arc.tz.utcnow()})
    await arc.authn.invalidate_session_cache(row["token_hash"])
    return {"ok": True}
