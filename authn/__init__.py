"""authn — ARC provider plugin: session + API-key authentication.

Exports `arc.authn`: `resolve_identity(scope) -> Identity | None`, the
duck-typed contract Gateway's identity_middleware calls (docs/arc.MD §3.3,
plugins/gateway/gateway/middleware.py). The actual login/logout/session/
key management surface is whitelisted HTTP, not this capability's own
methods — see authn/api/auth_api.py.

Backed by four "system": true tables (self-declared, no soft-delete — a
hard DELETE instead, pgdb.soft_delete's own docstring — not patchable by
other plugins, a deliberate tradeoff, see authn/schemas/): _users, _roles,
_sessions, _access_keys.

redix is optional, not required (unlike an earlier draft of docs/arc.MD's
own §3.9 note, which this plugin's actual manifest overrides — see
plugin.toml): rate limiting genuinely upgrades when it's installed, and
falls back to a per-process in-memory counter otherwise (see
AuthnProvider.rate_limit). Account lockout (_users.failed_login_count/
locked_until) is DB-backed and the real backstop regardless.

Both the session cache AND the access-key cache (below) hold everything
resolve_identity needs (email/roles/status/allowed_ips) so a cache hit never
touches the DB — redix's absence just means every request re-reads
_sessions/_users (or _access_keys/_users) directly, which is already
correct, not a second fallback cache to maintain. Because the cache now
holds role/status/IP data, not just "is this token valid," it goes stale
the moment any of that changes on the user — see hooks/_users.py's
after_save hook, which is what keeps it honest.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import logging
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import arc
from arc.expiring import Pruner
from arc.settings import SettingsError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .hashing import DEFAULT_JSON as DEFAULT_HASHING_JSON
from .hashing import HASHING_KEY, PasswordHashing, parse_config
from .retention import (
    SESSION_RETENTION_DAYS_KEY,
    TOKEN_RETENTION_DAYS_KEY,
    purge_finished_auth_rows,
)
from .throttle import DEFAULT_JSON as DEFAULT_THROTTLE_JSON
from .throttle import THROTTLE_KEY, LoginThrottle, ThrottleConfig
from .throttle import parse_config as parse_throttle_config

CAPABILITY = "authn"

# The route the standalone sign-in SPA is served under (arc.gateway.mount_spa) —
# the site's one login page (gateway.set_login_redirect), matching the Vite-free
# build's own hardcoded fetch paths (authn/ui/src/*.ts call "/login" etc. directly,
# not "/{UI_PREFIX}/login" — those are authn's own API routes, not under this
# prefix at all; only the page itself is).
UI_PREFIX = "authn"

_logger = logging.getLogger("authn")

# In-process fallback dicts (_rate_local/_touch_local) are pruned once they
# cross this size — without redix they're keyed by attacker-influenced
# values ((client_ip, email) pairs), so "never pruned" was an unbounded,
# externally growable memory leak. Pruned on a timer (arc.expiring.Pruner),
# not on every call: above the threshold every call used to rebuild the whole
# dict, 486 us at 5,000 keys and 2,480 us at 50,000.
_FALLBACK_DICT_PRUNE_THRESHOLD = 4096

#: how many session cache entries revoke_all_sessions() clears at once
_CLEAR_RETRY_SECONDS = 1.0
_SESSION_CACHE_CLEAR_CHUNK = 200

SESSION_TTL_HOURS_KEY = "authn_session_ttl_hours"
EXTENDED_SESSION_TTL_DAYS_KEY = "authn_extended_session_ttl_days"
LOCKOUT_THRESHOLD_KEY = "authn_lockout_threshold"
LOCKOUT_MINUTES_KEY = "authn_lockout_minutes"
MIN_PASSWORD_SCORE_KEY = "authn_min_password_score"
RESET_TOKEN_TTL_MINUTES_KEY = "authn_reset_token_ttl_minutes"
# Deliberately short — this ticket only needs to survive the moment between
# `arc authn browse-as` opening a browser and that page finishing its first
# POST, not the "person might not check their inbox for a few minutes" window
# a password-reset link needs.
IMPERSONATION_TICKET_TTL_SECONDS_KEY = "authn_impersonation_ticket_ttl_seconds"
# No settings key/default for this one — there is no sensible guess at this
# instance's own public URL (unlike a TTL or a threshold), so it stays None
# until an operator explicitly sets it. forgot_password() treats an unset
# value the same as "mail isn't configured" — a clean, friendly refusal
# rather than emailing a broken link.
PUBLIC_URL_KEY = "authn_public_url"
# Deliberately short, same reasoning as IMPERSONATION_TICKET_TTL_SECONDS_KEY
# above: the browser signs this the instant /login hands it back, so it
# only has to survive one WebCrypto sign + one network round trip, not
# any amount of time a person might sit on a link.
MFA_CHALLENGE_TTL_SECONDS_KEY = "authn_mfa_challenge_ttl_seconds"
# Auto-generated at boot (same _ensure_signing_secret-shaped flow filer's
# own filer_signing_secret uses — see this module's own
# _ensure_csrf_secret) — the HMAC key sign_csrf_token()/verify_csrf_token()
# derive a session-bound CSRF token from. Never exposed outside this
# module; a plain double-submit random value (the old shape) is forgeable
# by anyone who can merely WRITE a cookie for this origin (a sibling-
# subdomain XSS, a cookie-injection bug elsewhere) without ever reading
# the real one — binding the token to the session via a server-only
# secret closes that.
CSRF_SECRET_KEY = "authn_csrf_secret"

DEFAULT_SESSION_TTL_HOURS = 12
DEFAULT_EXTENDED_SESSION_TTL_DAYS = 30
DEFAULT_LOCKOUT_THRESHOLD = 5
DEFAULT_LOCKOUT_MINUTES = 15
DEFAULT_MIN_PASSWORD_SCORE = 3  # zxcvbn scores 0 (trivial) - 4 (very strong)
DEFAULT_RESET_TOKEN_TTL_MINUTES = 15
DEFAULT_IMPERSONATION_TICKET_TTL_SECONDS = 60
DEFAULT_MFA_CHALLENGE_TTL_SECONDS = 60


#: Wire-format caps for the signing-key MFA endpoints (auth_api.login/
#: verify_mfa) — turned away before a DB lookup or a crypto verify is
#: spent on them, same "nothing legitimate is this long" reasoning as
#: MAX_IDENTIFIER_LENGTH above. A nonce is secrets.token_urlsafe(32) (43
#: chars); a base64url Ed25519 public key (32 raw bytes) or signature (64
#: raw bytes) is 43-86 chars unpadded. Each cap leaves generous headroom
#: without being anywhere near unbounded.
MFA_NONCE_MAX_LEN = 128
MFA_PUBLIC_KEY_MAX_LEN = 128
MFA_SIGNATURE_MAX_LEN = 128

# A real row in _roles, assignable/removable via the CLI's add-role/
# remove-role like any other role name — the only thing special about it is
# what resolve_identity does when it sees it (below). Never valid inside an
# access key's scopes (auth_api.create_access_key rejects it explicitly,
# and resolve_identity's API-key path never even checks for it — see
# _resolve_api_key) — a leaked API key must never be able to carry this.
SUPERUSER_ROLE_NAME = "Superuser"

# What a real credential looks like. A session token is secrets.token_urlsafe(32) (43 url-safe characters) and an
# access key is "ak_" + the same. A value of any other shape cannot be one this provider ever issued, so it is
# anonymous at once - no cache read, no database query. A flood of requests with made-up cookies used to cost both,
# per request, before the rate limiter ever saw them. (The upper bound only keeps a huge value out of the lookup.)
_SESSION_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43,128}")
_ACCESS_KEY_RE = re.compile(r"ak_[A-Za-z0-9_-]{43,128}")

# Access keys look like "ak_<43 url-safe chars>" (secrets.token_urlsafe(32)).
# key_prefix is the first KEY_PREFIX_LEN characters — safe to display/log,
# used to look the row up before verifying the full key's hash.
KEY_PREFIX_LEN = 12

#: The longest password accepted when one is SET (`arc authn create-user` / `set-password`, a reset link, the
#: admin console). It is zxcvbn's own limit (its `max_length`, 72): the strength check refuses anything longer with a
#: bare ValueError, which used to surface as an HTTP 500 on /reset-password and a traceback on the command line.
#: Checking it first turns that into a clear 400 and keeps whatever is over the limit away from the scorer and the
#: hasher. 72 is more than a person types and above the 64 NIST asks every system to accept.
MAX_PASSWORD_LENGTH = 72

#: The longest password a LOGIN attempt may carry before it is turned away without any hashing. Higher than
#: MAX_PASSWORD_LENGTH on purpose: a password set before that limit existed (through an older `arc authn set-password`)
#: may be longer than 72 and must still let its owner in. Nothing legitimate is anywhere near this.
MAX_LOGIN_PASSWORD_LENGTH = 1024

#: The longest e-mail address or username a sign-in or reset request may name (`_users.email` is 255 wide,
#: `username` 32). The identifier is part of the rate-limit key (`login:<ip>:<identifier>`), so an unbounded one
#: let each request plant a key as big as the request body in Redis.
MAX_IDENTIFIER_LENGTH = 255

#: The tables consume_one_time_token() may touch - interpolated into SQL, so a closed list.
_ONE_TIME_TOKEN_TABLES = frozenset({"_password_resets", "_impersonation_tickets"})

# How long a session or an access key is cached at most. It bounds how long a revoked one could still be honoured when
# its entry could not be deleted (Redis was away, and this process ended before it was back). Short, because all it
# saves is two small reads.
CREDENTIAL_CACHE_SECONDS = 300

# How often one access key's last_used_at is allowed to actually write to
# the DB — every cache-hit-or-miss request "uses" the key, but writing on
# every single request doesn't scale (see auth_api's docstring / docs
# review-2026-07-14.md P1) and last_used_at doesn't need per-request precision.
ACCESS_KEY_TOUCH_THROTTLE_SECONDS = 300

# The same, for a session's last_seen_at: written at most once a minute per session, so a session in use never
# drops out of the Admin's "online now" (seen within the last 5 minutes, admin/api/sessions_api.py).
SESSION_TOUCH_THROTTLE_SECONDS = 60


#: Names no person may have as a username (hooks/_users.py): a self-hosted deployment's own tooling and conventions
#: take the first three to be special, and `guest` and `system` are what the history shows for a change that nobody
#: signed in made.
RESERVED_USERNAMES = frozenset({"admin", "administrator", "guest", "system"})


@dataclass(frozen=True)
class Identity:
    """What resolve_identity(scope) returns on success — the shape relay's
    RBAC check (relay._wire_gateway_route) reads via
    getattr(identity, "roles", None)."""

    user_id: str
    email: str
    roles: list[str]
    auth_method: Literal["session", "api_key"]
    #: Who relay records for what this person does (created_by, the audit trail, a file's owner). None only for an
    #: account made before usernames were required (`arc authn fill-usernames`): the email is recorded then.
    username: str | None = None
    full_name: str | None = None


#: What resolve_identity reads off `_users`, for a session and an access key alike.
_IDENTITY_USER_FIELDS = ["id", "username", "email", "full_name", "has_roles", "status", "allowed_ips"]


def _cached_identity(raw: Any) -> dict | None:
    """A cached session or access key. An entry written before the names were part of it counts as not cached, so
    they are read from the database instead of being missing for as long as the session lives."""
    cached = arc.codec.decode(raw) if raw else None
    return cached if cached and "username" in cached and "full_name" in cached else None


def _get_header(scope: dict, name: bytes) -> bytes | None:
    """authn deliberately doesn't import gateway.request.get_header here —
    resolve_identity's contract is scope-based specifically so authn stays
    decoupled from gateway's internals even though gateway is already only
    an optional_requires dependency at runtime."""
    name = name.lower()
    for k, v in scope.get("headers", []):
        if k.lower() == name:
            return v
    return None


def _get_cookie(scope: dict, name: str) -> str | None:
    """Same self-contained, scope-only reasoning as _get_header above —
    duplicates gateway.request.cookies_from_scope's own small parse rather
    than importing it, so authn keeps working with authentication requests
    even in the (currently hypothetical, but real per §3.3) case of a
    caller that isn't gateway at all."""
    raw = _get_header(scope, b"cookie")
    if not raw:
        return None
    for part in raw.decode("latin-1").split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k.strip() == name:
            return v.strip()
    return None


def _ip_allowed(client_ip: str | None, allowed: list[str]) -> bool:
    if client_ip is None:
        return False
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return client_ip in allowed
    for entry in allowed:
        try:
            if "/" in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            elif addr == ipaddress.ip_address(entry):
                return True
        except ValueError:
            if client_ip == entry:
                return True
    return False


def has_roles_subset(candidate: list[str] | None, allowed: list[str] | None) -> bool:
    """Shared by hooks/_access_keys.py's validate hook and
    api/auth_api.py's create_access_key() — one subset-check, not two."""
    return set(candidate or []) <= set(allowed or [])


def _b64url_decode(value: str) -> bytes:
    """Tolerates missing '=' padding — every value this module hands out
    via secrets.token_urlsafe already has none, and that's the same
    unpadded base64url shape a browser's `ArrayBuffer`-to-text
    convention for an exported key or signature actually produces."""
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def verify_signing_key_signature(public_key_b64: str, message: str, signature_b64: str) -> bool:
    """True if `signature_b64` is a valid Ed25519 signature, by the key
    `public_key_b64` names, over `message`'s own UTF-8 bytes — the
    browser-held private key signing exactly the server-issued MFA
    challenge nonce, nothing else.

    Never raises: malformed base64, a key that isn't a genuine 32-byte
    Ed25519 public key, and a signature that just doesn't verify are all
    plain False here — auth_api.verify_mfa folds every one of those into
    the same generic login failure, the same non-enumeration posture
    PasswordHashing.verify already takes on a missing user."""
    try:
        public_key = Ed25519PublicKey.from_public_bytes(_b64url_decode(public_key_b64))
        public_key.verify(_b64url_decode(signature_b64), message.encode())
        return True
    except (InvalidSignature, ValueError):
        return False


class PasswordPolicyError(ValueError):
    pass


class PasswordTooLongError(PasswordPolicyError):
    """The password is longer than MAX_PASSWORD_LENGTH - refused before anything is spent on scoring or hashing it."""


def check_password_length(password: str) -> None:
    """Raises PasswordTooLongError for a password over MAX_PASSWORD_LENGTH characters. Cheap, so call it first,
    before zxcvbn (which refuses the same input, but with a bare ValueError) or Argon2."""
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordTooLongError(f"password is too long: at most {MAX_PASSWORD_LENGTH} characters")


def validate_password_strength(
    password: str, *, min_score: int, user_inputs: list[str] | None = None
) -> None:
    """zxcvbn-scored (real crackability heuristics — dictionary words,
    keyboard walks, personal-info substitutions) rather than regex
    complexity rules ("1 uppercase + 1 digit + 1 symbol"), which push
    people toward predictable, technically-compliant-but-weak passwords
    like "P@ssw0rd1". `user_inputs` (email, name, ...) lets zxcvbn penalize
    a password that's just the user's own email with digits appended.

    Deliberately NOT a `_users` table hook: a hook only ever sees
    `ctx.payload["password_hash"]`, already one-way hashed by the time any
    write reaches it — there's no strength signal left to score at that
    point. Must be called directly by every raw-password call site instead
    (the CLI's create-user/set-password today)."""
    from zxcvbn import zxcvbn

    check_password_length(password)  # first: zxcvbn itself would refuse it with a bare ValueError (max_length 72)
    result = zxcvbn(password, user_inputs=user_inputs or [])
    if result["score"] < min_score:
        feedback = result.get("feedback") or {}
        warning = feedback.get("warning") or "password is too weak"
        suggestions = "; ".join(feedback.get("suggestions") or [])
        detail = warning + (f" ({suggestions})" if suggestions else "")
        raise PasswordPolicyError(
            f"password does not meet the minimum strength requirement: {detail}"
        )


class AuthnProvider:
    def __init__(
        self,
        kernel: Any,
        *,
        redix: Any | None = None,
        hashing: PasswordHashing | None = None,
        throttle: ThrottleConfig | None = None,
    ) -> None:
        self._kernel = kernel
        self._redix = redix
        #: Argon2 hashing with the parameters and the concurrency bound from `authn_argon2`.
        self.hashing = hashing or PasswordHashing(parse_config(None))
        #: What a source address pays for failed logins: `authn_login_throttle`.
        self.login_throttle = LoginThrottle(throttle or ThrottleConfig(), self)
        # Rate-limit fallback, used only when redix is absent — per-process,
        # not distributed, lost on restart (register()'s kernel.advise()
        # below says so at boot). Account lockout is the real backstop
        # regardless of this — see api/auth_api.py's login().
        self._rate_local: dict[str, tuple[int, float]] = {}
        self._rate_pruner = Pruner(threshold=_FALLBACK_DICT_PRUNE_THRESHOLD)
        self._rate_lock = asyncio.Lock()
        # When this process last let a last_used_at / last_seen_at write through, per throttle key (see
        # _should_touch): the whole throttle without redix, a first check before redix with it.
        self._touch_local: dict[str, float] = {}
        self._touch_pruner = Pruner(threshold=_FALLBACK_DICT_PRUNE_THRESHOLD)
        # Strong references to fire-and-forget background tasks (the
        # last_used_at / last_seen_at writes) — asyncio only holds a WEAK reference to a
        # task via the event loop, so a task with nothing else referencing
        # it can be garbage-collected mid-flight and silently cancelled.
        self._background_tasks: set[asyncio.Task] = set()
        #: cache entries that could not be deleted because Redis did not answer -> until when they can exist
        self._uncleared: dict[str, float] = {}
        self._clearing: asyncio.Task | None = None

    # ------------------------------------------------------------------ #
    # Password hashing - the one place every caller (login, password
    # reset, admin, the CLI) hashes and verifies, so they all use the
    # configured parameters and share the bound on concurrent hashes.
    # ------------------------------------------------------------------ #
    async def hash_password(self, password: str) -> str:
        """Argon2id hash of `password` with the current `authn_argon2` parameters. May raise
        HashingBusy (503 + Retry-After at the gateway) when too many hashes are in flight."""
        return await self.hashing.hash(password)

    async def verify_password(self, stored_hash: str | None, password: str) -> bool:
        """Does `password` match `stored_hash`? None (no such user) still costs one verification
        and is always False, so unknown accounts cannot be told apart by timing."""
        return await self.hashing.verify(stored_hash, password)

    def web_worker_cpu_demand(self) -> dict[str, Any]:
        """The most threads one web worker can spend on password hashing at once (hashes at a time x threads
        each). `arc doctor --deep` multiplies it by the web workers and compares it with the cores."""
        config = self.hashing.config
        return {
            "what": f"password hashing ({HASHING_KEY}: {config.max_concurrent} at once x {config.parallelism} thread(s))",
            "threads": config.max_concurrent * config.parallelism,
            "advice": f"A flood of logins for accounts that do not exist would take that much. Lower `parallelism` "
            f"(the same strength on fewer threads; 1 is OWASP's) or `max_concurrent` in {HASHING_KEY}; each hash "
            f"then takes longer, and the logins a second the server can do is web workers x max_concurrent / "
            f"(the time one takes).",
        }

    def password_needs_rehash(self, stored_hash: str) -> bool:
        """True if `stored_hash` was made with other parameters than the current ones."""
        return self.hashing.needs_rehash(stored_hash)

    def is_trusted_network(self, client_ip: str | None) -> bool:
        """Is this address in a network the operator listed in `gateway_rate_limit_exempt`? Asked
        of the gateway, which owns that list, when one is installed."""
        if not self._kernel.has("gateway"):
            return False
        return bool(self._kernel.get("gateway").is_rate_limit_exempt(client_ip))

    def _spawn(self, coro) -> None:
        task = asyncio.create_task(coro)
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    # ------------------------------------------------------------------ #
    # Settings — each key below is declare()'d with type=int in register(),
    # so get() already returns a real int with its default applied (§1 P0);
    # no more hand-rolled `int(raw) if raw else default` per call site.
    # ------------------------------------------------------------------ #
    def session_ttl_seconds(self, session_type: str) -> int:
        if session_type == "Extended":
            return self._kernel.settings.get(EXTENDED_SESSION_TTL_DAYS_KEY) * 86400
        return self._kernel.settings.get(SESSION_TTL_HOURS_KEY) * 3600

    def lockout_threshold(self) -> int:
        return self._kernel.settings.get(LOCKOUT_THRESHOLD_KEY)

    def lockout_seconds(self) -> int:
        return self._kernel.settings.get(LOCKOUT_MINUTES_KEY) * 60

    def min_password_score(self) -> int:
        return self._kernel.settings.get(MIN_PASSWORD_SCORE_KEY)

    def max_password_length(self) -> int:
        """The longest password that may be set (MAX_PASSWORD_LENGTH). Public so other plugins that take a
        new password (the admin console) apply the same bound instead of keeping a copy of the number."""
        return MAX_PASSWORD_LENGTH

    def reset_token_ttl_seconds(self) -> int:
        return self._kernel.settings.get(RESET_TOKEN_TTL_MINUTES_KEY) * 60

    def impersonation_ticket_ttl_seconds(self) -> int:
        return self._kernel.settings.get(IMPERSONATION_TICKET_TTL_SECONDS_KEY)

    def mfa_challenge_ttl_seconds(self) -> int:
        return self._kernel.settings.get(MFA_CHALLENGE_TTL_SECONDS_KEY)

    def public_url(self) -> str | None:
        """This instance's own externally-reachable base URL, used to build
        the link inside a password-reset email — no protocol/host is
        otherwise knowable server-side (nothing else in this project tracks
        this; deliberately not derived from a request's Host header, which
        is spoofable and not available to a whitelisted function's
        kwargs-only signature anyway). None if never configured.

        MUST include whatever path prefix the login UI is actually served
        under, e.g. "https://myinstance.com/admin-desk" — authn stays
        domain-blind about admin's mount point (admin.UI_PREFIX, §3.14) on
        purpose, exactly like the kernel itself never hardcodes a plugin's
        route; this setting's VALUE is where that knowledge has to live
        instead, set once by whoever configures the instance."""
        return self._kernel.settings.get(PUBLIC_URL_KEY)

    # ------------------------------------------------------------------ #
    # CSRF — a signed double-submit token, not a bare random value. The
    # gateway-side check (gateway.middleware.csrf_middleware) reaches
    # this via kernel.get("authn"), the identical lazy, duck-typed,
    # per-request lookup identity_middleware already uses — gateway
    # never imports authn's own module, only calls whatever object
    # kernel.has("authn")/kernel.get("authn") hands it.
    # ------------------------------------------------------------------ #
    def sign_csrf_token(self, session_token: str) -> str:
        """The value minted into the JS-readable `csrf_token` cookie
        alongside a session — HMAC-SHA256 of the (unhashed) session
        token, keyed by this instance's own authn_csrf_secret, instead
        of the old `secrets.token_urlsafe(16)` (a value with no
        relationship to the session it rode alongside at all).

        Binding it to the session is what closes the actual gap: a
        PLAIN double-submit cookie is only as strong as "attacker can't
        read a cookie for this origin," but an attacker doesn't need to
        READ the real csrf_token to defeat it — writing ANY value as
        both the cookie and a matching header already passes the old
        check. Writing a cookie for an origin is a materially weaker bar
        than reading one (a sibling-subdomain XSS, or a cookie-injection
        bug elsewhere, can often set a cookie without being able to read
        this origin's own). Recomputing the expected value HERE, from
        the session token gateway already has (the arc_session cookie
        itself — HttpOnly, and meaningless unless it matches a real
        `_sessions.token_hash` row) and a secret the attacker never has,
        means merely writing a chosen cookie value buys nothing: the
        verifier never trusts the cookie's own content as the thing
        being checked, only as A value to independently recompute and
        compare against."""
        key = self._csrf_secret()
        return hmac.new(key, session_token.encode(), hashlib.sha256).hexdigest()

    def verify_csrf_token(self, session_token: str, candidate: str) -> bool:
        """True if `candidate` (the arc-csrf-token header) is exactly what
        sign_csrf_token(session_token) would produce right now — used by
        gateway.middleware.csrf_middleware instead of comparing the
        header against the csrf_token COOKIE's own value (see
        sign_csrf_token's own docstring for why that comparison was the
        actual weakness)."""
        if not session_token or not candidate:
            return False
        expected = self.sign_csrf_token(session_token)
        return hmac.compare_digest(expected, candidate)

    def _csrf_secret(self) -> bytes:
        value = self._kernel.settings.get(CSRF_SECRET_KEY, reveal=True)
        if not value:
            raise RuntimeError(
                f"'{CSRF_SECRET_KEY}' is unset — authn.register() should have "
                f"generated it at boot; was this AuthnProvider constructed without "
                f"going through arc.boot()?"
            )
        return value.encode()

    # ------------------------------------------------------------------ #
    # Rate limiting — redix-backed when present, in-process fallback
    # otherwise. Same shape either way, weaker guarantee without redix,
    # same honesty as relay's own redix-optional cache/lock (docs/arc.MD
    # §3.11).
    # ------------------------------------------------------------------ #
    async def rate_limit(self, key: str, limit: int, window_seconds: int) -> bool:
        if self._redix is not None:
            try:
                return await self._redix.rate_limit(key, limit, window_seconds)
            except Exception as exc:
                # Redis being down must not turn every login into a 500 —
                # fall over to the in-process counter (weaker, same fallback
                # a redix-less install runs permanently). Account lockout is
                # DB-backed and unaffected either way (§3.13).
                _logger.warning("redix rate_limit failed (%s) — using in-process fallback", exc)
        async with self._rate_lock:
            now = time.monotonic()
            # Prune expired windows once the dict grows past the threshold —
            # keys are (client_ip, identifier) shaped, i.e. attacker-growable.
            self._rate_pruner.prune(self._rate_local, lambda entry: now - entry[1] >= window_seconds, now)
            count, window_start = self._rate_local.get(key, (0, now))
            if now - window_start >= window_seconds:
                count, window_start = 0, now
            count += 1
            self._rate_local[key] = (count, window_start)
            return count <= limit

    # ------------------------------------------------------------------ #
    # Session cache — holds everything resolve_identity needs (username/email/
    # roles/status/allowed_ips), so a hit never touches the DB at all.
    # _sessions/_users are always the source of truth on a miss; redix's
    # absence just means every request re-reads them directly.
    # ------------------------------------------------------------------ #
    # Cache READS/WRITES degrade to the DB on a redix failure (the cache is
    # only ever a speed-up over an always-correct DB path — Redis being down
    # must not take authentication down with it, docs/Review-2026-07-17 B3).
    # Cache INVALIDATION (invalidate_*, below) does not stop the change
    # either: it is repeated until Redis answers (_clear_cached).
    async def _cache_get_session(self, token_hash: str) -> dict | None:
        if self._redix is None:
            return None
        try:
            return _cached_identity(await self._redix.get(f"session:{token_hash}"))
        except Exception as exc:
            _logger.warning("session cache read failed (%s) — falling through to DB", exc)
            return None

    async def _cache_set_session(
        self,
        token_hash: str,
        *,
        user_id: str,
        username: str | None,
        email: str,
        full_name: str | None,
        roles: list[str],
        status: str,
        allowed_ips: list[str] | None,
        ttl_seconds: int,
    ) -> None:
        if self._redix is None or ttl_seconds <= 0:
            return
        try:
            await self._redix.set(
                f"session:{token_hash}",
                arc.codec.encode(
                    {
                        "user_id": user_id,
                        "username": username,
                        "email": email,
                        "full_name": full_name,
                        "roles": roles,
                        "status": status,
                        "allowed_ips": allowed_ips,
                    }
                ),
                ex=min(ttl_seconds, CREDENTIAL_CACHE_SECONDS),
            )
        except Exception as exc:
            _logger.warning("session cache write failed (%s) — continuing uncached", exc)

    async def invalidate_session_cache(self, token_hash: str) -> None:
        await self._clear_cached(f"session:{token_hash}")

    async def _clear_cached(self, key: str) -> None:
        """Clears a cached credential now, and again once the transaction this is called in has committed, because
        until the commit another request still reads the old row and would cache it again.

        A Redis that does not answer does not stop the change. The database says who may come in, and while Redis is
        away every request asks the database; refusing would only leave the session signed in. What must not happen is
        that the old entry is there when Redis is back: it is deleted as soon as that is possible (_clear_later), and
        CREDENTIAL_CACHE_SECONDS bounds what is left if this process ends before."""
        if self._redix is None:
            return
        if self._uncleared:  # one has just failed: no need to wait for the same answer again
            self._clear_when_back(key)
        else:
            try:
                await self._redix.delete(key)
            except Exception as exc:  # noqa: BLE001 - see above
                self._clear_when_back(key, exc)
        await arc.relay.on_commit(lambda: self._clear_after_commit(key))

    async def _clear_after_commit(self, key: str) -> None:
        if self._uncleared:
            self._clear_when_back(key)
            return
        try:
            await self._redix.delete(key)
        except Exception as exc:  # noqa: BLE001 - the change is saved
            self._clear_when_back(key, exc)

    def _clear_when_back(self, key: str, exc: Exception | None = None) -> None:
        """Have `key` deleted once Redis answers again. After CREDENTIAL_CACHE_SECONDS the entry is gone by itself."""
        if exc is not None and not self._uncleared:
            _logger.warning("could not clear a cached session or key (%s): trying again until it works", exc)
        self._uncleared[key] = time.monotonic() + CREDENTIAL_CACHE_SECONDS
        if self._clearing is None or self._clearing.done():
            self._clearing = asyncio.create_task(self._clear_later())

    async def _clear_later(self) -> None:
        while self._uncleared:
            await asyncio.sleep(_CLEAR_RETRY_SECONDS)
            for key, until in list(self._uncleared.items()):
                if time.monotonic() < until:
                    try:
                        await self._redix.delete(key)
                    except Exception:  # noqa: BLE001 - still away
                        break
                if self._uncleared.get(key) == until:  # not asked for again meanwhile
                    del self._uncleared[key]

    # ------------------------------------------------------------------ #
    # Access-key cache — same shape/purpose as the session cache above,
    # keyed by key_prefix (parsed instantly from the raw key, no crypto
    # needed to look it up) rather than a hash of the whole secret. The
    # full secret's hash is still verified locally on every hit before the
    # cached identity is ever trusted.
    # ------------------------------------------------------------------ #
    async def _cache_get_access_key(self, prefix: str) -> dict | None:
        if self._redix is None:
            return None
        try:
            return _cached_identity(await self._redix.get(f"access_key:{prefix}"))
        except Exception as exc:
            _logger.warning("access-key cache read failed (%s) — falling through to DB", exc)
            return None

    async def _cache_set_access_key(
        self,
        prefix: str,
        *,
        access_key_id: str,
        key_hash: str,
        user_id: str,
        username: str | None,
        email: str,
        full_name: str | None,
        roles: list[str],
        status: str,
        allowed_ips: list[str] | None,
        expires_at: datetime | None,
    ) -> None:
        if self._redix is None:
            return
        ttl_seconds = CREDENTIAL_CACHE_SECONDS
        if expires_at is not None:
            ttl_seconds = max(0, min(int((expires_at - arc.tz.utcnow()).total_seconds()), ttl_seconds))
        if ttl_seconds <= 0:
            return
        try:
            await self._redix.set(
                f"access_key:{prefix}",
                arc.codec.encode(
                    {
                        "id": access_key_id,
                        "key_hash": key_hash,
                        "user_id": user_id,
                        "username": username,
                        "email": email,
                        "full_name": full_name,
                        "roles": roles,
                        "status": status,
                        "allowed_ips": allowed_ips,
                    }
                ),
                ex=ttl_seconds,
            )
        except Exception as exc:
            _logger.warning("access-key cache write failed (%s) — continuing uncached", exc)

    async def invalidate_access_key_cache(self, prefix: str) -> None:
        await self._clear_cached(f"access_key:{prefix}")

    # ------------------------------------------------------------------ #
    # Per-user cache invalidation — called from hooks/_users.py's
    # after_save hook when has_roles/status/allowed_ips actually changes.
    # The cache is keyed by token_hash / key_prefix, not by user, so this
    # has to look up the user's active sessions/keys to know which entries
    # to clear — an extra read, but only on a rare event (a role/status/
    # IP-list change), never on the hot request path.
    # ------------------------------------------------------------------ #
    async def invalidate_user_cache(self, user_id: Any) -> None:
        # limit=None, not relay.list()'s default of 20: only a session or key that is still usable
        # can be sitting in the cache, and every one of them must be cleared. With the default, a
        # user's 21st-newest live session kept its old roles and its "Active" status in the cache.
        sessions = await arc.relay.list(
            "_sessions",
            filters={
                "user": user_id,
                "revoked_at": {"is_null": True},
                "expires_at": {"gt": arc.tz.utcnow()},
            },
            fields=["token_hash"],
            limit=None,
        )
        for s in sessions:
            await self.invalidate_session_cache(s["token_hash"])
        keys = await arc.relay.list(
            "_access_keys",
            filters={"user": user_id, "revoked_at": {"is_null": True}},
            fields=["key_prefix"],
            limit=None,
        )
        for k in keys:
            await self.invalidate_access_key_cache(k["key_prefix"])

    async def revoke_user_sessions(self, user_id: Any, *, new_transaction: bool = False) -> int:
        """Ends EVERY session of `user_id` that has not been revoked yet, in one statement, and
        clears each live one from the session cache. Returns how many live (not yet expired)
        sessions that was.

        Used wherever a password changes, so that whoever knew the old password is signed out.
        It is one UPDATE rather than a list-then-save loop on purpose: `relay.list()` returns 20
        rows unless told otherwise, and a loop over that page left a user's older sessions signed
        in after the password reset that was supposed to end them. Expired sessions are marked
        revoked too (they are dead anyway); they just are not counted or evicted from the cache.
        `updated_by` is arc.relay.actor() — whoever is acting — which the audit trail shows.

        `new_transaction=True` ends them at once, even if the API call then answers with an error."""
        now = arc.tz.utcnow()
        rows = await arc.relay.sql(
            'UPDATE "_sessions" SET revoked_at = $1, updated_by = $2 '
            'WHERE "user" = $3 AND revoked_at IS NULL RETURNING token_hash, expires_at',
            now,
            arc.relay.actor(),
            user_id,
            new_transaction=new_transaction,
        )
        live = [row for row in rows if row["expires_at"] > now]
        for row in live:
            await self.invalidate_session_cache(row["token_hash"])
        return len(live)

    async def revoke_all_sessions(self) -> int:
        """Ends EVERY session of EVERY user that has not been revoked yet, with one UPDATE, and
        clears each live one from the session cache. Returns how many live (not yet expired) sessions
        that was. The admin "sign everyone out" action; it used to fetch every session and save them
        one at a time.

        The UPDATE and the cache clearing share one transaction: either all of it is done or nothing, so
        the same call can simply be repeated."""
        now = arc.tz.utcnow()
        async with arc.pgdb.acquire() as conn, conn.transaction():
            rows = await conn.fetch(
                'UPDATE "_sessions" SET revoked_at = $1, updated_by = $2 '
                "WHERE revoked_at IS NULL RETURNING token_hash, expires_at",
                now,
                arc.relay.actor(),
            )
            live = [row["token_hash"] for row in rows if row["expires_at"] > now]
            for start in range(0, len(live), _SESSION_CACHE_CLEAR_CHUNK):
                await asyncio.gather(
                    *(self.invalidate_session_cache(h) for h in live[start : start + _SESSION_CACHE_CLEAR_CHUNK])
                )
        return len(live)

    # ------------------------------------------------------------------ #
    # Read-modify-write races on the auth tables. Each of these is ONE statement, so two
    # requests arriving together cannot both see the old state.
    # ------------------------------------------------------------------ #
    async def record_failed_login(self, user_id: Any) -> int:
        """Counts one wrong password against `user_id` and locks the account when the count
        reaches the lockout threshold. Returns the new count.

        The increment happens inside the database. It used to be "read the count, add one, save
        it", so a burst of parallel guesses all read the same number and counted as one failure:
        N simultaneous requests bought N guesses for the price of one strike.

        Saved on its own (new_transaction): the sign-in it counts is about to be answered with an error,
        which undoes everything else the API call wrote."""
        rows = await arc.relay.sql(
            'UPDATE "_users" SET '
            "failed_login_count = COALESCE(failed_login_count, 0) + 1, "
            "locked_until = CASE WHEN COALESCE(failed_login_count, 0) + 1 >= $2 "
            "THEN $3 ELSE locked_until END "
            "WHERE id = $1 RETURNING failed_login_count",
            user_id,
            self.lockout_threshold(),
            arc.tz.add(seconds=self.lockout_seconds()),
            new_transaction=True,
        )
        return int(rows[0]["failed_login_count"]) if rows else 0

    # ------------------------------------------------------------------ #
    # Sign-in attempts per typed name (_login_failures). The account lock above stays the
    # account's own (shown and cleared in the console); this second counter exists so the
    # sign-in page can say "2 of 3 attempts left" without telling anyone which names have
    # accounts. It is kept for WHATEVER email or username is typed, real or not, by the same
    # code path, so a made-up name counts down and locks exactly as a real one does. The row is
    # keyed by a hash of the name (no made-up addresses stored in clear, fixed-size key), and
    # an email and a username are separate names even when they are the same account's:
    # sharing one counter would show that they belong together.
    # ------------------------------------------------------------------ #
    @staticmethod
    def login_failure_key(*, email: str | None = None, username: str | None = None) -> str:
        """The counter key for a typed name, normalized the way the login lookup is (strip,
        lowercase). Email and username are kept apart by a prefix."""
        kind, value = ("e", email) if email else ("u", username or "")
        return hashlib.sha256(f"{kind}:{value.strip().lower()}".encode()).hexdigest()

    async def login_failure_lock(self, key: str) -> datetime | None:
        """When the name's lock ends, if it is locked right now; None otherwise."""
        rows = await arc.relay.sql('SELECT locked_until FROM "_login_failures" WHERE name_hash = $1', key)
        locked_until = rows[0]["locked_until"] if rows else None
        return locked_until if locked_until is not None and locked_until > arc.tz.utcnow() else None

    async def record_login_failure(self, key: str) -> dict:
        """Counts one failed sign-in against a name, locking it once the count reaches the
        lockout threshold (the same authn_lockout_threshold / authn_lockout_minutes as the
        account lock). A lock that has run out starts the count again from one. One statement,
        saved on its own, both for the same reasons as record_failed_login. Returns what the sign-in page shows:
        attempts_remaining, max_attempts, retry_after (seconds; 0 when not locked)."""
        threshold = self.lockout_threshold()
        now = arc.tz.utcnow()
        lock_ends = arc.tz.add(seconds=self.lockout_seconds())
        restart = '"_login_failures".locked_until IS NOT NULL AND "_login_failures".locked_until <= $4'
        new_count = f'(CASE WHEN {restart} THEN 1 ELSE "_login_failures".failed_count + 1 END)'
        rows = await arc.relay.sql(
            'INSERT INTO "_login_failures" (name_hash, failed_count, locked_until, last_failed_at) '
            "VALUES ($1, 1, CASE WHEN 1 >= $2 THEN $3::timestamptz END, $4) "
            "ON CONFLICT (name_hash) DO UPDATE SET "
            f"failed_count = {new_count}, "
            f"locked_until = CASE WHEN {new_count} >= $2 THEN $3::timestamptz ELSE NULL END, "
            "last_failed_at = $4 "
            "RETURNING failed_count, locked_until",
            key,
            threshold,
            lock_ends,
            now,
            new_transaction=True,
        )
        row = rows[0] if rows else None
        return self._attempts_state(int(row["failed_count"]) if row else threshold, row["locked_until"] if row else lock_ends)

    def lock_state(self, locked_until: datetime) -> dict:
        """The same shape as record_login_failure's, for a name already locked."""
        return self._attempts_state(self.lockout_threshold(), locked_until)

    def _attempts_state(self, failed_count: int, locked_until: datetime | None) -> dict:
        threshold = self.lockout_threshold()
        retry_after = 0
        if locked_until is not None:
            retry_after = max(0, int((locked_until - arc.tz.utcnow()).total_seconds() + 0.999))
        return {
            "max_attempts": threshold,
            "attempts_remaining": 0 if retry_after else max(threshold - failed_count, 0),
            "retry_after": retry_after,
            "lockout_seconds": self.lockout_seconds(),
        }

    async def clear_login_failures(self, user: dict, *, new_transaction: bool = False) -> None:
        """Forgets the failed attempts against both of a user's names (email and username). Called
        where the account's own lock is cleared on purpose: a successful sign-in, a password
        reset, an administrator unlocking the account."""
        keys = [self.login_failure_key(email=user["email"])] if user.get("email") else []
        if user.get("username"):
            keys.append(self.login_failure_key(username=user["username"]))
        if keys:
            await arc.relay.sql(
                'DELETE FROM "_login_failures" WHERE name_hash = ANY($1::text[]) RETURNING id',
                keys,
                new_transaction=new_transaction,
            )

    async def consume_one_time_token(self, table: str, token_hash: str) -> dict | None:
        """Marks a single-use token used and returns its row (`id`, `user`), or None if there is
        no such token, it was already used, or it has expired - decided by the same statement that
        marks it, so of two requests presenting one token exactly one gets the row.

        `table` is `_password_resets` or `_impersonation_tickets`. The old shape was "read the
        row, check `used_at`, do the work, save `used_at`": two requests in the gap both passed the
        check, so a reset link or a browse-as link could be used twice.

        Spent for good (new_transaction), even if the rest of the API call fails."""
        if table not in _ONE_TIME_TOKEN_TABLES:
            raise ValueError(f"{table!r} is not a single-use token table")
        rows = await arc.relay.sql(
            f'UPDATE "{table}" SET used_at = $1 '
            "WHERE token_hash = $2 AND used_at IS NULL AND expires_at > $1 "
            'RETURNING id, "user"',
            arc.tz.utcnow(),
            token_hash,
            new_transaction=True,
        )
        return rows[0] if rows else None

    # ------------------------------------------------------------------ #
    # Signing-key MFA — one shared table (_mfa_challenges) for both an
    # ordinary login's second step and first-time/post-rotation
    # enrollment; which of those a challenge resolves to is read off
    # _users.signing_public_key at verify time (auth_api.verify_mfa), not
    # stored on the challenge row itself.
    # ------------------------------------------------------------------ #
    async def mfa_required_for(self, user: dict) -> bool:
        """Effective MFA requirement for `user` (a full `_users` row, the
        same shape `_authenticate_credentials`/verify_mfa already have on
        hand): the role's own `enable_mfa` OR the user's own — either one
        turns it on, by design there is no per-user exemption from a
        role's mandate."""
        if user.get("enable_mfa"):
            return True
        role_names = user.get("has_roles") or []
        if not role_names:
            return False
        # limit=None: a user with more roles than relay.list()'s default
        # page (20) must still have every one of them checked - the same
        # "only a role that is still live can matter" reasoning
        # invalidate_user_cache's own limit=None already documents.
        roles = await arc.relay.list(
            "_roles", filters={"name": {"in": role_names}}, fields=["enable_mfa"], limit=None
        )
        return any(r["enable_mfa"] for r in roles)

    async def issue_mfa_challenge(self, user_id: Any, session_type: str) -> str:
        """Creates the one-shot nonce a signing-key login (or
        enrollment) must sign, tied to `user_id`, remembering
        `session_type` so the session verify_mfa() eventually mints
        matches what /login actually asked for (same reasoning /refresh
        already carries session_type forward on rotation). Returns the
        raw nonce - plaintext, not a secret (the browser must read it to
        sign it); its one-shot consumption below, not its secrecy, is
        what actually stops replay."""
        nonce = secrets.token_urlsafe(32)
        await arc.relay.save(
            "_mfa_challenges",
            {
                "user": user_id,
                "nonce": nonce,
                "session_type": session_type,
                "expires_at": arc.tz.add(seconds=self.mfa_challenge_ttl_seconds()),
            },
        )
        return nonce

    async def consume_mfa_challenge(self, nonce: str) -> dict | None:
        """Marks an MFA challenge used and returns its row (`id`,
        `user`, `session_type`), or None if there is no such challenge,
        it was already used, or it has expired - decided by the same
        statement that marks it, so of two requests presenting one
        challenge exactly one gets it through. Consumed exactly once
        regardless of whether the signature later presented against it
        verifies: a failed attempt is a login failure, same one-shot-per-
        attempt posture as a wrong password, and the caller goes back to
        /login for a fresh challenge rather than retrying this one.

        Not consume_one_time_token(): that helper's SQL names the
        `token_hash` column literally, and this table's equivalent
        column is `nonce` (stored plain, never hashed - see
        issue_mfa_challenge's own docstring for why); it also needs
        `session_type` back, which the generic helper doesn't return."""
        rows = await arc.relay.sql(
            'UPDATE "_mfa_challenges" SET used_at = $1 '
            "WHERE nonce = $2 AND used_at IS NULL AND expires_at > $1 "
            'RETURNING id, "user", session_type',
            arc.tz.utcnow(),
            nonce,
            new_transaction=True,  # used up even though a wrong signature is answered with an error
        )
        return rows[0] if rows else None

    # ------------------------------------------------------------------ #
    # last_used_at — throttled (see ACCESS_KEY_TOUCH_THROTTLE_SECONDS) and,
    # when it does write, a raw lightweight UPDATE (arc.relay.sql, not
    # arc.relay.save) so it skips Relay's hook/transaction machinery. Still
    # goes through the DB-level arc_audit_authn trigger either way — that's
    # attached to the table itself, not to any particular Python call path.
    # ------------------------------------------------------------------ #
    async def _should_touch_last_used(self, access_key_id: str) -> bool:
        return await self._should_touch(
            f"access_key_touch:{access_key_id}", ACCESS_KEY_TOUCH_THROTTLE_SECONDS
        )

    async def _should_touch(self, throttle_key: str, seconds: int) -> bool:
        """True at most once per `seconds` for `throttle_key`: across processes with redix, per process without.
        This process's own last answer is checked first, so most requests decide in memory, without redix."""
        now = time.monotonic()
        # The longest interval: an entry is kept as long as any check may still need it.
        self._touch_pruner.prune(
            self._touch_local, lambda t: now - t >= ACCESS_KEY_TOUCH_THROTTLE_SECONDS, now
        )
        if now - self._touch_local.get(throttle_key, float("-inf")) < seconds:
            return False
        self._touch_local[throttle_key] = now
        if self._redix is None:
            return True
        try:
            if await self._redix.get(throttle_key):
                return False
            await self._redix.set(throttle_key, "1", ex=seconds)
            return True
        except Exception as exc:
            # A bookkeeping write is the last thing worth failing a
            # request over — skip the touch entirely this round.
            _logger.warning("%s throttle check failed (%s) — skipping touch", throttle_key.split(":")[0], exc)
            return False

    async def _touch_last_used(self, access_key_id: str) -> None:
        # Fire-and-forget from resolve_identity's perspective — a write
        # failure here must never break authentication itself.
        try:
            await arc.relay.sql(
                'UPDATE "_access_keys" SET last_used_at = $1 WHERE id = $2', arc.tz.utcnow(), access_key_id
            )
        except Exception as exc:
            arc.relay.log(
                f"authn: failed to update access key last_used_at: {exc}", level="warning"
            )

    # last_seen_at of a session: the same throttled, raw, fire-and-forget write, for the Admin's "Last seen" and
    # "online now". _sessions has no audit trigger, so it adds no history rows either.
    async def _touch_session(self, token_hash: str) -> None:
        if not await self._should_touch(f"session_touch:{token_hash}", SESSION_TOUCH_THROTTLE_SECONDS):
            return
        self._spawn(self._write_session_seen(token_hash))

    async def _write_session_seen(self, token_hash: str) -> None:
        try:
            await arc.relay.sql(
                'UPDATE "_sessions" SET last_seen_at = $1 WHERE token_hash = $2 AND revoked_at IS NULL',
                arc.tz.utcnow(),
                token_hash,
            )
        except Exception as exc:
            arc.relay.log(f"authn: failed to update session last_seen_at: {exc}", level="warning")

    # ------------------------------------------------------------------ #
    # Identity resolution — the contract gateway's identity_middleware
    # calls (docs/arc.MD §3.3): async def resolve_identity(scope) -> Any | None.
    # Returns None (never raises) on any failure to authenticate — that's
    # the documented contract, identity_middleware doesn't wrap this call.
    # ------------------------------------------------------------------ #
    async def health(self) -> dict:
        """The standard report (admin/_health.py describes it): the figures the Health page shows for sign-in,
        counted in one query. Active users are those with status Active; sessions and access keys count only
        what still works (not revoked, not expired)."""
        now = arc.tz.utcnow()
        try:
            rows = await arc.relay.sql(
                "SELECT "
                '(SELECT count(*) FROM "_users" WHERE status = $1) AS users, '
                '(SELECT count(*) FROM "_roles") AS roles, '
                '(SELECT count(*) FROM "_sessions" WHERE revoked_at IS NULL AND expires_at > $2) AS sessions, '
                '(SELECT count(*) FROM "_access_keys" WHERE revoked_at IS NULL '
                "AND (expires_at IS NULL OR expires_at > $2)) AS access_keys",
                "Active",
                now,
            )
            row = rows[0]
        except Exception as exc:  # noqa: BLE001 - a database that does not answer is the finding, shown on the page
            return {
                "ok": False,
                "error": str(exc),
                "checks": [{"label": "Accounts database", "status": "down", "detail": str(exc)}],
            }
        row = row or {}
        return {
            "ok": True,
            "checks": [{"label": "Accounts database", "status": "ok", "detail": "Answers"}],
            "metrics": [
                {"label": "Active users", "value": int(row.get("users") or 0), "hint": "Users whose status is Active"},
                {"label": "Roles", "value": int(row.get("roles") or 0)},
                {"label": "Active sessions", "value": int(row.get("sessions") or 0), "hint": "Signed in now: not signed out, not expired"},
                {"label": "Access keys", "value": int(row.get("access_keys") or 0), "hint": "Not revoked, not expired"},
            ],
        }

    async def resolve_identity(self, scope: dict) -> Identity | None:
        # API keys stay on their own header (arc-api-key) — a deliberately
        # different, non-cookie transport for programmatic/non-browser
        # callers, untouched by the session's cookie-vs-header cutover
        # below. Sessions now live ONLY in the arc_session cookie — no
        # Authorization: Bearer fallback for sessions at all, full cutover
        # (a token that never touches page JS/localStorage is the entire
        # point; keeping a header-based escape hatch would defeat it).
        api_key_header = _get_header(scope, b"arc-api-key")
        if api_key_header is not None:
            return await self._resolve_api_key(api_key_header, scope)
        session_cookie = _get_cookie(scope, "arc_session")
        if session_cookie is not None:
            return await self._resolve_session(session_cookie, scope)
        return None

    def _authorize(self, allowed_ips: list[str] | None, scope: dict) -> bool:
        if not allowed_ips:
            return True
        client_ip = scope.get("state", {}).get("arc_client_ip")
        return _ip_allowed(client_ip, allowed_ips)

    async def _resolve_session(self, token: str, scope: dict) -> Identity | None:
        token = token.strip()
        if not _SESSION_TOKEN_RE.fullmatch(token):
            return None
        token_hash = arc.hash(token)

        cached = await self._cache_get_session(token_hash)
        if cached is not None:
            if cached["status"] != "Active" or not self._authorize(
                cached.get("allowed_ips"), scope
            ):
                return None
            await self._touch_session(token_hash)
            return Identity(
                user_id=cached["user_id"],
                username=cached["username"],
                email=cached["email"],
                full_name=cached.get("full_name"),
                roles=cached["roles"],
                auth_method="session",
            )

        session = await arc.relay.get(
            "_sessions", {"token_hash": token_hash}, ["revoked_at", "expires_at", "user"]
        )
        if (
            session is None
            or session["revoked_at"] is not None
            or session["expires_at"] <= arc.tz.utcnow()
        ):
            return None

        user = await arc.relay.get(
            "_users", session["user"], _IDENTITY_USER_FIELDS
        )
        if user is None:
            return None

        roles = list(user.get("has_roles") or [])
        if SUPERUSER_ROLE_NAME in roles:
            # Injected into the resolved (and cached) roles list so relay's
            # RBAC check (the "*" in caller_roles branch, _wire_gateway_route)
            # treats this identity as satisfying any role requirement.
            # Session-only, deliberately — _resolve_api_key never does this,
            # see SUPERUSER_ROLE_NAME's docstring above.
            roles = [*roles, "*"]
        user_id = str(user["id"])
        ttl_remaining = int((session["expires_at"] - arc.tz.utcnow()).total_seconds())
        await self._cache_set_session(
            token_hash,
            user_id=user_id,
            username=user["username"],
            email=user["email"],
            full_name=user["full_name"],
            roles=roles,
            status=user["status"],
            allowed_ips=user.get("allowed_ips"),
            ttl_seconds=ttl_remaining,
        )

        if user["status"] != "Active" or not self._authorize(user.get("allowed_ips"), scope):
            return None
        await self._touch_session(token_hash)
        return Identity(
            user_id=user_id,
            username=user["username"],
            email=user["email"],
            full_name=user["full_name"],
            roles=roles,
            auth_method="session",
        )

    async def _resolve_api_key(self, api_key_header: bytes, scope: dict) -> Identity | None:
        raw = api_key_header.decode("latin-1").strip()
        if not _ACCESS_KEY_RE.fullmatch(raw):
            return None
        prefix = raw[:KEY_PREFIX_LEN]

        cached = await self._cache_get_access_key(prefix)
        if cached is not None:
            if not arc.verify_hash(raw, cached["key_hash"]):
                # Prefix matched a cache entry but the secret doesn't — a
                # definitively invalid key, no need to fall through to the DB.
                return None
            if await self._should_touch_last_used(cached["id"]):
                self._spawn(self._touch_last_used(cached["id"]))
            if cached["status"] != "Active" or not self._authorize(
                cached.get("allowed_ips"), scope
            ):
                return None
            return Identity(
                user_id=cached["user_id"],
                username=cached["username"],
                email=cached["email"],
                full_name=cached.get("full_name"),
                roles=cached["roles"],
                auth_method="api_key",
            )

        access_key = await arc.relay.get(
            "_access_keys",
            {"key_prefix": prefix},
            ["id", "revoked_at", "expires_at", "key_hash", "user", "scopes", "allowed_ips"],
        )
        if access_key is None or access_key["revoked_at"] is not None:
            return None
        if access_key["expires_at"] is not None and access_key["expires_at"] <= arc.tz.utcnow():
            return None
        if not arc.verify_hash(raw, access_key["key_hash"]):
            return None

        user = await arc.relay.get(
            "_users", access_key["user"], _IDENTITY_USER_FIELDS
        )
        if user is None:
            return None

        # Live intersection, not the scopes stored at key-creation time — a
        # role revoked from the user since shouldn't still be grantable via
        # an old key's stored scopes.
        roles = [r for r in (access_key.get("scopes") or []) if r in (user.get("has_roles") or [])]
        access_key_id = str(access_key["id"])
        # A key with its own list is held to that list alone: it may name addresses the owner's list does not (a
        # server's address, for an owner who only signs in from the office). A key without one keeps the owner's.
        allowed_ips = access_key.get("allowed_ips") or user.get("allowed_ips")

        await self._cache_set_access_key(
            prefix,
            access_key_id=access_key_id,
            key_hash=access_key["key_hash"],
            user_id=str(user["id"]),
            username=user["username"],
            email=user["email"],
            full_name=user["full_name"],
            roles=roles,
            status=user["status"],
            allowed_ips=allowed_ips,
            expires_at=access_key["expires_at"],
        )

        if await self._should_touch_last_used(access_key_id):
            self._spawn(self._touch_last_used(access_key_id))

        if user["status"] != "Active" or not self._authorize(allowed_ips, scope):
            return None
        return Identity(
            user_id=str(user["id"]),
            username=user["username"],
            email=user["email"],
            full_name=user["full_name"],
            roles=roles,
            auth_method="api_key",
        )


def _ensure_csrf_secret(kernel: Any) -> None:
    """Generates authn_csrf_secret ONCE, here at boot — same shape and
    same reasoning as filer's own _ensure_signing_secret (filer/
    filer/__init__.py): a lazy check-then-generate-then-save on the
    request path would race across every worker PROCESS on a fresh
    install, each missing, generating a DIFFERENT secret, and each
    overwriting the last — every csrf_token an earlier-writing worker
    already minted would stop verifying, indistinguishable from a
    genuine forgery. flock()'d on a dedicated lock file for the same
    cross-process-at-once-boot reason filer's copy is."""
    if kernel.settings.get(CSRF_SECRET_KEY, reveal=True):
        return

    import fcntl

    lock_path = kernel.settings.arc_dir / "authn_csrf_secret.lock"
    with open(lock_path, "a+") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        try:
            if not kernel.settings.get(CSRF_SECRET_KEY, reveal=True):
                kernel.settings.set(CSRF_SECRET_KEY, secrets.token_urlsafe(32), secret=True)
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


def register(kernel: Any) -> None:
    from authn import _branding

    kernel.settings.declare(
        _branding.CONSOLE_NAME_KEY,
        type=str,
        default=_branding.DEFAULT_CONSOLE_NAME,
        doc="The console's name: the title of the sign-in page, the name of the installed app, and the top of the "
        "admin sidebar — for example your company's name. One line, up to 60 characters. Takes effect the next "
        "time the page loads.",
    )
    kernel.settings.declare(
        _branding.LOGO_KEY,
        type=str,
        default="",
        doc="The logo shown on the sign-in page and in the admin sidebar, in place of ARC's own. Give a path on this "
        "site (for example the address of a public file uploaded in Filer, `/files/pub_...`) or a full `https://` "
        "address; an address on another site must also be allowed by the page's Content-Security-Policy. Empty "
        "keeps ARC's logo. A square picture, or an SVG, looks best.",
    )
    kernel.settings.declare(
        SESSION_RETENTION_DAYS_KEY,
        type=int,
        default=30,
        doc="How many days ARC keeps a login session after it ended (signed out, or ran out) before deleting it "
        "in the nightly clean-up. A session that is still valid is never deleted. 0 keeps them all.",
    )
    kernel.settings.declare(
        TOKEN_RETENTION_DAYS_KEY,
        type=int,
        default=7,
        doc="How many days ARC keeps a password-reset or impersonation link after it was used or ran out before "
        "deleting it in the nightly clean-up. A link that is still valid is never deleted. 0 keeps them all.",
    )
    # Typed declare (§1 P0) — get() below returns a real int, defaulted,
    # and a hand-edited non-numeric value fails at arc.boot() rather than
    # wherever the first login/reset/impersonation call happens to land.
    kernel.settings.declare(
        SESSION_TTL_HOURS_KEY,
        type=int,
        default=DEFAULT_SESSION_TTL_HOURS,
        doc="How many hours a normal login lasts before the user has to log in again.",
    )
    kernel.settings.declare(
        EXTENDED_SESSION_TTL_DAYS_KEY,
        type=int,
        default=DEFAULT_EXTENDED_SESSION_TTL_DAYS,
        doc="How many days a 'keep me signed in' (extended) login lasts before the user has to log in again.",
    )
    kernel.settings.declare(
        LOCKOUT_THRESHOLD_KEY,
        type=int,
        default=DEFAULT_LOCKOUT_THRESHOLD,
        doc="How many wrong passwords in a row lock an account. The lock lasts for `authn_lockout_minutes`.",
    )
    kernel.settings.declare(
        LOCKOUT_MINUTES_KEY,
        type=int,
        default=DEFAULT_LOCKOUT_MINUTES,
        doc="How many minutes an account stays locked after too many wrong passwords.",
    )
    kernel.settings.declare(
        MIN_PASSWORD_SCORE_KEY,
        type=int,
        default=DEFAULT_MIN_PASSWORD_SCORE,
        doc="How strong a new password must be, from 0 (very weak) to 4 (very strong), as scored by the zxcvbn "
        "password checker. A weaker password is refused.",
    )
    kernel.settings.declare(
        RESET_TOKEN_TTL_MINUTES_KEY,
        type=int,
        default=DEFAULT_RESET_TOKEN_TTL_MINUTES,
        doc="How many minutes a password-reset link works after it is sent.",
    )
    kernel.settings.declare(
        IMPERSONATION_TICKET_TTL_SECONDS_KEY,
        type=int,
        default=DEFAULT_IMPERSONATION_TICKET_TTL_SECONDS,
        doc="How many seconds the one-time ticket for 'browse as another user' stays valid after an administrator "
        "creates it. After that it is refused.",
    )
    kernel.settings.declare(
        MFA_CHALLENGE_TTL_SECONDS_KEY,
        type=int,
        default=DEFAULT_MFA_CHALLENGE_TTL_SECONDS,
        doc="How many seconds a signing-key MFA challenge stays valid after /login issues it. The browser must "
        "sign and submit it within this window; after that the caller must call /login again for a fresh one.",
    )
    kernel.settings.declare(
        HASHING_KEY,
        type=str,
        default=DEFAULT_HASHING_JSON,
        doc="How passwords are scrambled (hashed) before they are stored, as one JSON object. A key you leave out "
        "keeps its default: `{\"memory_mb\": 64, \"time_cost\": 3, \"parallelism\": 1, \"max_concurrent\": 2, "
        "\"max_waiting\": 16}`. `memory_mb` (19-4096) is the memory one hash uses. `time_cost` is how many "
        "passes it makes. `parallelism` is how many threads one hash uses. `max_concurrent` is how many hashes "
        "one web worker runs at the same time. `max_waiting` is how many more may wait for a turn; any beyond "
        "that get a 503 'try again' answer. A server short of memory can use `{\"memory_mb\": 19, \"time_cost\": "
        "2, \"parallelism\": 1}`. Read when ARC starts. Existing passwords keep working and are saved again with "
        "the new numbers the next time their owner logs in.",
        applies="restart",
        check=parse_config,
    )
    kernel.settings.declare(
        THROTTLE_KEY,
        type=str,
        default=DEFAULT_THROTTLE_JSON,
        doc="What one network address pays for FAILED logins, as one JSON object. A key you leave out keeps its "
        "default: `{\"max_failures\": 60, \"window_seconds\": 60, \"failure_delay_ms\": 250}`. After `max_failures` "
        "failed logins from one address within `window_seconds`, further attempts from it get a 429 'too many "
        "requests' answer until the time is up (0 turns this off). Successful logins are not counted, so an "
        "office sharing one address is not affected. `failure_delay_ms` is a short pause before ANY failed "
        "login is answered, whether the account exists or not (0 turns it off). Addresses in "
        "`gateway_rate_limit_exempt` are not limited. Read when ARC starts.",
        applies="restart",
        check=parse_throttle_config,
    )
    kernel.settings.declare(
        PUBLIC_URL_KEY,
        type=str,
        doc="The web address people use to reach this ARC, for example `https://erp.example.com`. ARC puts it in "
        "the links it emails, such as password-reset links, and in 'browse as' links. Leave it empty only if "
        "you use neither.",
    )
    kernel.settings.declare(
        CSRF_SECRET_KEY, secret=True,
        type=str,
        doc="A private key ARC uses to protect signed-in browsers from cross-site request forgery (another website "
        "tricking your browser into sending a request). ARC creates it by itself the first time it starts, so "
        "you normally never set it."
    )
    _ensure_csrf_secret(kernel)

    pgdb = kernel.get("pgdb")
    pgdb.register_model(Path(__file__).parent.parent / "schemas")

    redix = kernel.get("redix") if kernel.has("redix") else None
    if redix is None:
        kernel.advise(
            "authn: redix not installed — brute-force rate limiting falls back to a "
            "per-process, in-memory counter (not distributed across workers, reset on "
            "restart). Because the counter is PER WORKER, the effective ceiling is "
            "your configured limit multiplied by the worker count: login's own "
            "10-per-60s budget becomes up to 80-per-60s across 8 gateway workers. "
            "Account lockout (failed_login_count/locked_until) is DB-backed and "
            "unaffected, so targeted guessing against one account stays bounded — it "
            "is volume-based limiting that degrades here. Install redix for real "
            "distributed rate limiting."
        )

    try:
        hashing_config = parse_config(kernel.settings.get(HASHING_KEY))
    except ValueError as exc:
        raise SettingsError(str(exc)) from exc
    if hashing_config.weaker_than_owasp_minimum:
        kernel.advise(
            f"authn: {HASHING_KEY} sets memory_mb={hashing_config.memory_mb} with "
            f"time_cost={hashing_config.time_cost}; OWASP's smallest Argon2id profile pays for "
            f"19 MiB with time_cost 2 (or uses 46 MiB with time_cost 1). Passwords hashed with "
            f"fewer passes over less memory are cheaper to crack offline."
        )
    try:
        throttle_config = parse_throttle_config(kernel.settings.get(THROTTLE_KEY))
    except ValueError as exc:
        raise SettingsError(str(exc)) from exc
    provider = AuthnProvider(
        kernel, redix=redix, hashing=PasswordHashing(hashing_config), throttle=throttle_config
    )
    # Export BEFORE registering hooks/api: auth_api.py's own whitelisted
    # functions declare roles=["*"] (a real role), and relay.whitelist()'s
    # boot-time guard hard-requires kernel.has("authn") to already be true
    # for that (§3.3's rule) — a self-reference that only resolves if authn
    # exports itself first, before its own API file gets loaded.
    kernel.export(
        CAPABILITY,
        provider,
        requires=["pgdb", "relay"],
        optional_requires=["redix", "gateway", "mail"],
    )

    relay = kernel.get("relay")
    relay.register_hooks(Path(__file__).parent.parent / "hooks")
    relay.register_api(Path(__file__).parent.parent / "api")
    # nightly clean-up of finished sessions and one-time tokens (authn/retention.py), through the same facade
    # every plugin uses; relay's own maintenance job is registered the same way
    relay.task(queue="default", cron="10 2 * * *")(purge_finished_auth_rows)

    # The one standalone, dependency-free sign-in page (see this file's own module
    # docstring for why it lives here and not in admin/ui): a separate bundle, built
    # by `arc build` the same ui/ convention admin/ui uses, so a fresh checkout that
    # hasn't built it yet just skips the mount rather than failing boot. gateway is
    # optional_requires for authn — this entire block is skipped with no UI (API-only
    # auth, e.g. access keys) when it isn't installed.
    if kernel.has("gateway"):
        gateway = kernel.get("gateway")
        ui_dist = Path(__file__).parent / "ui" / "dist"
        if ui_dist.is_dir():
            gateway.mount_spa(ui_dist, prefix=UI_PREFIX)
            gateway.set_login_redirect(f"/{UI_PREFIX}/")  # trailing slash: inside the page's service-worker scope
        else:
            kernel.advise(
                f"authn: sign-in UI not built — /{UI_PREFIX} will 404 until you run `arc build -p authn` "
                f"(or `cd plugins/authn/authn/ui && npm install && npm run build` directly). The authn API "
                f"endpoints (/login, /login/verify-mfa, ...) are unaffected."
            )
