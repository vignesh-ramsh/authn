/* Thin fetch wrapper over authn's own pre-session endpoints (auth_api.py) — no API client
 * library. Every POST here is roles=["Guest"] and carries no session cookie yet, so none of
 * them need the arc-csrf-token header gateway's csrf_middleware demands of a cookie-carrying
 * request (see that middleware's own docstring for why pre-session endpoints are exempt). */

export class ApiError extends Error {
  readonly status: number;
  readonly code: string | null;
  readonly extra: Record<string, unknown>;

  constructor(message: string, status: number, code: string | null, extra: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

/** The server couldn't be reached at all (offline, DNS, the server down) — not an answer
 *  from it. Kept apart from ApiError so a caller never mistakes "no answer" for "rejected". */
export class NetworkError extends Error {}

async function request<T>(path: string, init: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, { credentials: "same-origin", ...init });
  } catch {
    throw new NetworkError("Can't reach the server. Check your connection and try again.");
  }
  let data: Record<string, unknown> | null = null;
  try {
    data = await res.json();
  } catch {
    // no/invalid JSON body — handled below
  }
  if (!res.ok) {
    const { error, code, ...extra } = data ?? {};
    throw new ApiError(typeof error === "string" ? error : `Request failed (${res.status})`, res.status, typeof code === "string" ? code : null, extra);
  }
  return data as T;
}

function post<T>(path: string, body: Record<string, unknown>): Promise<T> {
  return request<T>(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}

export interface Profile {
  email: string;
  username: string | null;
  full_name: string | null;
  theme: string | null;
}

export interface MfaChallenge {
  mfa_required: true;
  method: "signing_key";
  challenge: string;
  /** True: no signing key on file for this account yet — this login submits one for the first
   *  time. False: a key is already on file; this device must hold it or import a backup. */
  enroll: boolean;
  email: string;
  /** The account's row id (UUIDv7): names the backup file and is written into it. */
  user_id: string;
  /** Seconds the challenge stays valid (authn_mfa_challenge_ttl_seconds). */
  expires_in?: number;
  /** Set here, not by the server: when (Date.now() ms) this page stops treating the challenge
   *  as usable — the server's lifetime counted from when the answer arrived, less a margin for
   *  the trip back. */
  deadline: number;
}

/** The server's own lifetime for a challenge when an older server doesn't say. */
const DEFAULT_CHALLENGE_SECONDS = 60;
/** Taken off the lifetime for the round trips either side, so the page gives up first. */
const CHALLENGE_MARGIN_SECONDS = 2;

/** auth_api.py's _active_sessions_summary — rides along on a max_sessions_reached error. */
export interface ActiveSession {
  id: string;
  session_type: "Fixed" | "Extended";
  ip_address: string | null;
  user_agent: string | null;
  expires_at: string | null;
}

export function isMfaChallenge(result: Profile | MfaChallenge): result is MfaChallenge {
  return (result as MfaChallenge).mfa_required === true;
}

function identifierField(identifier: string): Record<string, string> {
  return identifier.includes("@") ? { email: identifier } : { username: identifier };
}

export async function login(identifier: string, password: string, keepSignedIn: boolean): Promise<Profile | MfaChallenge> {
  const result = await post<Profile | MfaChallenge>("/login", { ...identifierField(identifier), password, session_type: keepSignedIn ? "Extended" : "Fixed" });
  if (isMfaChallenge(result)) {
    const ttl = typeof result.expires_in === "number" && result.expires_in > 0 ? result.expires_in : DEFAULT_CHALLENGE_SECONDS;
    result.expires_in = ttl;
    result.deadline = Date.now() + Math.max(ttl - CHALLENGE_MARGIN_SECONDS, 1) * 1000;
  }
  return result;
}

export function verifyMfa(challenge: string, signature: string, publicKey?: string): Promise<Profile> {
  return post("/login/verify-mfa", { challenge, signature, ...(publicKey ? { public_key: publicKey } : {}) });
}

/** Ends one of the caller's own sessions from a max_sessions_reached error, authenticated by
 *  the same credentials again (there is no session yet). Retry login() once this resolves. */
export function terminateSession(identifier: string, password: string, sessionId: string): Promise<{ ok: true }> {
  return post("/login/terminate-session", { ...identifierField(identifier), password, session_id: sessionId });
}

export function forgotPassword(email: string): Promise<{ ok: true; message: string }> {
  return post("/forgot-password", { email });
}

export function resetPassword(token: string, newPassword: string): Promise<{ ok: true }> {
  return post("/reset-password", { token, new_password: newPassword });
}

/** True only for a definite yes: any failure (no session, network) counts as signed out. */
export async function isSignedIn(): Promise<boolean> {
  try {
    await request("/whoami", { method: "GET" });
    return true;
  } catch {
    return false;
  }
}

export interface Branding {
  companyName: string;
  logoUrl: string | null;
}

/** The console's name and logo (authn's own public GET /branding, branding_api.py). On a
 *  failure (offline) the caller keeps what it already shows. */
export async function branding(): Promise<Branding | null> {
  try {
    const r = await request<{ company_name?: unknown; logo_url?: unknown }>("/branding", { method: "GET" });
    if (typeof r.company_name !== "string" || !r.company_name) return null;
    return { companyName: r.company_name, logoUrl: typeof r.logo_url === "string" && r.logo_url ? r.logo_url : null };
  } catch {
    return null;
  }
}

/** What a failed sign-in reports about the typed name's attempts (auth_api.py's
 *  _reject_credentials). The same for every name, with an account or not. */
export interface AttemptsState {
  maxAttempts: number;
  attemptsRemaining: number;
  /** Seconds until the name may try again; 0 when it isn't locked. */
  retryAfter: number;
  /** How long a lock lasts (authn_lockout_minutes), for the "one more and…" warning. */
  lockoutSeconds: number;
}

export function attemptsState(err: unknown): AttemptsState | null {
  if (!(err instanceof ApiError)) return null;
  const { max_attempts, attempts_remaining, retry_after, lockout_seconds } = err.extra;
  if (typeof max_attempts !== "number" || typeof attempts_remaining !== "number") return null;
  return {
    maxAttempts: max_attempts,
    attemptsRemaining: attempts_remaining,
    retryAfter: typeof retry_after === "number" ? retry_after : 0,
    lockoutSeconds: typeof lockout_seconds === "number" ? lockout_seconds : 0,
  };
}

const GENERIC = "Something went wrong. Please try again.";

function sentence(message: string): string {
  const m = message.trim();
  if (!m) return GENERIC;
  const s = m[0]!.toUpperCase() + m.slice(1);
  return /[.!?]$/.test(s) ? s : `${s}.`;
}

/** errorMessage() plus the id the server logged the request under, so the error can be found. */
export function errorMessage(err: unknown): { message: string; hint?: string } {
  const described = describeError(err);
  const requestId = err instanceof ApiError ? err.extra.request_id : undefined;
  if (typeof requestId !== "string") return described;
  const reference = `Reference: ${requestId}`;
  return { ...described, hint: described.hint ? `${described.hint} ${reference}` : reference };
}

/** What to show a person for an error from any call above: a NetworkError, or an ApiError
 *  translated by its code — the server's own wording otherwise, made into a sentence. */
function describeError(err: unknown): { message: string; hint?: string } {
  if (err instanceof NetworkError) return { message: err.message };
  if (!(err instanceof ApiError)) return { message: GENERIC };
  switch (err.code) {
    case "invalid_credentials":
      // The server answers every failed sign-in the same way on purpose (unknown account, wrong
      // password, locked, inactive), so this can't say which.
      return { message: "Invalid credentials." };
    case "login_locked":
      return { message: "Too many failed attempts." };
    case "too_many_failures":
    case "rate_limited":
      return { message: "Too many attempts. Please wait a few minutes and try again." };
    case "identifier_required":
      return { message: "Enter your email or username." };
    case "invalid_reset_token":
      return { message: "This reset link is invalid or has expired. Request a new one." };
    case "not_implemented":
      return { message: "Password reset by email isn't available. Contact your administrator." };
  }
  if (err.status === 503) return { message: "The server is busy right now. Please try again in a moment." };
  if (err.status >= 500) return { message: GENERIC };
  return { message: sentence(err.message) };
}
