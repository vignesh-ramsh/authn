/* The browser side of signing-key MFA (see authn/authn/__init__.py and auth_api.py's
 * /login/verify-mfa). The private key is generated here, used here, and never leaves
 * here except as the one-time backup file below — only a public key and per-login
 * signatures otherwise ever go to the server.
 *
 * The key this module PERSISTS to IndexedDB is always non-extractable: ongoing
 * sign-in only ever needs crypto.subtle.sign(), which works fine on a non-extractable
 * key, so there is no reason for the long-lived, stored copy to ever be exportable —
 * if it were, injected JS (an XSS bug, a compromised dependency) could read the raw
 * key out at ANY later point, not just once, which is a far worse outcome than "can
 * only be abused while that script happens to be running".
 *
 * A new key exists only inside enrollNewKey, which runs on the person's click: it is
 * generated, written to the backup file (when they asked for one, through a save
 * dialog already open before the key existed), saved here, used to sign, and dropped —
 * all in one go. The extractable copy the backup file needs is never kept anywhere
 * else, and without a backup the key is generated non-extractable from the start.
 * Registering always saves it here: a first-time key is for the device it's made on.
 *
 * Stored as a CryptoKey (not its raw bytes) in IndexedDB, not localStorage — a
 * CryptoKey isn't a string, so it needs the structured-clone algorithm IndexedDB
 * uses, not JSON.
 *
 * Keyed by whatever identifier the person typed in the login form (email or
 * username, lowercased/trimmed) — enough for the realistic case here, a handful of
 * admins per browser profile, not a general multi-account identity store.
 *
 * DB_NAME is unchanged from when this module lived in admin/ui's own bundle
 * (plugins/admin/admin/ui/src/auth/signingKey.ts, now removed) — it's a storage key,
 * not a reference to which plugin currently serves the page, and renaming it would
 * orphan every already-enrolled browser's stored key. */

const DB_NAME = "arc-admin-signing-keys";
const STORE = "keys";

interface StoredKey {
  /** Only the private key is ever persisted — the public half isn't secret, but it
   *  also isn't needed again once a key is on file: signChallenge only ever signs
   *  with the private key, and the public key is sent just once, by enrollNewKey,
   *  which still has it in hand. Storing it here would just be dead weight that
   *  also has to be kept in sync on import. */
  privateKey: CryptoKey;
}

function normalizeKey(identifier: string): string {
  return identifier.trim().toLowerCase();
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      req.result.createObjectStore(STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error as unknown as Error);
  });
}

async function idbGet(key: string): Promise<StoredKey | undefined> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readonly");
    const req = tx.objectStore(STORE).get(key);
    req.onsuccess = () => resolve(req.result as StoredKey | undefined);
    req.onerror = () => reject(req.error as unknown as Error);
  });
}

async function idbDelete(key: string): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error as unknown as Error);
  });
}

async function idbSet(key: string, value: StoredKey): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error as unknown as Error);
  });
}

function b64url(data: ArrayBuffer): string {
  const bytes = new Uint8Array(data);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Feature-detects Ed25519 in this browser's SubtleCrypto — generating a throwaway
 *  key is the only reliable test (algorithm support isn't otherwise introspectable). */
export async function signingKeySupported(): Promise<boolean> {
  if (!window.crypto?.subtle || !window.indexedDB) return false;
  try {
    await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
    return true;
  } catch {
    return false;
  }
}

export async function hasStoredKey(identifier: string): Promise<boolean> {
  return (await idbGet(normalizeKey(identifier))) !== undefined;
}

/* --- Backup file format --- */

const ARCID_FORMAT = "arc-signing-key" as const;
const ARCID_VERSION = 1 as const;

interface ArcIdFile {
  format: typeof ARCID_FORMAT;
  version: typeof ARCID_VERSION;
  /** The account's row id (UUIDv7). Files from before it was added have only the email. */
  user_id?: string;
  email: string;
  created_at: string;
  private_key_jwk: JsonWebKey;
}

/** Named by the account's row id, not its email: a file left in a Downloads folder
 *  shouldn't say whose account it opens. */
export function arcIdFilename(userId: string): string {
  return `${userId.trim().toLowerCase().replace(/[^a-z0-9-]/g, "_")}.arcid`;
}

/** A first-time key, made on the person's click: generates it, hands the backup file's
 *  text to `writeBackup` (if given — and before anything is saved or sent, so a backup
 *  that fails to save stops here), saves the key on this device, and signs the
 *  challenge. Returns only what the server needs; the private key leaves with this
 *  function's locals. */
export async function enrollNewKey(
  email: string,
  userId: string,
  challenge: string,
  writeBackup?: (text: string) => Promise<void>,
): Promise<{ signature: string; publicKey: string }> {
  let pair: CryptoKeyPair;
  let signingKey: CryptoKey;
  if (writeBackup) {
    // Extractable only because the backup file needs the private key's bytes; the copy
    // that is saved and signs is re-imported non-extractable.
    pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
    const file: ArcIdFile = {
      format: ARCID_FORMAT,
      version: ARCID_VERSION,
      user_id: userId,
      email: normalizeKey(email),
      created_at: new Date().toISOString(),
      private_key_jwk: jwk,
    };
    await writeBackup(JSON.stringify(file, null, 2));
    signingKey = await crypto.subtle.importKey("jwk", jwk, "Ed25519", false, ["sign"]);
  } else {
    pair = (await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"])) as CryptoKeyPair;
    signingKey = pair.privateKey;
  }
  const publicKey = b64url(await crypto.subtle.exportKey("raw", pair.publicKey));
  await idbSet(normalizeKey(email), { privateKey: signingKey });
  const signature = await crypto.subtle.sign("Ed25519", signingKey, new TextEncoder().encode(challenge));
  return { signature: b64url(signature), publicKey };
}

/** Removes this identifier's key from this device (a registration the server turned down). */
export async function forgetKey(identifier: string): Promise<void> {
  await idbDelete(normalizeKey(identifier));
}

/** Parses and sanity-checks a `.arcid` file's text against the identifier being
 *  signed in as. Shared by importBackup and signOnceWithBackup so both reject the
 *  same bad input the same way. */
function parseArcId(fileText: string, identifier: string, userId: string): { ok: true; jwk: JsonWebKey } | { ok: false; error: string } {
  let parsed: ArcIdFile;
  try {
    parsed = JSON.parse(fileText);
  } catch {
    return { ok: false, error: "That doesn't look like a valid .arcid file." };
  }
  if (parsed?.format !== ARCID_FORMAT || !parsed.private_key_jwk) {
    return { ok: false, error: "That doesn't look like a valid .arcid file." };
  }
  const theirs = parsed.user_id ? parsed.user_id.trim().toLowerCase() === userId.trim().toLowerCase() : !parsed.email || normalizeKey(parsed.email) === normalizeKey(identifier);
  if (!theirs) return { ok: false, error: "This backup key belongs to a different account." };
  return { ok: true, jwk: parsed.private_key_jwk };
}

/** Reads a `.arcid` file's text and, if it checks out, installs its key as this
 *  identifier's stored key on this device — again, only a non-extractable copy ever
 *  persists; the file itself (wherever the person keeps it) remains the only
 *  exportable copy. Never throws: every way this can go wrong is something to show
 *  the person and let them try another file. */
export async function importBackup(identifier: string, userId: string, fileText: string): Promise<{ ok: true } | { ok: false; error: string }> {
  const parsed = parseArcId(fileText, identifier, userId);
  if (!parsed.ok) return parsed;
  try {
    const privateKey = await crypto.subtle.importKey("jwk", parsed.jwk, "Ed25519", false, ["sign"]);
    await idbSet(normalizeKey(identifier), { privateKey });
    return { ok: true };
  } catch {
    return { ok: false, error: "This file's key could not be read. It may be corrupted." };
  }
}

/** Signs a single login challenge with a backup file's key WITHOUT storing anything
 *  on this device — for a shared or otherwise untrusted machine. The imported key is
 *  non-extractable and lives only in this function's local variables: nothing is
 *  written to IndexedDB, so nothing about this key persists here afterward, and
 *  nothing survives a page reload. Signing in again later needs the file again. */
export async function signOnceWithBackup(identifier: string, userId: string, challenge: string, fileText: string): Promise<{ ok: true; signature: string } | { ok: false; error: string }> {
  const parsed = parseArcId(fileText, identifier, userId);
  if (!parsed.ok) return parsed;
  try {
    const privateKey = await crypto.subtle.importKey("jwk", parsed.jwk, "Ed25519", false, ["sign"]);
    const signature = await crypto.subtle.sign("Ed25519", privateKey, new TextEncoder().encode(challenge));
    return { ok: true, signature: b64url(signature) };
  } catch {
    return { ok: false, error: "This file's key could not be read. It may be corrupted." };
  }
}

/** Signs an ordinary (non-enrollment) login's challenge with the key already on file
 *  for this identifier on this device. Returns null if there isn't one — the caller
 *  can't sign in with signing-key MFA from this browser, full stop; the only way back
 *  is importing a backup file or a Superuser's Rotate. */
export async function signChallenge(identifier: string, challenge: string): Promise<string | null> {
  const stored = await idbGet(normalizeKey(identifier));
  if (!stored) return null;
  const signature = await crypto.subtle.sign("Ed25519", stored.privateKey, new TextEncoder().encode(challenge));
  return b64url(signature);
}
