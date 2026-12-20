/* The sign-in pages: the console's own (admin/ui's former AuthPages.tsx) rebuilt in plain DOM,
 * same layout, wording and behaviour, no framework. Each screen is built once when shown and then
 * updated in place (button labels, errors, disabled states) — never rebuilt while someone is
 * typing, so focus and the on-screen keyboard are left alone.
 *
 * "Hash based serving": the current screen's name is kept in location.hash (#login, #import, ...)
 * so the step is visible in the address bar. The emailed reset link uses a real sub-path
 * (/authn/reset-password?token=...) because it has to work before anything here has run. */

import * as api from "./api.js";
import { ARC_LOGO_SVG, icon, type IconName } from "./icons.js";
import * as sk from "./signingKey.js";
import { applyTheme, rememberBranding, rememberedBranding } from "./theme.js";

applyTheme();

const rootEl = document.getElementById("app");
if (!rootEl) throw new Error("missing #app root");
const root: HTMLElement = rootEl;

const DEFAULT_BRANDING: api.Branding = { companyName: "ARC Console", logoUrl: null };
let brand: api.Branding = rememberedBranding() ?? DEFAULT_BRANDING;
document.title = brand.companyName;

// auth_api.py's limits (authn/__init__.py): checked here too so an obviously bad value is
// answered at once, without a round trip that would also count as a failed attempt.
const MAX_IDENTIFIER_LENGTH = 255;
const MAX_LOGIN_PASSWORD_LENGTH = 1024;
const MAX_PASSWORD_LENGTH = 72;
const EMAIL_SHAPE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/* ------------------------------------------------------------------ DOM helpers */

type Child = Node | string | null | undefined | false;
type Props<K extends keyof HTMLElementTagNameMap> = Partial<HTMLElementTagNameMap[K]> & { attrs?: Record<string, string> };

function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Props<K> = {}, children: Child[] = []): HTMLElementTagNameMap[K] {
  const { attrs, ...rest } = props;
  const el = document.createElement(tag);
  Object.assign(el, rest);
  if (attrs) for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  for (const c of children) if (c) el.append(c);
  return el;
}

function setHash(name: string): void {
  history.replaceState(null, "", `${location.pathname}${location.search}#${name}`);
}

function show(screen: () => Node, hash: string): void {
  root.replaceChildren(screen());
  setHash(hash);
  const first = root.querySelector<HTMLElement>("[data-autofocus]");
  first?.focus();
}

/** The server holds a session now: "/" sends an authenticated visitor on to
 *  gateway_entry_point itself, so this page never needs to know where that is. */
function finish(): void {
  window.location.assign("/");
}

/* ------------------------------------------------------------------ building blocks */

/** The logo and heading of whichever screen is up, kept so a late branding answer can
 *  update them in place. `company` marks a heading that IS the console's name. */
let head: { logo: HTMLElement; title: HTMLElement; company: boolean } | null = null;

function logoNode(): HTMLElement {
  if (brand.logoUrl) {
    const img = h("img", { className: "logo-custom", src: brand.logoUrl, alt: "" });
    img.addEventListener("error", () => img.replaceWith(arcLogo()), { once: true });
    return img;
  }
  return arcLogo();
}

function arcLogo(): HTMLElement {
  const div = h("div", { className: "logo" });
  div.innerHTML = ARC_LOGO_SVG;
  return div;
}

/** The card every sign-in screen sits in: logo, heading, optional subtitle, then the body. */
function frame(title: string | null, subtitle: string | null, children: Child[]): HTMLElement {
  const logo = h("div", {}, [logoNode()]);
  const titleEl = h("h1", { className: "title", textContent: title ?? brand.companyName });
  head = { logo, title: titleEl, company: title === null };
  return h("div", { className: "page" }, [
    h("div", { className: "card" }, [
      h("div", { className: "head" }, [logo, titleEl, subtitle ? h("p", { className: "subtitle", textContent: subtitle }) : null]),
      h("div", { className: "body" }, children),
    ]),
  ]);
}

function applyBranding(next: api.Branding): void {
  const changed = next.companyName !== brand.companyName || next.logoUrl !== brand.logoUrl;
  brand = next;
  rememberBranding(next);
  document.title = next.companyName;
  if (!changed || !head) return;
  head.logo.replaceChildren(logoNode());
  if (head.company) head.title.textContent = next.companyName;
}

type AlertContent = { message: string; hint?: string; node?: Node };

interface Alert {
  el: HTMLElement;
  set(err: AlertContent | string | null): void;
}

function alertBox(kind: "error" | "notice" = "error"): Alert {
  const text = h("div", { className: "alert-text" });
  const el = h("div", { className: `alert${kind === "notice" ? " notice" : ""} hidden`, attrs: { role: kind === "notice" ? "status" : "alert" } }, [icon(kind === "notice" ? "clock" : "alert", 14), text]);
  return {
    el,
    set(err) {
      if (!err) {
        el.classList.add("hidden");
        text.replaceChildren();
        return;
      }
      const e = typeof err === "string" ? { message: err } : err;
      text.replaceChildren(h("span", { textContent: e.message }));
      if (e.hint) text.append(h("span", { className: "alert-hint", textContent: e.hint }));
      if (e.node) text.append(e.node);
      el.classList.remove("hidden");
    },
  };
}

interface Field {
  el: HTMLElement;
  input: HTMLInputElement;
  error(message: string | null): void;
}

function field(label: string, input: HTMLInputElement, trailing?: HTMLElement): Field {
  const err = h("p", { className: "field-error hidden", id: `${input.id}-error` });
  input.classList.add("input");
  if (trailing) input.classList.add("has-trailing");
  const control = trailing ? h("div", { className: "control" }, [input, trailing]) : input;
  const el = h("div", { className: "field" }, [h("label", { className: "field-label", htmlFor: input.id, textContent: label }), control, err]);
  const fieldApi: Field = {
    el,
    input,
    error(message) {
      err.textContent = message ?? "";
      err.classList.toggle("hidden", !message);
      input.classList.toggle("invalid", !!message);
      if (message) input.setAttribute("aria-invalid", "true");
      else input.removeAttribute("aria-invalid");
      if (message) input.setAttribute("aria-describedby", err.id);
      else input.removeAttribute("aria-describedby");
    },
  };
  input.addEventListener("input", () => fieldApi.error(null));
  return fieldApi;
}

function textInput(id: string, props: Props<"input">): HTMLInputElement {
  return h("input", { id, ...props });
}

function passwordInput(id: string, autocomplete: "current-password" | "new-password", placeholder = ""): { input: HTMLInputElement; toggle: HTMLButtonElement } {
  const input = textInput(id, { type: "password", autocomplete, placeholder, attrs: { autocapitalize: "none", spellcheck: "false" } });
  const toggle = h("button", { type: "button", className: "trailing", tabIndex: -1, attrs: { "aria-label": "Show password" } }, [icon("eye", 15)]);
  toggle.addEventListener("click", () => {
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";
    toggle.setAttribute("aria-label", showing ? "Show password" : "Hide password");
    toggle.replaceChildren(icon(showing ? "eye" : "eyeOff", 15));
  });
  return { input, toggle };
}

interface Button {
  el: HTMLButtonElement;
  label(text: string): void;
}

function button(variant: "primary" | "secondary" | "ghost", text: string, opts: { type?: "button" | "submit"; iconName?: IconName; onClick?: () => void } = {}): Button {
  const span = h("span", { textContent: text });
  const el = h("button", { type: opts.type ?? "button", className: `btn btn-${variant}` }, [opts.iconName ? icon(opts.iconName, 14) : null, span]);
  if (opts.onClick) el.addEventListener("click", opts.onClick);
  return { el, label: (t) => (span.textContent = t) };
}

function checkbox(label: string, initial: boolean, onChange: (v: boolean) => void): HTMLButtonElement {
  const box = h("button", { type: "button", className: "checkbox", attrs: { role: "checkbox", "aria-checked": String(initial), "aria-label": label } }, [icon("check", 12, "", 3)]);
  box.addEventListener("click", (e) => {
    e.stopPropagation();
    const next = box.getAttribute("aria-checked") !== "true";
    box.setAttribute("aria-checked", String(next));
    onChange(next);
  });
  return box;
}

function linkButton(text: string, onClick: () => void): HTMLButtonElement {
  const el = h("button", { type: "button", className: "link", textContent: text });
  el.addEventListener("click", onClick);
  return el;
}

function downloadTextFile(filename: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
  const a = h("a", { href: url, download: filename, className: "hidden" });
  document.body.append(a);
  a.click();
  a.remove();
  // octet-stream, not json: iPhone Safari appends ".json" to a JSON download whose
  // extension it doesn't know, and the file stops being a plain .arcid.
  // Not revoked straight away: Safari (on iPhone above all) reads the file only after the
  // click has returned, and a link already revoked by then fails the download.
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/** Just enough to tell a person's own devices apart in the session picker. */
function describeDevice(ua: string | null): string {
  if (!ua) return "Unknown device";
  if (/ipad/i.test(ua)) return "iPad";
  if (/iphone/i.test(ua)) return "iPhone";
  if (/android/i.test(ua)) return "Android device";
  if (/windows/i.test(ua)) return "Windows PC";
  if (/macintosh|mac os/i.test(ua)) return "Mac";
  if (/linux/i.test(ua)) return "Linux PC";
  return "Unknown device";
}

/* ------------------------------------------------------------------ sign in */

/** What the person typed, kept across screens (the session picker and the import screen send
 *  them back to sign in with the same credentials). Never stored anywhere but this variable. */
const creds = { identifier: "", password: "", keepSignedIn: false };

function isSessionLimit(err: unknown): api.ActiveSession[] | null {
  if (err instanceof api.ApiError && err.code === "max_sessions_reached" && Array.isArray(err.extra.sessions)) {
    return err.extra.sessions as api.ActiveSession[];
  }
  return null;
}

/** The error to show once a signing-key step has failed. The one-shot challenge is spent on
 *  the server either way (consumed before the signature is checked), so it always means
 *  "sign in again", never "retry this". */
function keyFailure(err: unknown): { message: string; hint?: string } {
  if (err instanceof api.NetworkError) return { message: err.message };
  if (err instanceof api.ApiError) return { message: "Couldn't verify your Access key. Please sign in again." };
  return { message: err instanceof Error ? err.message : "Something went wrong. Please try again." };
}

function minutesText(seconds: number): string {
  const m = Math.max(1, Math.round(seconds / 60));
  return `${m} minute${m === 1 ? "" : "s"}`;
}

/** "▮▮▯  2 of 3 attempts left", plus a warning once only one is left. */
function attemptsMeter(state: api.AttemptsState): HTMLElement {
  const pips = h("span", { className: "pips", attrs: { "aria-hidden": "true" } });
  for (let i = 0; i < state.maxAttempts; i++) pips.append(h("span", { className: i < state.attemptsRemaining ? "pip on" : "pip" }));
  const left = state.attemptsRemaining;
  const line = h("span", { className: "attempts" }, [pips, `${left} of ${state.maxAttempts} attempt${state.maxAttempts === 1 ? "" : "s"} left`]);
  if (left !== 1 || !state.lockoutSeconds) return line;
  return h("span", { className: "attempts-wrap" }, [
    line,
    h("span", { className: "alert-hint", textContent: `One more failed attempt locks sign-in for ${minutesText(state.lockoutSeconds)}.` }),
  ]);
}

/* ------------------------------------------------------------------ signing you in: the steps */

type Problem = { message: string; hint?: string };

/** A step that failed for a reason worth showing as it is. */
class StepError extends Error {
  constructor(message: string, readonly hint?: string) {
    super(message);
  }
}

function stepProblem(err: unknown): Problem {
  return err instanceof StepError ? { message: err.message, hint: err.hint } : keyFailure(err);
}

/** Every step stays up at least this long, so it can be read; a failed one this long before
 *  the page moves on. Each step itself waits for real work: these only stop a quick one
 *  flashing past. */
const STEP_MIN_MS = 400;
const FAIL_PAUSE_MS = 2000;
const sleep = (ms: number) => new Promise<void>((resolve) => window.setTimeout(resolve, ms));

type StepsKind = "password" | "device" | "enroll" | "backup";

/** For an account whose key is already registered, the steps take at least this long in
 *  all, spread evenly over them: a sign-in this sensitive should read as checked, not
 *  flash past. */
const MIN_TOTAL_MS: Partial<Record<StepsKind, number>> = { device: 3000, backup: 3000 };

function stepLabels(kind: StepsKind): string[] {
  const second = {
    device: "Validating device registration",
    enroll: "Registering this device",
    backup: "Validating Access key",
  } as const;
  return [
    "Credentials accepted",
    ...(kind === "password" ? [] : [second[kind], "Verifying key signature with server"]),
    "Securing your session",
    `Opening ${brand.companyName}`,
  ];
}

interface Steps {
  /** Runs `work` as step i: spinning while it runs, ticked once it's done (and shown long enough
   *  to read). A failure leaves the step spinning for the caller's fail(). */
  run<T>(i: number, work: () => Promise<T>): Promise<T>;
  /** Marks the current step failed, shows why, and waits so it can be read. */
  fail(problem: Problem): Promise<void>;
}

type StepState = "waiting" | "active" | "done" | "failed";
const STEP_ICON: Record<StepState, IconName> = { waiting: "circle", active: "loader", done: "circleCheck", failed: "circleX" };

/** "Signing you in": the steps between a password being accepted and the Entry Point page.
 *  The first `done` steps start ticked (already behind us when this shows). */
function showSteps(who: string, kind: StepsKind, done: number): Steps {
  const labels = stepLabels(kind);
  const status = h("p", { className: "sr-only", attrs: { role: "status", "aria-live": "polite" } });
  const rows = labels.map((label) => {
    const mark = h("span", { className: "step-mark" });
    const text = h("span", { className: "step-label" });
    const detail = h("span", { className: "step-detail hidden" });
    const li = h("li", { className: "step" }, [mark, h("span", { className: "step-text" }, [text, detail])]);
    const set = (state: StepState) => {
      li.dataset.state = state;
      mark.replaceChildren(icon(STEP_ICON[state], 16, state === "active" ? "spin" : ""));
      text.textContent = state === "active" ? `${label}…` : label;
    };
    return { label, set, detail, li };
  });
  rows.forEach((r, i) => r.set(i < done ? "done" : "waiting"));
  const stepMin = Math.max(STEP_MIN_MS, (MIN_TOTAL_MS[kind] ?? 0) / (labels.length - done));
  let current = 0;
  const rowAt = (i: number) => {
    const row = rows[i];
    if (!row) throw new Error(`no sign-in step ${i}`);
    return row;
  };

  show(
    () =>
      frame("Signing you in", who, [
        h("ol", { className: "steps" }, rows.map((r) => r.li)),
        status,
        h("p", { className: "text-muted steps-note", textContent: "Please keep this page open." }),
      ]),
    "signing-in",
  );

  return {
    async run(i, work) {
      current = i;
      const row = rowAt(i);
      row.set("active");
      status.textContent = `${row.label}…`;
      const [out] = await Promise.all([work(), sleep(stepMin)]);
      row.set("done");
      status.textContent = `${row.label}: done.`;
      return out;
    },
    async fail(problem) {
      const row = rowAt(current);
      row.set("failed");
      row.detail.textContent = problem.hint ? `${problem.message} ${problem.hint}` : problem.message;
      row.detail.classList.remove("hidden");
      status.textContent = `${row.label} failed. ${problem.message}`;
      await sleep(FAIL_PAUSE_MS);
    },
  };
}

/** The last two steps, for every route in: check the session really is there (a cookie the
 *  browser refused would otherwise bounce straight back here with no word why), then go on. */
async function completeSignIn(steps: Steps, kind: StepsKind): Promise<void> {
  const last = stepLabels(kind).length - 1;
  try {
    await steps.run(last - 1, async () => {
      if (!(await api.isSignedIn())) {
        throw new StepError("Your session couldn't be confirmed. Please sign in again.", "If this keeps happening, check that this browser allows cookies for this site.");
      }
    });
  } catch (err) {
    const problem = stepProblem(err);
    await steps.fail(problem);
    restartSignIn({ error: problem });
    return;
  }
  await steps.run(last, async () => {});
  finish();
}

/** Signs this login's challenge with the key saved on this device and sends it to the
 *  server, step by step. */
async function signInWithDeviceKey(challenge: api.MfaChallenge): Promise<void> {
  const steps = showSteps(challenge.email, "device", 1);

  let signature: string;
  try {
    signature = await steps.run(1, async () => {
      const signed = await sk.signChallenge(challenge.email, challenge.challenge);
      if (signed === null) throw new StepError("This device has no Access key for this account.");
      return signed;
    });
  } catch (err) {
    await steps.fail(stepProblem(err));
    // Nothing was sent: the challenge is still good, so the backup can be used on it.
    if (err instanceof StepError) show(() => importScreen(challenge), "import");
    else restartSignIn({ error: stepProblem(err) });
    return;
  }

  try {
    await steps.run(2, () => api.verifyMfa(challenge.challenge, signature));
  } catch (err) {
    const sessions = isSessionLimit(err);
    if (sessions) {
      show(() => sessionsScreen(sessions), "sessions");
      return;
    }
    if (err instanceof api.ApiError) {
      // The key saved on this device was turned down: it isn't the one on file for this
      // account (an old enrollment, or an earlier import of the wrong file). Signing again
      // with it can only fail the same way, so ask for the backup instead — on a fresh
      // challenge, since the server spent this one checking the signature.
      await steps.fail({ message: "This device's Access key wasn't accepted for your account." });
      await offerKeyReplacement();
      return;
    }
    await steps.fail(keyFailure(err));
    restartSignIn({ error: keyFailure(err) });
    return;
  }
  await completeSignIn(steps, "device");
}

/** The backup file couldn't be written: nothing was saved or sent, so the person can try again. */
class BackupWriteError extends StepError {}

/** No key on file yet: on the person's click (see backupScreen), makes this device's key,
 *  backs it up to `backup` if they asked for one, saves it here and sends it to the server. */
async function enrollWithNewKey(start: api.MfaChallenge, backup: BackupTarget | null): Promise<void> {
  const email = start.email;
  const steps = showSteps(email, "enroll", 1);

  let challenge = start;
  let signed: { signature: string; publicKey: string };
  try {
    signed = await steps.run(1, async () => {
      // The backup screen waits on the person, and may well outlast the challenge: get a
      // fresh one with the same password before the key is made.
      if (Date.now() >= challenge.deadline) {
        const fresh = await api.login(creds.identifier.trim(), creds.password, creds.keepSignedIn);
        if (!api.isMfaChallenge(fresh) || !fresh.enroll) {
          throw new StepError("An Access key was registered for this account in the meantime.", "Please sign in again.");
        }
        challenge = fresh;
      }
      const writeBackup = backup
        ? async (text: string) => {
            try {
              await backup.write(text);
              await backup.confirm?.();
            } catch {
              throw new BackupWriteError("Couldn't save the Access key file.", "Nothing was registered. Please try again.");
            }
          }
        : undefined;
      return sk.enrollNewKey(email, challenge.user_id, challenge.challenge, writeBackup);
    });
  } catch (err) {
    const sessions = isSessionLimit(err);
    if (sessions) {
      show(() => sessionsScreen(sessions), "sessions");
      return;
    }
    const problem = err instanceof StepError || !(err instanceof api.ApiError) ? stepProblem(err) : api.errorMessage(err);
    await steps.fail(problem);
    // Nothing reached the server and nothing was kept: the same challenge can still be used.
    if (err instanceof BackupWriteError) show(() => backupScreen(challenge, problem), "backup");
    else restartSignIn({ error: problem });
    return;
  }

  try {
    // One retry on "no answer": iPhone Safari holds the page while its download prompt is
    // up, and a request that was in flight then fails without having reached the server.
    // The challenge is unspent, so sending it again is safe.
    await steps.run(2, async () => {
      try {
        return await api.verifyMfa(challenge.challenge, signed.signature, signed.publicKey);
      } catch (err) {
        if (!(err instanceof api.NetworkError)) throw err;
        await new Promise((r) => window.setTimeout(r, 800));
        return api.verifyMfa(challenge.challenge, signed.signature, signed.publicKey);
      }
    });
  } catch (err) {
    // Turned down by the server: this key isn't on file, so it mustn't stay saved here.
    // (Not on a network error — the server may have taken it, and then this copy, with
    // no backup, could be the only one.)
    if (err instanceof api.ApiError) await sk.forgetKey(email).catch(() => {});
    const sessions = isSessionLimit(err);
    if (sessions) {
      show(() => sessionsScreen(sessions), "sessions");
      return;
    }
    await steps.fail(keyFailure(err));
    restartSignIn({ error: keyFailure(err) });
    return;
  }
  await completeSignIn(steps, "enroll");
}

/** Signs in again with the same password for a fresh challenge, and offers the import screen. */
async function offerKeyReplacement(): Promise<void> {
  try {
    const fresh = await api.login(creds.identifier.trim(), creds.password, creds.keepSignedIn);
    if (!api.isMfaChallenge(fresh)) {
      await completeSignIn(showSteps(creds.identifier.trim(), "password", 1), "password");
      return;
    }
    show(() => importScreen(fresh, "rejected"), "import");
  } catch (err) {
    const sessions = isSessionLimit(err);
    if (sessions) {
      show(() => sessionsScreen(sessions), "sessions");
      return;
    }
    restartSignIn({ error: api.errorMessage(err) });
  }
}

/* ------------------------------------------------------------------ sign in: the form */

type LoginOptions = { error?: Problem; notice?: string; autoSubmit?: boolean; focusPassword?: boolean };

/** The sign-in page's own address. With the trailing slash on purpose: the service worker
 *  (/authn/sw.js) can only look after pages under /authn/, and the bare /authn isn't one. */
const SIGN_IN_PATH = "/authn/";

/** Back to the start: /authn/, the identifier already filled in, the password cleared. For an
 *  attempt that can't go on (the challenge ran out, or was spent on a rejected key). */
function restartSignIn(opts: { error?: { message: string; hint?: string }; notice?: string }): void {
  creds.password = "";
  if (location.pathname !== SIGN_IN_PATH) history.replaceState(null, "", SIGN_IN_PATH);
  show(() => loginScreen({ ...opts, focusPassword: creds.identifier.trim() !== "" }), "login");
}

function loginScreen(opts: LoginOptions = {}): HTMLElement {
  const identifier = field(
    "Email or username",
    textInput("identifier", {
      type: "text",
      autocomplete: "username",
      placeholder: "you@example.com",
      value: creds.identifier,
      attrs: { autocapitalize: "none", spellcheck: "false", ...(opts.focusPassword ? {} : { "data-autofocus": "" }) },
    }),
  );
  const pw = passwordInput("password", "current-password", "••••••••••");
  if (opts.focusPassword) pw.input.setAttribute("data-autofocus", "");
  pw.input.value = creds.password;
  const password = field("Password", pw.input, pw.toggle);
  const keep = checkbox("Keep me signed in", creds.keepSignedIn, (v) => (creds.keepSignedIn = v));
  const alert = alertBox();
  const notice = alertBox("notice");
  const submit = button("primary", "Sign in", { type: "submit" });
  const slot = h("div", { className: "btn-slot" }, [submit.el]);

  // Sign in is only offered once both are filled in — the console's own behaviour.
  // A locked name: Sign in stays off, and the alert counts down to when it may try again. Kept per
  // name, as the server keeps it — typing a different name lifts it here too.
  let lock: { name: string; until: number; timer: number } | null = null;
  const lockedName = () => identifier.input.value.trim().toLowerCase();
  const isLocked = () => lock !== null && lock.name === lockedName() && Date.now() < lock.until;

  const endLock = (expired: boolean) => {
    if (!lock) return;
    window.clearInterval(lock.timer);
    lock = null;
    alert.set(null);
    if (expired) notice.set("You can try signing in again.");
    syncReady();
  };

  const startLock = (state: api.AttemptsState) => {
    if (lock) window.clearInterval(lock.timer);
    const until = Date.now() + state.retryAfter * 1000;
    const clock = h("span", { className: "lock-clock" });
    const render = () => {
      const left = (until - Date.now()) / 1000;
      if (left <= 0) return endLock(true);
      clock.textContent = `Try again in ${formatClock(left)}`;
    };
    lock = { name: lockedName(), until, timer: window.setInterval(() => (root.contains(clock) ? render() : lock && window.clearInterval(lock.timer)), 1000) };
    alert.set({ message: "Too many failed attempts.", hint: "Sign-in is paused for a while to protect the account.", node: clock });
    render();
    syncReady();
  };

  const syncReady = () => {
    creds.identifier = identifier.input.value;
    creds.password = password.input.value;
    if (lock && lock.name !== lockedName()) endLock(false);
    submit.el.classList.toggle("hidden", identifier.input.value.trim() === "" || password.input.value === "");
    submit.el.disabled = isLocked();
  };
  identifier.input.addEventListener("input", syncReady);
  password.input.addEventListener("input", syncReady);
  syncReady();

  const setBusy = (busy: boolean, text = "Signing in…") => {
    submit.el.disabled = busy || isLocked();
    submit.label(busy ? text : "Sign in");
    identifier.input.disabled = busy;
    password.input.disabled = busy;
    keep.disabled = busy;
  };

  const validate = (): boolean => {
    const id = identifier.input.value.trim();
    let ok = true;
    if (!id) {
      identifier.error("Enter your email or username.");
      ok = false;
    } else if (id.length > MAX_IDENTIFIER_LENGTH) {
      identifier.error("That's too long to be an email or username.");
      ok = false;
    } else if (id.includes("@") && !EMAIL_SHAPE.test(id)) {
      identifier.error("Enter a valid email address.");
      ok = false;
    }
    if (!password.input.value) {
      password.error("Enter your password.");
      ok = false;
    } else if (password.input.value.length > MAX_LOGIN_PASSWORD_LENGTH) {
      password.error("That password is too long.");
      ok = false;
    }
    if (!ok) (identifier.input.classList.contains("invalid") ? identifier.input : password.input).focus();
    return ok;
  };

  const runChallenge = async (challenge: api.MfaChallenge): Promise<void> => {
    if (!(await sk.signingKeySupported())) {
      alert.set("This browser doesn't support Access keys. Please use an up-to-date Chrome, Edge, Firefox or Safari, or ask an admin to turn off two-factor sign-in for your account.");
      return;
    }
    if (challenge.enroll) {
      show(() => backupScreen(challenge), "backup"); // the key is made there, on the click
      return;
    }
    if (!(await sk.hasStoredKey(challenge.email))) {
      show(() => importScreen(challenge), "import");
      return;
    }
    await signInWithDeviceKey(challenge);
  };

  const id = () => identifier.input.value.trim();

  const attempt = async (): Promise<void> => {
    alert.set(null);
    notice.set(null);
    if (!validate()) return;
    setBusy(true);
    try {
      const result = await api.login(id(), password.input.value, creds.keepSignedIn);
      if (!api.isMfaChallenge(result)) {
        await completeSignIn(showSteps(id(), "password", 1), "password");
        return;
      }
      await runChallenge(result);
    } catch (err) {
      const sessions = isSessionLimit(err);
      if (sessions) {
        show(() => sessionsScreen(sessions), "sessions");
        return;
      }
      const state = api.attemptsState(err);
      if (state && state.retryAfter > 0) {
        setBusy(false);
        startLock(state);
        return;
      }
      const msg = api.errorMessage(err);
      alert.set(state ? { ...msg, node: attemptsMeter(state) } : msg);
      setBusy(false); // before focus: a disabled input can't take it
      password.input.focus();
      password.input.select();
    } finally {
      if (root.contains(submit.el)) setBusy(false);
    }
  };

  const form = h("form", { className: "form", noValidate: true }, [
    identifier.el,
    password.el,
    h("label", { className: "check-row" }, [keep, "Keep me signed in"]),
    notice.el,
    alert.el,
    slot,
    linkButton("Forgot password?", () => show(forgotScreen, "forgot-password")),
  ]);
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!submit.el.disabled && !isLocked()) void attempt();
  });

  if (opts.error) alert.set(opts.error);
  if (opts.notice) notice.set(opts.notice);
  if (opts.autoSubmit) queueMicrotask(() => void attempt());
  return frame(null, "Sign in to your workspace", [form]);
}

/* ------------------------------------------------------------------ too many sessions */

function sessionsScreen(sessions: api.ActiveSession[]): HTMLElement {
  const alert = alertBox();
  const cancel = button("secondary", "Cancel", { onClick: () => show(() => loginScreen(), "login") });
  const rows = sessions.map((s) => {
    const action = h("span", { className: "session-action", textContent: "Sign out" });
    const meta = `${s.session_type} session${s.ip_address ? ` · ${s.ip_address}` : ""}${s.expires_at ? ` · expires ${new Date(s.expires_at).toLocaleString()}` : ""}`;
    const row = h("button", { type: "button", className: "session" }, [
      h("span", {}, [h("span", { className: "session-name", textContent: describeDevice(s.user_agent) }), h("span", { className: "session-meta", textContent: meta })]),
      action,
    ]);
    row.addEventListener("click", async () => {
      for (const b of list.querySelectorAll("button")) b.disabled = true;
      cancel.el.disabled = true;
      action.textContent = "Ending…";
      alert.set(null);
      try {
        await api.terminateSession(creds.identifier.trim(), creds.password, s.id);
        show(() => loginScreen({ autoSubmit: true }), "login");
      } catch (err) {
        alert.set(err instanceof api.ApiError && err.code === "invalid_credentials" ? "Couldn't end that session. Please sign in again." : api.errorMessage(err));
        for (const b of list.querySelectorAll("button")) b.disabled = false;
        cancel.el.disabled = false;
        action.textContent = "Sign out";
      }
    });
    return row;
  });
  const list = h("div", { className: "sessions" }, rows);
  return frame("Too many active sessions", "End one of these to continue on this device.", [list, alert.el, cancel.el]);
}

/* ------------------------------------------------------------------ this device has no key */

function formatClock(seconds: number): string {
  const s = Math.max(0, Math.ceil(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** Counts the challenge down (authn_mfa_challenge_ttl_seconds, as /login reported it) and calls
 *  onExpire once it's gone. Stops by itself when its element leaves the page — as it does the
 *  moment Sign in is pressed, so a sign-in already on its way is never cut short. */
function countdown(challenge: api.MfaChallenge, onExpire: () => void): HTMLElement {
  const total = Math.max((challenge.expires_in ?? 60) - 2, 1);
  const label = h("span", { className: "timer-label" });
  const bar = h("progress", { className: "timer-bar", max: total, attrs: { "aria-hidden": "true" } });
  const el = h("div", { className: "timer", attrs: { role: "timer", "aria-live": "off" } }, [icon("clock", 13), label, bar]);
  let timer = 0;
  const tick = () => {
    if (!root.contains(el) && timer) {
      window.clearInterval(timer);
      return;
    }
    const left = (challenge.deadline - Date.now()) / 1000;
    label.textContent = `Time left to sign in: ${formatClock(left)}`;
    bar.value = Math.max(0, Math.min(total, left));
    el.classList.toggle("urgent", left <= 10);
    if (left <= 0) {
      window.clearInterval(timer);
      onExpire();
    }
  };
  tick();
  timer = window.setInterval(tick, 250);
  // Coming back from the file picker (on a phone the page is hidden behind it), check at once.
  document.addEventListener("visibilitychange", tick);
  return el;
}

/** Every way an Access key file can be turned down — on this device or by the server — reads
 *  the same. */
const INVALID_ACCESS_KEY: Problem = { message: "The Access key is invalid.", hint: "Contact Administrator for further support." };

function importScreen(challenge: api.MfaChallenge, reason: "missing" | "rejected" = "missing", error?: Problem): HTMLElement {
  let dontRegister = false;
  const alert = alertBox();

  // Choose first, then pick the file: picking it signs in straight away.
  const dontReg = checkbox("Don't register this device", false, (v) => (dontRegister = v));
  const fileInput = h("input", { type: "file", className: "hidden" });
  const pick = button("primary", "Import Access Key", { iconName: "upload", onClick: () => fileInput.click() });

  // The picker's own type filter can't be relied on to show an unregistered extension like
  // .arcid, so it takes any file; the name is checked with everything else in the steps.
  fileInput.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    fileInput.value = "";
    if (!file) return;
    alert.set(null);
    void signInWithBackup(file);
  });

  // From here the steps screen takes over: this screen (and its countdown) is left at once.
  const signInWithBackup = async (file: File) => {
    const steps = showSteps(challenge.email, "backup", 1);

    let signed: { text: string; signature: string };
    try {
      // Signed with the file's key held only in memory; nothing is saved on this device until
      // the server has accepted it. Saving first left a wrong or outdated backup stuck here,
      // failing every later sign-in on its own.
      signed = await steps.run(1, async () => {
        if (!/\.arcid(\.json)?$/i.test(file.name)) throw new Error("not an .arcid file");
        const text = await file.text();
        const result = await sk.signOnceWithBackup(challenge.email, challenge.user_id, challenge.challenge, text);
        if (!result.ok) throw new Error(result.error);
        return { text, signature: result.signature };
      });
    } catch {
      // Whatever was wrong with the file (its name, its contents, another account's key), the
      // same words: which check failed is nothing to tell whoever is holding it. Nothing was
      // sent: the challenge is still good (its clock kept running), so another can be picked.
      await steps.fail(INVALID_ACCESS_KEY);
      show(() => importScreen(challenge, reason, INVALID_ACCESS_KEY), "import");
      return;
    }

    try {
      await steps.run(2, async () => {
        await api.verifyMfa(challenge.challenge, signed.signature);
        // Signed in by now either way; a key that can't be saved here only means the file is
        // needed again next time.
        if (!dontRegister) await sk.importBackup(challenge.email, challenge.user_id, signed.text); // replaces any key saved here
      });
    } catch (err) {
      const sessions = isSessionLimit(err);
      if (sessions) {
        show(() => sessionsScreen(sessions), "sessions");
        return;
      }
      // Reached the server and failed there: the challenge is spent, so it's back to the start.
      const problem: Problem = err instanceof api.ApiError ? INVALID_ACCESS_KEY : keyFailure(err);
      await steps.fail(problem);
      restartSignIn({ error: problem });
      return;
    }
    await completeSignIn(steps, "backup");
  };

  const timer = countdown(challenge, () => restartSignIn({ notice: "Your sign-in request timed out. Enter your password to try again." }));

  if (error) alert.set(error);
  return frame(
    "Device is not registered.",
    reason === "rejected"
      ? "The Access key saved on this device wasn't accepted for your account. Import your Access key file to replace it."
      : "Your account already has an Access key registered, but it isn't available on this device.",
    [
      timer,
      h("label", { className: "check-row top" }, [
        dontReg,
        h("span", {}, [h("strong", { textContent: "Don't register this device" }), "Signs in once without saving this key here."]),
      ]),
      fileInput,
      pick.el,
      alert.el,
      h("p", { className: "text-muted", textContent: "Don't have an Access key? Contact your network Administrator for further support." }),
      linkButton("Back to sign in", () => restartSignIn({})),
    ],
  );
}

/* ------------------------------------------------------------------ first sign-in: back up the key */

/** Where the backup file goes, chosen before the key exists. */
interface BackupTarget {
  write(text: string): Promise<void>;
  /** Where a download only starts (the browser asks before saving, and this page can't see
   *  the answer): resolves once the person says the file is saved. */
  confirm?(): Promise<void>;
}

/** Asks where to save the backup. Where the browser has a save dialog this page can wait
 *  on (Chrome and Edge on a computer), it opens now, before any key exists, and the file
 *  is really written later. Elsewhere the browser's own download takes the file, and
 *  starting it is as far as this page can see. Null: the person cancelled. */
async function chooseBackupTarget(filename: string): Promise<BackupTarget | null> {
  type Writable = { write(data: string): Promise<void>; close(): Promise<void> };
  type SavePicker = (opts: { suggestedName: string }) => Promise<{ createWritable(): Promise<Writable> }>;
  const picker = (window as unknown as { showSaveFilePicker?: SavePicker }).showSaveFilePicker;
  if (picker) {
    try {
      const handle = await picker.call(window, { suggestedName: filename });
      return {
        async write(text) {
          const writable = await handle.createWritable();
          await writable.write(text);
          await writable.close();
        },
      };
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return null;
      // Not allowed here (an embedded page, a policy): the plain download below still is.
    }
  }
  return { write: async (text) => downloadTextFile(filename, text), confirm: confirmDownload };
}

/** Holds the sign-in until the person says the downloaded file is saved. iPhone Safari asks
 *  "Download?" and drops the file if the page has moved on by the time it's answered, so
 *  nothing is registered, and the page doesn't go on, before this. The step screen is put
 *  back as it was. */
function confirmDownload(): Promise<void> {
  const previous = root.firstChild;
  return new Promise((resolve) => {
    const done = button("primary", "I've saved the file", {
      onClick: () => {
        if (previous) root.replaceChildren(previous);
        resolve();
      },
    });
    root.replaceChildren(
      frame("Save your Access key", "Your browser may ask whether to download the file. Allow it, then come back here.", [done.el]),
    );
  });
}

/** First sign-in with signing keys: this device is registered either way — with a backup
 *  file, or without. No key exists until one of those is clicked. A device that isn't
 *  theirs gets no key at all: they're sent to sign in from the one they'll use. */
function backupScreen(challenge: api.MfaChallenge, error?: Problem): HTMLElement {
  const alert = alertBox();
  const download = button("primary", "Download Access Key & Continue", { iconName: "download", onClick: () => void go(true) });
  const skip = linkButton("Continue without backup", () => void go(false));

  // Straight from the click, nothing awaited first: the save dialog only opens for one.
  const go = async (withBackup: boolean) => {
    alert.set(null);
    download.el.disabled = true;
    skip.disabled = true;
    const target = withBackup ? await chooseBackupTarget(sk.arcIdFilename(challenge.user_id)) : null;
    if (withBackup && !target) {
      download.el.disabled = false;
      skip.disabled = false;
      return;
    }
    await enrollWithNewKey(challenge, target);
  };

  if (error) alert.set(error);
  return frame("Back Up Your Access Key", "Download your Access key now. It cannot be recovered later.", [
    h("p", { className: "text-muted", textContent: "Anyone with this file can access your account. Store it securely." }),
    download.el,
    alert.el,
    skip,
    h("p", { className: "text-muted center" }, [
      "Not your device? ",
      h("button", { type: "button", className: "link inline", textContent: "Sign in from the device you want to register.", onclick: () => show(notYourDeviceScreen, "own-device") }),
    ]),
  ]);
}

function notYourDeviceScreen(): HTMLElement {
  creds.password = "";
  return frame("Register from your own device", "Your Access key is kept on the device you sign in from. Sign in on that device to set it up.", [
    button("primary", "Back to sign in", { onClick: () => restartSignIn({}) }).el,
  ]);
}

/* ------------------------------------------------------------------ forgot / reset password */

function forgotScreen(): HTMLElement {
  const email = field(
    "Email",
    textInput("email", {
      type: "email",
      autocomplete: "username",
      placeholder: "you@example.com",
      value: creds.identifier.includes("@") ? creds.identifier.trim() : "",
      attrs: { autocapitalize: "none", spellcheck: "false", "data-autofocus": "" },
    }),
  );
  const alert = alertBox();
  const submit = button("primary", "Send reset link", { type: "submit" });
  const body = h("div", { className: "body" });
  const form = h("form", { className: "form", noValidate: true }, [email.el, alert.el, submit.el]);
  body.append(form);

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const value = email.input.value.trim();
    if (!value) return email.error("Enter your email address.");
    if (value.length > MAX_IDENTIFIER_LENGTH || !EMAIL_SHAPE.test(value)) return email.error("Enter a valid email address.");
    alert.set(null);
    submit.el.disabled = true;
    email.input.disabled = true;
    submit.label("Sending…");
    try {
      await api.forgotPassword(value);
      const strong = h("strong", { textContent: value });
      body.replaceChildren(h("div", { className: "done" }, [icon("mailCheck", 26), h("p", {}, ["If an account exists for ", strong, ", a reset link is on its way."])]));
    } catch (err) {
      alert.set(api.errorMessage(err));
      submit.el.disabled = false;
      email.input.disabled = false;
      submit.label("Send reset link");
    }
  });

  return frame("Reset your password", "We'll email you a link if the account exists.", [body, linkButton("Back to sign in", () => show(() => loginScreen(), "login"))]);
}

function backToSignIn(): void {
  window.location.assign(SIGN_IN_PATH);
}

function resetScreen(token: string | null): HTMLElement {
  const back = linkButton("Back to sign in", backToSignIn);
  if (!token) {
    const alert = alertBox();
    alert.set("This reset link is invalid or has expired. Request a new one.");
    return frame("Set a new password", null, [alert.el, button("primary", "Request a new link", { onClick: () => show(forgotScreen, "forgot-password") }).el, back]);
  }

  const pw = passwordInput("new-password", "new-password");
  pw.input.setAttribute("data-autofocus", "");
  const password = field("New password", pw.input, pw.toggle);
  const confirmPw = passwordInput("confirm-password", "new-password");
  const confirmField = field("Confirm new password", confirmPw.input, confirmPw.toggle);
  const alert = alertBox();
  const submit = button("primary", "Reset password", { type: "submit" });
  const body = h("div", { className: "body" });
  const form = h("form", { className: "form", noValidate: true }, [password.el, confirmField.el, alert.el, submit.el]);
  body.append(form);

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    alert.set(null);
    let ok = true;
    if (!password.input.value) {
      password.error("Enter a new password.");
      ok = false;
    } else if (password.input.value.length > MAX_PASSWORD_LENGTH) {
      password.error(`Use at most ${MAX_PASSWORD_LENGTH} characters.`);
      ok = false;
    }
    if (!confirmField.input.value) {
      confirmField.error("Enter the new password again.");
      ok = false;
    } else if (ok && confirmField.input.value !== password.input.value) {
      confirmField.error("Passwords do not match.");
      ok = false;
    }
    if (!ok) return;
    const setBusy = (busy: boolean) => {
      submit.el.disabled = busy;
      password.input.disabled = busy;
      confirmField.input.disabled = busy;
      submit.label(busy ? "Resetting…" : "Reset password");
    };
    setBusy(true);
    try {
      await api.resetPassword(token, password.input.value);
      body.replaceChildren(
        h("div", { className: "done" }, [
          icon("circleCheck", 26),
          h("p", { textContent: "Your password has been reset. All existing sessions were signed out." }),
          button("primary", "Continue to sign in", { onClick: backToSignIn }).el,
        ]),
      );
      back.remove();
    } catch (err) {
      if (err instanceof api.ApiError && (err.code === "weak_password" || err.code === "password_too_long")) password.error(api.errorMessage(err).message);
      else alert.set(api.errorMessage(err));
      setBusy(false);
    }
  });

  return frame("Set a new password", null, [body, back]);
}

/* ------------------------------------------------------------------ boot */

/** Installable app: the service worker keeps this page on the device (see sw.js). Registered
 *  after the page has loaded so it never competes with signing in. A browser without service
 *  workers (or with them turned off) just goes without; nothing else depends on it. */
function registerServiceWorker(): void {
  if (!("serviceWorker" in navigator)) return;
  window.addEventListener("load", () => {
    navigator.serviceWorker.register(`${SIGN_IN_PATH}sw.js`, { scope: SIGN_IN_PATH }).catch(() => {});
  });
}

function boot(): void {
  // The bare /authn (an old link or bookmark) shows as /authn/, so a reload lands where the
  // service worker can serve it.
  if (location.pathname === "/authn") history.replaceState(null, "", `${SIGN_IN_PATH}${location.search}${location.hash}`);
  registerServiceWorker();
  const path = location.pathname.replace(/\/+$/, "");
  if (path.endsWith("/reset-password")) {
    show(() => resetScreen(new URLSearchParams(location.search).get("token")), "reset-password");
  } else if (path.endsWith("/forgot-password") || location.hash === "#forgot-password") {
    show(forgotScreen, "forgot-password");
  } else {
    show(() => loginScreen(), "login");
    // Already signed in (an old tab, the back button): straight on, as the console did.
    void api.isSignedIn().then((yes) => {
      if (yes) finish();
    });
  }
  // No answer (admin not installed, or offline) keeps whatever is already showing.
  void api.branding().then((b) => {
    if (b) applyBranding(b);
  });
}

boot();
