/* The sign-in page's service worker: small on purpose. build.mjs writes the real file from this
 * one, filling in the files below and a version.
 *
 * What it does: keeps the sign-in page itself (this page, its scripts, styles and fonts) on the
 * device, so the installed app opens at once and still shows its sign-in screen, with a clear
 * "can't reach the server" message, when there is no connection.
 *
 * What it never does: touch anything that isn't a GET for this page's own files. Sign-in, reset
 * and every other API call (POST /login, /login/verify-mfa, /forgot-password, ...) and the whole
 * console under /admin/ go straight to the network, never stored. Page loads are network-first,
 * so a changed page shows up on the next load; the stored copy is only for when that fails. The
 * scripts and styles are content-hashed, so a stored copy can never be a stale version of one. */

const VERSION = "__VERSION__";
const CACHE = `authn-${VERSION}`;
const SHELL = "/authn/";
const FILES = __FILES__;

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE)
      .then((cache) => cache.addAll([SHELL, ...FILES]))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith("authn-") && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith("/authn/")) return;

  if (request.mode === "navigate") {
    // The page itself: always ask the server first; the stored copy only when it can't answer.
    event.respondWith(fetch(request).catch(() => caches.match(SHELL)));
    return;
  }
  if (FILES.includes(url.pathname)) {
    // A content-hashed file: the stored copy is exactly what the server would send.
    event.respondWith(caches.match(url.pathname).then((hit) => hit || fetch(request)));
  }
});
