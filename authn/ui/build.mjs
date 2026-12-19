// Finishes the build tsc started: copies this bundle's static files (everything tsc doesn't
// touch) into dist/, then gives every file a Vite-style content-hash suffix (main-<hash>.js, not
// main.js) and rewrites whatever references it — index.html, main.js's own imports, the
// stylesheet's font URLs — to the hashed name. Still just renaming files and patching literal
// strings, not bundling; no runtime npm dependency either way. A fixed name for a file whose
// content changes is a real bug: a browser that cached an older copy under that name keeps it
// (gateway's _try_serve_spa caches content-hashed names for a year, and an old build may have
// been served that way), and nothing server-side can reach that cache entry again. A new name
// for new content is the only fix that works for someone who already has the old one.
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const src = join(here, "src");
// dist/ is cleaned before tsc even runs (package.json's "build" script).
const dist = join(here, "dist");
mkdirSync(join(dist, "fonts"), { recursive: true });

function hashedName(name, content) {
  const hash = createHash("sha256").update(content).digest("hex").slice(0, 10);
  const dot = name.lastIndexOf(".");
  return `${name.slice(0, dot)}-${hash}${name.slice(dot)}`;
}

// Every content-hashed file, as served — the service worker keeps exactly these.
const hashedFiles = [];

// Fonts first: the stylesheet names them, so their final names must be known before it is hashed.
let css = readFileSync(join(src, "styles.css"), "utf8");
for (const name of readdirSync(join(src, "fonts"))) {
  const content = readFileSync(join(src, "fonts", name));
  if (!name.endsWith(".woff2")) {
    copyFileSync(join(src, "fonts", name), join(dist, "fonts", name)); // the font's licence, kept with it
    continue;
  }
  const newName = hashedName(name, content);
  writeFileSync(join(dist, "fonts", newName), content);
  hashedFiles.push(`/authn/fonts/${newName}`);
  css = css.replaceAll(`./fonts/${name}`, `./fonts/${newName}`);
}
const cssName = hashedName("styles.css", css);
writeFileSync(join(dist, cssName), css);
hashedFiles.push(`/authn/${cssName}`);

// Leaf modules (nothing here imports main.js, and none of them import each other) get their
// final names before main.js's own import specifiers are rewritten and main.js is hashed in turn.
let mainJs = readFileSync(join(dist, "main.js"), "utf8");
let iconsName = "";
for (const name of readdirSync(dist)) {
  if (!name.endsWith(".js") || name === "main.js") continue;
  const content = readFileSync(join(dist, name), "utf8");
  if (/^\s*import\s/m.test(content)) throw new Error(`${name} imports another module; build.mjs only handles leaf modules besides main.js`);
  const newName = hashedName(name, content);
  renameSync(join(dist, name), join(dist, newName));
  if (name === "icons.js") iconsName = newName;
  hashedFiles.push(`/authn/${newName}`);
  mainJs = mainJs.replaceAll(`"./${name}"`, `"./${newName}"`);
}
const mainName = hashedName("main.js", mainJs);
writeFileSync(join(dist, mainName), mainJs);
hashedFiles.push(`/authn/${mainName}`);
rmSync(join(dist, "main.js"));

let html = readFileSync(join(src, "index.html"), "utf8");
html = html.replace("/authn/styles.css", `/authn/${cssName}`).replace("/authn/main.js", `/authn/${mainName}`);
writeFileSync(join(dist, "index.html"), html);

// The installed app's icons keep fixed names: the manifest (served by branding_api.py, named
// after the console) points at them, and gateway serves fixed names no-cache, so a change still
// shows up.
for (const name of ["icon-192.png", "icon-512.png"]) copyFileSync(join(src, name), join(dist, name));

// ARC's logo as a file, from the same SVG the sign-in page draws, so other pages (the admin
// console's sidebar) show the very same picture. A fixed name for the same reason as the icons.
const { ARC_LOGO_SVG } = await import(new URL(`./dist/${iconsName}`, import.meta.url).href);
writeFileSync(join(dist, "logo.svg"), ARC_LOGO_SVG.replace(' aria-hidden="true"', ""));

// The service worker: a fixed name too (its address is its identity), with this build's file
// list and a version that changes whenever the page or any of those files does.
hashedFiles.sort();
const version = createHash("sha256").update(html).update(hashedFiles.join("\n")).digest("hex").slice(0, 12);
const sw = readFileSync(join(src, "sw.js"), "utf8")
  .replace("__VERSION__", version)
  .replace("__FILES__", JSON.stringify(hashedFiles, null, 2));
writeFileSync(join(dist, "sw.js"), sw);
