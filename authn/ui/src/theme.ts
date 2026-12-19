/* Shows the sign-in pages in whatever theme this browser last used in the console — the same
 * localStorage keys admin/ui's ThemeContext writes (this page is on the same origin, so it can
 * read them), resolved the same way. Selected by attribute (data-preset), matched by rules in
 * styles.css, never by setting CSS variables from script: that would be inline style, which this
 * page's style-src 'self' policy refuses. */

const PRESET_KEY = "arc-console-theme-preset";
const LEGACY_MODE_KEY = "arc-console-theme";
const CUSTOM_PRESETS_KEY = "arc-console-custom-presets";
const BRANDING_KEY = "arc-console-branding";

// admin/ui/src/theme/presets.ts's BUILTIN_PRESETS and DEFAULT_PRESET_NAME; styles.css has one
// rule set per name here.
const KNOWN = new Set<string>(["Daylight", "Paper", "Blue Night", "Ocean", "Yellow Sky"]);
const DEFAULT_PRESET = "Paper";
// ThemeContext's LEGACY_NAME_BY_MODE, as it resolves today: "Late Night" is no longer a preset,
// so the console itself lands on its first built-in (Daylight) for an old "dark" value.
const LEGACY: Record<string, string> = { light: "Daylight", dark: "Daylight", Obsidian: "Ocean" };

function read(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

/** A preset someone built in the console's theme picker has arbitrary colours this page can't
 *  express without inline style; the nearest built-in of the same appearance stands in. */
function customFallback(name: string): string | null {
  try {
    const custom = JSON.parse(read(CUSTOM_PRESETS_KEY) ?? "[]") as { name?: unknown; appearance?: unknown }[];
    const match = Array.isArray(custom) ? custom.find((p) => p?.name === name) : undefined;
    if (!match) return null;
    return match.appearance === "dark" ? "Ocean" : DEFAULT_PRESET;
  } catch {
    return null;
  }
}

export function applyTheme(): void {
  const stored = read(PRESET_KEY) ?? read(LEGACY_MODE_KEY);
  let preset = DEFAULT_PRESET;
  if (stored) {
    if (KNOWN.has(stored)) preset = stored;
    else preset = LEGACY[stored] ?? customFallback(stored) ?? DEFAULT_PRESET;
  }
  document.documentElement.setAttribute("data-preset", preset);
  // The browser's own bar (and the installed app's title bar) in the page's background colour.
  document.querySelector('meta[name="theme-color"]')?.setAttribute("content", CANVAS[preset] ?? CANVAS[DEFAULT_PRESET]!);
}

/** Each preset's page background (styles.css's --canvas), for the theme-color tag. */
const CANVAS: Record<string, string> = {
  Paper: "#F4F4F4",
  Daylight: "#F6F7F6",
  "Blue Night": "#060B2E",
  Ocean: "#101D25",
  "Yellow Sky": "#0B0D10",
};

/** The console's name and logo as last seen on this device — first paint only, so the page
 *  doesn't flash "ARC Console" before the live answer arrives (the same cache admin/ui uses). */
export function rememberedBranding(): { companyName: string; logoUrl: string | null } | null {
  try {
    const raw = JSON.parse(read(BRANDING_KEY) ?? "null") as { companyName?: unknown; logoUrl?: unknown } | null;
    if (raw && typeof raw.companyName === "string" && raw.companyName) {
      return { companyName: raw.companyName, logoUrl: typeof raw.logoUrl === "string" && raw.logoUrl ? raw.logoUrl : null };
    }
  } catch {
    // nothing remembered, or unreadable
  }
  return null;
}

export function rememberBranding(b: { companyName: string; logoUrl: string | null }): void {
  try {
    localStorage.setItem(BRANDING_KEY, JSON.stringify(b));
  } catch {
    // storage unavailable (private mode): the next visit just starts from the default again
  }
}
