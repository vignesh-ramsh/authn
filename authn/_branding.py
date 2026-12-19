"""authn._branding: the console's name and logo — on the sign-in page, in the installed app, and (read through
authn's public GET /branding) in the admin sidebar.

Two settings hold them (an administrator changes them in Settings, no restart needed):

  * `authn_console_name`: the sign-in page's title, the installed app's name, and the top of the admin sidebar.
  * `authn_logo`: the picture beside it, as a path on this site (for example the address of a public file uploaded
    in Filer, `/files/pub_...`) or a full `http(s)://` address. Empty keeps ARC's own logo. A logo from another site
    must be allowed by the page's Content-Security-Policy (img-src); one served by this site always is.
"""

from __future__ import annotations

import json

import arc

CONSOLE_NAME_KEY = "authn_console_name"
LOGO_KEY = "authn_logo"
DEFAULT_CONSOLE_NAME = "ARC Console"
MAX_NAME_LENGTH = 60
# Home screens show a short name under the icon; past about a dozen characters it gets cut off.
MAX_SHORT_NAME_LENGTH = 12


def clean_name(value: object) -> str:
    """The console name as the page shows it: one line, no control characters, at most 60 characters. Empty falls
    back to the default so the page is never left without a title."""
    text = " ".join(str(value or "").split())
    text = "".join(ch for ch in text if ch.isprintable())[:MAX_NAME_LENGTH].strip()
    return text or DEFAULT_CONSOLE_NAME


def clean_logo(value: object) -> str:
    """The logo address, or "" when it is empty or not one the page may use: a path on this site (not `//host`,
    which a browser reads as another site) or an `http(s)://` address. A `data:` or `javascript:` address, spaces and
    control characters are refused, so the value is always safe to put in an <img src>."""
    text = str(value or "").strip()
    if not text or "\\" in text or any(ch.isspace() or ord(ch) < 32 for ch in text):
        return ""
    if text.startswith("/") and not text.startswith("//"):
        return text
    if text.lower().startswith(("https://", "http://")):
        return text
    return ""


def current() -> dict:
    """{company_name, logo_url} as the page should show them right now."""
    return {
        "company_name": clean_name(arc.settings.get(CONSOLE_NAME_KEY)),
        "logo_url": clean_logo(arc.settings.get(LOGO_KEY)),
    }


def short_name(name: str) -> str:
    """The name under the home-screen icon: the whole name when it fits, else its first word when that does, else
    the name cut to fit."""
    if len(name) <= MAX_SHORT_NAME_LENGTH:
        return name
    first = name.split(" ", 1)[0]
    return first if len(first) <= MAX_SHORT_NAME_LENGTH else name[:MAX_SHORT_NAME_LENGTH].rstrip()


def manifest() -> str:
    """The installed app's web manifest, named after the console. The app opens at / and covers the whole site, so
    it lands on sign-in when signed out and in the console once signed in."""
    name = clean_name(arc.settings.get(CONSOLE_NAME_KEY))
    return json.dumps(
        {
            "id": "/",
            "name": name,
            "short_name": short_name(name),
            "description": f"Sign in to {name}.",
            "start_url": "/",
            "scope": "/",
            "display": "standalone",
            "background_color": "#161a20",
            "theme_color": "#161a20",
            "icons": [
                {"src": "/authn/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
                {"src": "/authn/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
                {"src": "/authn/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
            ],
        },
        indent=2,
    )
