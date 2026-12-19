"""The console's name and logo, and the installed app's manifest built from them. Both public on purpose: the
sign-in page shows them, and a browser fetches the manifest, before anyone has signed in.

Explicit paths outside /authn/: gateway serves that prefix from the sign-in page's own files before any route is
looked at, so a route under it would never be reached."""

import arc

from authn import _branding


@arc.relay.whitelist(methods=["GET"], roles=["Guest"], path="/branding", trace=False)
async def get_branding() -> dict:
    """{company_name, logo_url}; logo_url is "" when ARC's own logo is to be used."""
    return _branding.current()


@arc.relay.whitelist(methods=["GET"], roles=["Guest"], path="/manifest.webmanifest", trace=False)
async def get_manifest():
    """The installed app's manifest, named after the console (authn_console_name)."""
    from gateway.request import Response

    return Response(
        content=_branding.manifest(),
        media_type="application/manifest+json",
        # a renamed console shows up the next time the browser checks the app
        headers={"Cache-Control": "no-cache"},
    )
