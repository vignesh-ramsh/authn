"""authn._branding: what the sign-in page, the installed app and the admin sidebar may show as the name and logo."""

from types import SimpleNamespace

import arc
import pytest

from authn import _branding


def test_the_setting_is_called_authn_console_name_and_defaults_to_arc_console():
    assert _branding.CONSOLE_NAME_KEY == "authn_console_name"
    assert _branding.DEFAULT_CONSOLE_NAME == "ARC Console"


@pytest.mark.parametrize("value, expected", [
    ("Arc Inc", "Arc Inc"),
    ("  Arc \n  Inc  ", "Arc Inc"),
    ("", "ARC Console"),
    (None, "ARC Console"),
    ("x" * 200, "x" * 60),
])
def test_the_name_is_one_short_line_with_a_fallback(value, expected):
    assert _branding.clean_name(value) == expected


@pytest.mark.parametrize("value, expected", [
    ("/files/pub_abc", "/files/pub_abc"),
    ("https://cdn.example.com/logo.svg", "https://cdn.example.com/logo.svg"),
    ("", ""),
    ("//evil.example/x.png", ""),
    ("javascript:alert(1)", ""),
    ("data:image/svg+xml;base64,AAAA", ""),
    ("logo.png", ""),
    ("/a b.png", ""),
    ("/x\\evil", ""),
])
def test_the_logo_is_a_site_path_or_an_http_address_only(value, expected):
    assert _branding.clean_logo(value) == expected


def test_current_reads_both_settings_at_the_moment_it_is_asked(monkeypatch):
    values = {_branding.CONSOLE_NAME_KEY: "Arc Inc", _branding.LOGO_KEY: "/files/pub_1"}
    monkeypatch.setattr(arc, "settings", SimpleNamespace(get=values.get), raising=False)
    assert _branding.current() == {"company_name": "Arc Inc", "logo_url": "/files/pub_1"}
    values[_branding.LOGO_KEY] = "javascript:x"
    assert _branding.current()["logo_url"] == ""


@pytest.mark.parametrize("name, expected", [
    ("ARC Console", "ARC Console"),
    ("Arc Industries Group", "Arc"),
    ("Supercalifragilistic Inc", "Supercalifra"),
])
def test_the_home_screen_name_fits_under_the_icon(name, expected):
    assert _branding.short_name(name) == expected


def test_the_manifest_is_named_after_the_console(monkeypatch):
    import json

    values = {_branding.CONSOLE_NAME_KEY: "Arc Industries Group"}
    monkeypatch.setattr(arc, "settings", SimpleNamespace(get=values.get), raising=False)
    manifest = json.loads(_branding.manifest())
    assert (manifest["name"], manifest["short_name"], manifest["start_url"]) == ("Arc Industries Group", "Arc", "/")
