"""An `arc-api-key` header decides how a request is identified: a bad key never falls back to the session cookie."""

import asyncio

import pytest
from authn import AuthnProvider


class KeyOnly:
    """The two resolvers resolve_identity chooses between; a session would resolve if it were asked."""

    async def _resolve_api_key(self, header, scope):
        return None

    async def _resolve_session(self, token, scope):
        return "signed-in"


def _resolve(*headers):
    return asyncio.run(AuthnProvider.resolve_identity(KeyOnly(), {"type": "http", "headers": list(headers)}))


COOKIE = (b"cookie", b"arc_session=" + b"s" * 43)


@pytest.mark.parametrize("key", [b"not-a-key", b""])
def test_a_bad_key_with_a_session_cookie_is_anonymous(key):
    assert _resolve((b"arc-api-key", key), COOKIE) is None


def test_without_the_header_the_session_cookie_is_used():
    assert _resolve(COOKIE) == "signed-in"
