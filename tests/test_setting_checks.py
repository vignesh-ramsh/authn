"""`authn_argon2` and `authn_login_throttle` are JSON objects read once at boot: a typo'd key or an out-of-range number
used to be stored without a word and then stop the next start. They declare a `check`, so it is refused when written."""

import inspect

import authn
import pytest
from authn.hashing import parse_config as parse_hashing
from authn.throttle import parse_config as parse_throttle


def test_a_bad_hashing_value_is_refused_by_the_parser_the_boot_uses():
    parse_hashing('{"memory_mb": 64, "time_cost": 3}')
    with pytest.raises(ValueError):
        parse_hashing("not json")
    with pytest.raises(ValueError):
        parse_hashing('{"memory_mbb": 64}')


def test_a_bad_throttle_value_is_refused_by_the_parser_the_boot_uses():
    parse_throttle('{"max_failures": 10}')
    with pytest.raises(ValueError):
        parse_throttle("[1, 2]")


def test_both_settings_declare_that_parser_as_their_check():
    src = inspect.getsource(authn.register)
    for key, parser in (("HASHING_KEY", "check=parse_config"), ("THROTTLE_KEY", "check=parse_throttle_config")):
        block = src[src.index(f"{key},\n") :]
        block = block[: block.index("    )\n")]
        assert parser in block, f"{key} is declared without {parser}"
