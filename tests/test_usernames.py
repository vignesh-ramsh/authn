"""The usernames `arc authn fill-usernames` proposes."""

from authn import RESERVED_USERNAMES, usernames


def _names(*emails, taken=()):
    users = [{"id": email, "email": email} for email in emails]
    return list(usernames.propose(users, taken, RESERVED_USERNAMES).values())


def test_the_part_before_the_at_sign():
    assert _names("Ann.Lee@x.io", "bob+news@x.io") == ["ann.lee", "bob+news"]


def test_a_number_when_it_is_taken_or_reserved():
    assert _names("ann@x.io", "ann@y.io", "ann@z.io", taken=["ann2"]) == ["ann", "ann3", "ann4"]
    assert _names("admin@x.io", "guest@x.io") == ["admin2", "guest2"]


def test_it_fits_the_column():
    long = "a" * 40
    assert _names(f"{long}@x.io", f"{long}@y.io") == ["a" * 32, "a" * 31 + "2"]
    assert _names(":@x.io") == ["user"]
