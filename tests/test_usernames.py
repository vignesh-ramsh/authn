"""Which usernames and emails are accepted, and the usernames `arc authn fill-usernames` proposes."""

import pytest

from authn import RESERVED_USERNAMES, usernames
from authn._names import email_problem, username_problem


@pytest.mark.parametrize("name", ["ravi", "Ravi.Kumar", "ravi_2", "r-k", "7", "a..b"])
def test_plain_usernames(name):
    assert username_problem(name) is None


@pytest.mark.parametrize(
    "name",
    ["josé", "jose\u0301", "r\u0430vi", "ravi\u200b", "கவிதா", "ravi😀", "\u0665", "\u212aim", "a b", "a@b", "a:b", "a+b", "a/b", "ravi\n", "", ".ravi", "ravi.", "_ravi", "ravi-", "-"],
)
def test_refused_usernames(name):
    assert username_problem(name)


@pytest.mark.parametrize("email", ["ravi@example.com", "Ravi.K-1_x+work@mail.example.co.in", "_r@example.com", "r@xn--bcher-kva.de"])
def test_plain_emails(email):
    assert email_problem(email) is None


@pytest.mark.parametrize("email", ["josé@example.com", "r\u0430vi@example.com", "ravi@b\u00fccher.de", "ravi@ex\u0430mple.com", "o'neil@example.com", "a b@example.com", "a@b@example.com", "a@b+c.com", "a@example.com\u200b"])
def test_refused_emails(email):
    assert email_problem(email)


def _names(*emails, taken=()):
    users = [{"id": email, "email": email} for email in emails]
    return list(usernames.propose(users, taken, RESERVED_USERNAMES).values())


def test_the_part_before_the_at_sign():
    assert _names("Ann.Lee@x.io", "bob+news@x.io") == ["ann.lee", "bobnews"]
    assert _names("José-@x.io", "கவிதா@x.io") == ["jos", "user"]


def test_a_number_when_it_is_taken_or_reserved():
    assert _names("ann@x.io", "ann@y.io", "ann@z.io", taken=["ann2"]) == ["ann", "ann3", "ann4"]
    assert _names("admin@x.io", "guest@x.io") == ["admin2", "guest2"]


def test_it_fits_the_column():
    long = "a" * 40
    assert _names(f"{long}@x.io", f"{long}@y.io") == ["a" * 32, "a" * 31 + "2"]
    assert _names(":@x.io") == ["user"]
    assert _names("a" * 31 + "-b@x.io") == ["a" * 31]
