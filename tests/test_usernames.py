"""Which usernames and emails are accepted."""

import pytest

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
