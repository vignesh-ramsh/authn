"""Which usernames and emails an account may have.

Plain English letters, digits and a few signs only. Two names that look the same are then always the same name: no
letter of another alphabet that looks like an English one, no invisible character, no accent that can be stored in two
ways. Checked by hooks/_users.py on every save; Admin's "Add a user" form (ui/src/data/users.ts) says the same early."""

from __future__ import annotations

import re

_USERNAME = re.compile(r"[A-Za-z0-9._-]+")
_EMAIL_NAME = re.compile(r"[A-Za-z0-9._+-]*")
_EMAIL_DOMAIN = re.compile(r"[A-Za-z0-9.-]*")


def username_problem(username: str) -> str | None:
    """Why `username` is refused, or None. Capitals pass: the caller saves it in small letters."""
    if not _USERNAME.fullmatch(username):
        return "A username can have only the letters a-z, numbers and - . _"
    if not (username[0].isalnum() and username[-1].isalnum()):
        return "A username must start and end with a letter or a number."
    return None


def email_problem(email: str) -> str | None:
    """Why the characters of `email` are refused, or None. Whether it has the shape of an address is pgdb's to say."""
    name, _, domain = email.partition("@")
    if not _EMAIL_NAME.fullmatch(name):
        return "Before the @, an email can have only the letters a-z, numbers and - . _ +"
    if not _EMAIL_DOMAIN.fullmatch(domain):
        return "After the @, an email can have only the letters a-z, numbers, - and ."
    return None
