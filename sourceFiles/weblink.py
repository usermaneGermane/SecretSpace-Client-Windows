"""
An entry's address: checking what the user typed, and opening it.

Lives outside the GUI so it can be tested without a display, and so both
clients share it unchanged.

The field takes web addresses (http, https) and, since 5.2.1, the addresses
of an SSH, SFTP or remote-desktop login (ssh, sftp, rdp). Only http and
https are ever opened; an ssh://, sftp:// or rdp:// address is shown and
copied, never handed to the system's opener, and browser autofill never
offers its entry (site_match.py). The address comes from the vault, and a
shared vault can be written by other people: a ``file:``, ``javascript:`` or
custom-scheme link handed to the system's opener could start a program
instead of a browser. Such addresses are refused when saved, and refused
again when clicked, for vaults written before this check existed.
"""

import webbrowser
from urllib.parse import urlsplit

#: The schemes a link may use: the only ones ever opened.
SCHEMES = ("http", "https")

#: Schemes the field also takes, for copying only: never opened, never
#: offered by browser autofill.
COPY_ONLY_SCHEMES = ("ssh", "sftp", "rdp")

#: Every scheme the field takes.
ALLOWED_SCHEMES = SCHEMES + COPY_ONLY_SCHEMES

#: Longest address kept; real login pages are far shorter.
MAX_CHARS = 2048

#: What the form says about any other scheme.
SCHEME_PROBLEM = ("only http://, https://, ssh://, sftp:// and rdp:// "
                  "addresses can be saved.")


def clean(text: str):
    """
    ``(address, problem)`` for what the user typed into the field.

    ``address`` is what gets stored: trimmed, with ``https://`` put in front
    of a bare ``github.com/login``; an ssh://, sftp:// or rdp:// address is
    kept as typed, its scheme in lower case. ``problem`` is a sentence for
    the form, or "" when the address is fine. An empty field is fine: the
    address is optional.
    """
    value = (text or "").strip()
    if not value:
        return "", ""
    if len(value) > MAX_CHARS:
        return value, "the address is too long."
    if any(c.isspace() for c in value):
        return value, "an address has no spaces."
    if "://" not in value:
        scheme = value.split(":", 1)[0].lower() if ":" in value else ""
        # "localhost:8080" and "10.0.0.1:443" are a host and a port, not a
        # scheme; "mailto:x" or "javascript:x" are schemes.
        if scheme and not value.split(":", 1)[1][:1].isdigit():
            return value, SCHEME_PROBLEM
        value = "https://" + value
    try:
        parts = urlsplit(value)
        # .port refuses "ssh:10.0.0.5", read as host "ssh" and a port.
        host, _port = parts.hostname, parts.port
    except ValueError:
        return value, "the address cannot be read."
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return value, SCHEME_PROBLEM
    if not host:
        return value, "the address has no site or host name in it."
    if scheme in COPY_ONLY_SCHEMES:
        value = scheme + value[len(scheme):]
    return value, ""


def scheme(address: str) -> str:
    """The scheme of a stored address, lower case ("" when it has none)."""
    value = (address or "").strip()
    if "://" not in value:
        return ""
    return value.split("://", 1)[0].lower()


def copy_only(address: str) -> bool:
    """Is this an ssh://, sftp:// or rdp:// address: shown and copied, never
    opened?"""
    return scheme(address) in COPY_ONLY_SCHEMES


def openable(address: str):
    """The address if it is safe to hand to a browser, else None: only ever
    an http or https address."""
    value, problem = clean(address)
    if not value or problem:
        return None
    if urlsplit(value).scheme.lower() not in SCHEMES:
        return None
    return value


def storable(address: str) -> str:
    """The address as the field would store it, or "" when the field would
    refuse it (for imports)."""
    value, problem = clean(address)
    return "" if problem else value


def display(address: str) -> str:
    """The address as shown on the details card: without ``https://``;
    an ssh://, sftp:// or rdp:// address in full."""
    value = (address or "").strip()
    if copy_only(value):
        return value
    for prefix in ("https://", "http://"):
        if value.lower().startswith(prefix):
            value = value[len(prefix):]
            break
    return value.rstrip("/") if value.count("/") == 1 else value


def open_in_browser(address: str, opener=None) -> bool:
    """Open the address in the default browser. False when it was refused
    (not http/https: an ssh://, sftp:// or rdp:// address is never opened)
    or no browser could be started."""
    link = openable(address)
    if link is None:
        return False
    try:
        return bool((opener or webbrowser.open)(link))
    except Exception:
        return False
