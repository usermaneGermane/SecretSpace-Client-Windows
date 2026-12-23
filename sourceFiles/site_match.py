"""
Which entries belong to the web site a login form is on, for browser
autofill. One function decides, :func:`matches`, for everything that asks:
the list the extension shows, the fill, the 2FA code, and whether a login is
known already (save or update).

The rule (5.3.7, SEC-55):

* an entry's web address decides: the page's host is the saved one, or a
  subdomain of it. An entry for ``example.com`` is offered on
  ``login.example.com``; one for ``login.example.com`` is NOT offered on
  ``example.com``, nor on ``shop.example.com``;
* a leading "www." of the SAVED host does not count: ``www.example.com``
  works as ``example.com``;
* never across a public suffix, a name under which strangers can get names
  of their own (``co.uk``, ``github.io``, ``herokuapp.com``): an entry saved
  for ``github.io`` itself is offered on exactly that host, and one for
  ``amazonaws.com`` not on ``somebody.s3.amazonaws.com``. The names come
  from the Public Suffix List, both its parts, bundled as
  ``public_suffix_list.dat`` (nothing is looked up online). Without that
  file only equal hosts match;
* the port and the path do not count;
* the page's scheme: http:// only when the entry's own address is http://
  (an entry without a scheme counts as https);
* only a web address counts: an entry whose address is ssh://, sftp://,
  rdp:// or any other scheme but http(s) is never offered on a page, not
  even one on the same host or IP address;
* an IP address matches only itself;
* an entry without a web address is never offered on a site.

Until 5.3.6 a parent site was offered its subdomains' entries too.

The site always comes from the browser (the tab's or the frame's address),
never from the page's content.
"""

import functools
import ipaddress
import os
import re
import unicodedata
from urllib.parse import urlsplit

_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
#: What no address has unescaped.
_NOT_IN_URI = re.compile(r"[\s<>\"{}|\\^`]")
#: A host name, in the letters DNS knows; anything else is no host here.
_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")

#: The Public Suffix List (https://publicsuffix.org, MPL-2.0; its notice is
#: at the top of the file). As downloaded: to update it, replace the file.
SUFFIX_FILE = "public_suffix_list.dat"


# ---------------------------------------------------------------------------
# Host names
# ---------------------------------------------------------------------------
def _ascii_host(host: str) -> "str | None":
    """
    A host name as a browser reports it: lower case, no trailing dot, and an
    international name in its xn-- form ("bücher.example" is
    "xn--bcher-kva.example"). None for one that cannot be one: rather no
    match than a guess.
    """
    host = unicodedata.normalize("NFKC", host).lower()
    host = unicodedata.normalize("NFC", host).replace("\u3002", ".")
    if host.endswith("."):
        host = host[:-1]
    labels = []
    for label in host.split("."):
        if not label.isascii():
            # Letters, their marks and digits only: no invisible joiners,
            # no symbols, which browsers and DNS treat in ways of their own.
            if any(c != "-" and unicodedata.category(c) not in
                   ("Ll", "Lo", "Lm", "Mn", "Mc", "Nd") for c in label):
                return None
            label = "xn--" + label.encode("punycode").decode("ascii")
        if not label or len(label) > 63:
            return None
        labels.append(label)
    return ".".join(labels)


def _ip(host: str) -> "str | None":
    """An IP address in its one usual spelling, else None."""
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return None


def _one_host(host) -> "str | None":
    """A page's or an entry's host, ready to compare."""
    if not host:
        return None
    return _ip(host) or _ascii_host(host)


def host_of(url) -> "str | None":
    """The host of an entry's web address, as it was saved ("www." stays);
    None when there is none."""
    text = (url or "").strip()
    if not text or _NOT_IN_URI.search(text):
        return None
    with_scheme = text if _SCHEME.match(text) else "https://" + text
    try:
        host = _one_host(urlsplit(with_scheme).hostname)
    except ValueError:
        return None
    if host is None or not (_ip(host) or _HOST.match(host)):
        return None
    return host


# ---------------------------------------------------------------------------
# The Public Suffix List
# ---------------------------------------------------------------------------
def suffix_path() -> str:
    """Beside this module, also in a Nuitka build and in the .deb."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        SUFFIX_FILE)


def parse_suffixes(text: str) -> dict:
    """The list as {"rules", "wildcards", "exceptions"}: "co.uk" is a rule,
    "*.ck" the wildcard "ck", "!www.ck" the exception "www.ck"."""
    out = {"rules": set(), "wildcards": set(), "exceptions": set()}
    for line in text.splitlines():
        rule = line.split()[0] if line.strip() else ""
        if not rule or rule.startswith("//"):
            continue
        kind = "rules"
        if rule.startswith("!"):
            kind, rule = "exceptions", rule[1:]
        elif rule.startswith("*."):
            kind, rule = "wildcards", rule[2:]
        rule = _ascii_host(rule)
        if rule:
            out[kind].add(rule)
    return out


@functools.lru_cache(maxsize=1)
def _suffixes() -> "dict | None":
    """The bundled list, read once; None when it is not there or not whole."""
    try:
        with open(suffix_path(), encoding="utf-8") as f:
            text = f.read()
    except (OSError, ValueError):
        return None
    # Both parts to their ends: half a list would offer entries on hosts of
    # strangers.
    if "===END ICANN DOMAINS===" not in text \
            or "===END PRIVATE DOMAINS===" not in text:
        return None
    return parse_suffixes(text)


def suffix_labels(host: str, found: dict) -> int:
    """How many of ``host``'s last labels are its public suffix: 1 for
    example.com, 2 for example.co.uk and for example.github.io. A name no
    rule knows has a suffix of one label (the list's own default)."""
    labels = host.split(".")
    most = 1
    for i in range(len(labels)):
        name = ".".join(labels[i:])
        if name in found["exceptions"]:
            return len(labels) - i - 1
        if name in found["rules"] or \
                ".".join(labels[i + 1:]) in found["wildcards"]:
            most = max(most, len(labels) - i)
    return most


# ---------------------------------------------------------------------------
# The rule
# ---------------------------------------------------------------------------
def same_site(entry_host: str, page_host: str) -> bool:
    """Is the page's host the saved one, or a subdomain of it (see above)?
    Both as :func:`host_of` and :func:`parse_origin` give them."""
    if not entry_host or not page_host:
        return False
    if entry_host == page_host:
        return True
    if _ip(entry_host) or _ip(page_host):
        return False
    found = _suffixes()
    if found is None:
        return False
    base = entry_host
    if base.startswith("www."):
        short = base[4:]
        # www.github.io is somebody's own site, not another name of
        # github.io; www.example.com is example.com.
        if short.count(".") + 1 > suffix_labels(short, found):
            base = short
    if page_host == base:
        return True
    # The page's public suffix must be shorter than the saved name: the two
    # then belong to the same owner. (So a saved name that is a public
    # suffix itself has no subdomains here.)
    return page_host.endswith("." + base) and \
        suffix_labels(page_host, found) < base.count(".") + 1


def is_web_address(url) -> bool:
    """Does an entry's address name a web page: http://, https:// or no
    scheme at all? An ssh://, sftp:// or rdp:// address does not."""
    text = (url or "").strip()
    found = _SCHEME.match(text)
    return not found or found.group(0)[:-3].lower() in ("http", "https")


def scheme_of(url) -> str:
    """The scheme an entry's web address asks for: https unless it says
    http://."""
    text = (url or "").strip().lower()
    return "http" if text.startswith("http://") else "https"


def parse_origin(origin) -> "tuple | None":
    """(scheme, host) of a page's address as the browser gives it, or None
    when it is not an http(s) page."""
    if not isinstance(origin, str) or len(origin) > 4096:
        return None
    try:
        parts = urlsplit(origin.strip())
        host = _one_host(parts.hostname)
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    return scheme, host


def matches(entry: dict, origin) -> bool:
    """Is ``entry`` offered on the page at ``origin`` (its full address, or
    scheme://host[:port])?"""
    page = parse_origin(origin)
    if page is None:
        return False
    scheme, domain = page
    if not is_web_address(entry.get("url")):
        return False
    host = host_of(entry.get("url"))
    if host is None:
        return False
    if scheme == "http" and scheme_of(entry.get("url")) != "http":
        return False
    return same_site(host, domain)


def origin_of(url) -> "str | None":
    """scheme://host[:port] of a page's address; None when not http(s)."""
    try:
        parts = urlsplit((url or "").strip())
        port = parts.port
    except (ValueError, AttributeError):
        return None
    page = parse_origin(url)
    if page is None:
        return None
    scheme, host = page
    if ":" in host:
        host = "[" + host + "]"
    default = {"http": 80, "https": 443}[scheme]
    return f"{scheme}://{host}" + (f":{port}" if port and port != default
                                   else "")
