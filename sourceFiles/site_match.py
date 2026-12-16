"""
Which entries belong to the web site a login form is on, for browser
autofill. The rules of the Android app's Matching.kt (its site part), so an
entry is offered on the same sites on the phone and on the PC:

* an entry's web address decides: the same host, or one a subdomain of the
  other (www.bank.example and bank.example, login.bank.example);
* "www." is ignored, and so are the port and the path;
* an entry without a web address is never offered on a site.

What the PC adds, because a browser tells it more than Android's autofill:

* the page's scheme: http:// only when the entry's own address is http://
  (an entry without a scheme counts as https);
* only a web address counts: an entry whose address is ssh://, sftp://,
  rdp:// or any other scheme but http(s) is never offered on a page, not
  even one on the same host or IP address;
* an IP address matches only itself, never as a "subdomain" of another one.

The site always comes from the browser (the tab's or the frame's address),
never from the page's content.
"""

import ipaddress
import re
from urllib.parse import urlsplit

_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
#: What java.net.URI (the Android rules) does not take in an address.
_NOT_IN_URI = re.compile(r"[\s<>\"{}|\\^`]")
#: A host name as java.net.URI reads one; anything else has no host there.
_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?$")


def host_of(url) -> "str | None":
    """The host of an entry's web address, lower case, without "www."; None
    when there is none."""
    text = (url or "").strip()
    if not text or _NOT_IN_URI.search(text) or not text.isascii():
        return None
    with_scheme = text if _SCHEME.match(text) else "https://" + text
    try:
        host = urlsplit(with_scheme).hostname
    except ValueError:
        return None
    if not host or not (_HOST.match(host) or _is_ip(host)):
        return None
    host = host.lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host or None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def same_site(entry_host: str, domain: str) -> bool:
    d = domain.lower().rstrip(".")
    if d.startswith("www."):
        d = d[4:]
    if _is_ip(entry_host) or _is_ip(d):
        return entry_host == d
    return (entry_host == d or d.endswith("." + entry_host)
            or entry_host.endswith("." + d))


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
        host = parts.hostname
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    return scheme, host.lower().rstrip(".")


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
