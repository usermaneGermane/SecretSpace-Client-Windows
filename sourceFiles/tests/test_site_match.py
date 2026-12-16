"""Browser autofill's site matching: the Android rules, and what the PC adds."""

import json
import os

import pytest

import site_match

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures",
                       "site_match_cases.json"), encoding="utf-8") as _f:
    CASES = json.load(_f)


def entry(url, site="Bank"):
    return {"site": site, "url": url}


@pytest.mark.parametrize("url,host", CASES["host_of"])
def test_hosts_are_read_as_the_browser_shows_them(url, host):
    assert site_match.host_of(url) == host


@pytest.mark.parametrize("url,domain,expected,why", CASES["matches"])
def test_the_android_rules_give_the_same_results(url, domain, expected, why):
    host = site_match.host_of(url)
    got = host is not None and site_match.same_site(host, domain)
    assert got == expected, why
    # And as a page of that domain, over https, the browser would give it.
    assert site_match.matches(entry(url), f"https://{domain}/") == expected, why


@pytest.mark.parametrize("url,origin,expected,why", CASES["pc_only"])
def test_what_the_pc_adds(url, origin, expected, why):
    assert site_match.matches(entry(url), origin) == expected, why


def test_the_entry_name_does_not_count():
    assert not site_match.matches(entry("", site="bank.example"),
                                  "https://bank.example/")


@pytest.mark.parametrize("url,origin", [
    ("https://Bank.Example:443/login?x", "https://bank.example"),
    ("http://bank.example:80/", "http://bank.example"),
    ("https://bank.example:8443/", "https://bank.example:8443"),
    ("https://[::1]:8443/", "https://[::1]:8443"),
])
def test_origin_of(url, origin):
    assert site_match.origin_of(url) == origin


@pytest.mark.parametrize("url", [None, "", "file:///x", "about:blank",
                                 "javascript:1", "https://", 7])
def test_no_origin(url):
    assert site_match.origin_of(url) is None


@pytest.mark.parametrize("url", ["ssh://192.168.222.133", "SFTP://h.example",
                                 "rdp://10.0.0.5", " ssh://host "])
def test_a_copy_only_address_is_no_web_address(url):
    assert not site_match.is_web_address(url)


@pytest.mark.parametrize("url", ["", None, "https://a.example", "HTTP://a",
                                 "a.example", "192.168.222.133"])
def test_web_addresses_and_none(url):
    assert site_match.is_web_address(url)


def test_the_host_alone_would_match_so_the_scheme_decides():
    # host_of reads the host of any scheme (the Android rules) and scheme_of
    # says "https" for anything but http://: matches() itself must refuse.
    assert site_match.host_of("ssh://192.168.222.133") == "192.168.222.133"
    assert site_match.scheme_of("ssh://192.168.222.133") == "https"
    for origin in ("https://192.168.222.133/", "https://192.168.222.133:22/",
                   "http://192.168.222.133/"):
        assert not site_match.matches(entry("ssh://192.168.222.133"), origin)
