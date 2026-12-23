"""Browser autofill's site matching (SEC-55): the saved host or a subdomain of
it, never upwards, never across a public suffix."""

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
def test_hosts_are_read_as_the_browser_gives_them(url, host):
    assert site_match.host_of(url) == host


@pytest.mark.parametrize("url,domain,expected,why", CASES["matches"])
def test_the_basic_cases(url, domain, expected, why):
    host = site_match.host_of(url)
    got = host is not None and site_match.same_site(host, domain)
    assert got == expected, why
    # And as a page of that domain, over https, the browser would give it.
    assert site_match.matches(entry(url), f"https://{domain}/") == expected, why


@pytest.mark.parametrize("url,origin,expected,why", CASES["pc_only"])
def test_what_the_pc_adds(url, origin, expected, why):
    assert site_match.matches(entry(url), origin) == expected, why


@pytest.mark.parametrize("url,origin,expected,why", CASES["subdomains"]
                         + CASES["suffixes"] + CASES["idn"]
                         + CASES["odd_hosts"])
def test_downwards_only_and_never_across_a_suffix(url, origin, expected, why):
    assert site_match.matches(entry(url), origin) == expected, why


# --- the Public Suffix List ----------------------------------------------------
def test_the_bundled_list_is_whole_and_keeps_its_notice():
    with open(site_match.suffix_path(), encoding="utf-8") as f:
        text = f.read()
    assert "Mozilla Public" in text[:200] and "mozilla.org/MPL/2.0" in text[:300]
    found = site_match._suffixes()
    assert {"com", "co.uk", "github.io", "herokuapp.com"} <= found["rules"]
    assert "ck" in found["wildcards"] and "www.ck" in found["exceptions"]
    assert len(found["rules"]) > 8000
    assert all(name.isascii() for names in found.values() for name in names)


@pytest.fixture
def suffix_file(tmp_path, monkeypatch):
    """The list read from a file of the test's own."""
    path = tmp_path / "list.dat"
    monkeypatch.setattr(site_match, "suffix_path", lambda: str(path))
    site_match._suffixes.cache_clear()
    yield path
    site_match._suffixes.cache_clear()


@pytest.mark.parametrize("text", [
    None, "", "com\nuk\nco.uk\n",
    "// ===END ICANN DOMAINS===\ncom\n"])                  # cut off
def test_without_a_whole_list_only_equal_hosts_match(suffix_file, text):
    if text is not None:
        suffix_file.write_text(text, encoding="utf-8")
    login = entry("https://example.com")
    assert site_match.matches(login, "https://example.com/")
    assert not site_match.matches(login, "https://login.example.com/")
    assert site_match.matches(entry("https://10.0.0.1"), "https://10.0.0.1/")


def test_reading_the_list(suffix_file):
    suffix_file.write_text(
        "// a note\n\ncom\n*.wild\n!good.wild\nUPPER.com  the rest is a note\n"
        "// ===END ICANN DOMAINS===\nbücher.com\n"
        "// ===END PRIVATE DOMAINS===\n", encoding="utf-8")
    assert site_match._suffixes() == {
        "rules": {"com", "upper.com", "xn--bcher-kva.com"},
        "wildcards": {"wild"}, "exceptions": {"good.wild"}}
    for host, labels in (("a.com", 1), ("a.b.wild", 2), ("wild", 1),
                         ("x.good.wild", 1), ("a.unknown", 1),
                         ("a.upper.com", 2)):
        assert site_match.suffix_labels(
            host, site_match._suffixes()) == labels, host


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
    # host_of reads the host of any scheme and scheme_of
    # says "https" for anything but http://: matches() itself must refuse.
    assert site_match.host_of("ssh://192.168.222.133") == "192.168.222.133"
    assert site_match.scheme_of("ssh://192.168.222.133") == "https"
    for origin in ("https://192.168.222.133/", "https://192.168.222.133:22/",
                   "http://192.168.222.133/"):
        assert not site_match.matches(entry("ssh://192.168.222.133"), origin)
