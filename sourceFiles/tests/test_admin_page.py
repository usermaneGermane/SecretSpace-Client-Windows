"""
Server admin moved to the server's own web page (DESIGN-ADMIN-WEB.md, 5.1).

The app has no admin window any more and never calls the server's admin API
(/v2/admin, which a 5.1 server answers with 410). Settings -> Sync only links
to https://<server>[:port]/admin; these tests check that address and that only
it is handed to the browser (the browser is a stand-in: nothing is opened).

5.1.2: the port is the one the server's /health gives ("admin_port", server
5.1.6; 0 = the page is off; missing = 443), and the button is offered only for
a server that lists the "admin-web" feature.
"""

import ast
import inspect
import os

import pytest

import account_sync
import accounts
import dialogs
from sync_client import SyncError

from test_account_sync import (PW, TOKEN, alice, cheap_argon2,  # noqa: F401
                               device, new_account, server)

SOURCE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ---------------------------------------------------------------------------
# The address

@pytest.mark.parametrize("server_url, page", [
    ("https://10.10.10.3:59872", "https://10.10.10.3/admin"),
    ("https://10.10.10.3:59872/", "https://10.10.10.3/admin"),
    ("https://vault.example.org:59872/some/path?x=1",
     "https://vault.example.org/admin"),
    ("http://192.168.1.5:59872", "https://192.168.1.5/admin"),   # always https
    ("HTTPS://Vault.Example.ORG:59872", "https://vault.example.org/admin"),
    ("  https://host.lan:59872  ", "https://host.lan/admin"),
    ("https://[fd00::5]:59872", "https://[fd00::5]/admin"),
    ("https://user:pw@host.lan:59872", "https://host.lan/admin"),  # no login
])
def test_the_admin_page_is_https_on_the_servers_host(server_url, page):
    assert account_sync.admin_page_url(server_url) == page


def test_the_default_admin_port_is_443():
    assert account_sync.ADMIN_PAGE_PORT == 443
    assert account_sync.admin_page_url("https://h:59872", 443) == \
        "https://h/admin"


def test_another_admin_port_is_in_the_address():
    assert account_sync.admin_page_url("https://h:59872", 8443) == \
        "https://h:8443/admin"
    assert account_sync.admin_page_url("https://[fd00::5]:59872", 8443) == \
        "https://[fd00::5]:8443/admin"


@pytest.mark.parametrize("server_url", ["", None, "   ", "https://", "nohost",
                                        "https://:59872"])
def test_no_host_no_address(server_url):
    assert account_sync.admin_page_url(server_url) is None


@pytest.mark.parametrize("port", [0, -1, 65536, "x", None])
def test_a_bad_port_gives_no_address(port):
    assert account_sync.admin_page_url("https://h:59872", port) is None


# ---------------------------------------------------------------------------
# The button

class FakeAccount:
    def __init__(self, server, features=("admin-web",), port=None):
        self.server = server
        self.server_features = None if features is None else list(features)
        self.server_admin_port = port


class FakeApp:
    def __init__(self, server, features=("admin-web",), port=None):
        self.account = FakeAccount(server, features, port)
        self.toasts = []

    def toast(self, message, kind="info"):
        self.toasts.append((message, kind))


def test_the_button_opens_only_the_admin_page():
    opened = []
    app = FakeApp({"url": "https://10.0.0.7:59872", "ca_file": "x.pem"})
    assert dialogs.open_server_admin_page(
        app, opener=lambda link: opened.append(link) or True)
    assert opened == ["https://10.0.0.7/admin"]
    assert app.toasts == []


def test_the_button_uses_the_default_browser(monkeypatch):
    import webbrowser
    opened = []
    monkeypatch.setattr(webbrowser, "open",
                        lambda link, *a, **k: opened.append(link) or True)
    assert dialogs.open_server_admin_page(
        FakeApp({"url": "https://host.lan:59872"}))
    assert opened == ["https://host.lan/admin"]


@pytest.mark.parametrize("server", [None, {}, {"url": ""},
                                    {"url": "javascript:alert(1)"},
                                    {"url": "file:///C:/Windows"}])
def test_nothing_is_opened_without_a_server_host(server):
    opened = []
    app = FakeApp(server)
    assert not dialogs.open_server_admin_page(
        app, opener=lambda link: opened.append(link) or True)
    assert opened == []
    assert app.toasts and app.toasts[0][1] == "warn"


def test_a_browser_that_does_not_start_is_said():
    app = FakeApp({"url": "https://h:59872"})
    assert not dialogs.open_server_admin_page(app, opener=lambda link: False)
    assert app.toasts == [("Could not open the server's admin page", "warn")]


def test_the_button_is_only_there_with_a_server():
    """In Settings -> Sync and server, the row is in the branch for an
    account on a server, next to the other server rows."""
    source = inspect.getsource(dialogs._sync_section)
    on_server = source.index("if server:")
    otherwise = source.index("Not on a server yet")
    button = source.index("open_server_admin_page(app)")
    assert on_server < button < otherwise
    assert "Open server admin page" in source


# ---------------------------------------------------------------------------
# The admin window and the admin API are gone

def _app_sources():
    for name in sorted(os.listdir(SOURCE)):
        if name.endswith(".py"):
            with open(os.path.join(SOURCE, name), encoding="utf-8") as f:
                yield name, f.read()


def test_no_admin_window():
    assert not os.path.exists(os.path.join(SOURCE, "admin_ui.py"))
    for name, text in _app_sources():
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert all(a.name != "admin_ui" for a in node.names), name
            if isinstance(node, ast.ImportFrom):
                assert node.module != "admin_ui", name


def test_no_code_calls_the_old_admin_api():
    for name, text in _app_sources():
        assert "/v2/admin" not in text, name
        assert "v2/admin" not in text.replace(" ", ""), name
    for gone in ("admin_session", "has_admin", "admin_status",
                 "admin_accounts", "admin_log", "FEATURE_ADMIN"):
        assert not hasattr(account_sync.AccountServer, gone), gone
        assert not hasattr(account_sync, gone), gone


# ---------------------------------------------------------------------------
# Kept from the admin window's tests: what sync tells the account

def test_accounts_know_their_server_features_only_once_asked(device):  # noqa: F811
    account = new_account().save()
    assert account.server_features is None
    assert accounts.unlock("alice", PW).server_features is None


# ---------------------------------------------------------------------------
# The admin page's port from /health (server 5.1.6), and the "admin-web" gate

@pytest.mark.parametrize("health, port", [
    ({}, 443),                                  # older than 5.1.6: 443
    ({"admin_port": 443}, 443),
    ({"admin_port": 8443}, 8443),
    ({"admin_port": 0}, 0),                     # the page is off
    ({"admin_port": None}, 443),
    ({"admin_port": "8443"}, 443),              # not a port: as if unsaid
    ({"admin_port": True}, 443),
    ({"admin_port": -1}, 443),
    ({"admin_port": 65536}, 443),
    (None, 443),
])
def test_the_admin_port_comes_from_health(health, port):
    assert account_sync.admin_port_of(health) == port


@pytest.mark.parametrize("features, port, state, link", [
    (None, None, "unknown", None),
    ([], None, "none", None),
    (["vaults", "admin"], 8443, "none", None),  # "admin" is the old API
    (["admin-web"], None, "open", "https://h/admin"),
    (["admin-web"], 443, "open", "https://h/admin"),
    (["admin-web"], 8443, "open", "https://h:8443/admin"),
    (["admin-web"], 0, "off", None),
])
def test_what_settings_offers(features, port, state, link):
    account = FakeAccount({"url": "https://h:59872"}, features, port)
    assert account_sync.admin_page(account) == (state, link)


def test_the_button_opens_the_page_on_the_servers_port():
    opened = []
    app = FakeApp({"url": "https://10.0.0.7:59872"}, port=8443)
    assert dialogs.open_server_admin_page(
        app, opener=lambda link: opened.append(link) or True)
    assert opened == ["https://10.0.0.7:8443/admin"]


def test_an_admin_page_that_is_off_opens_nothing():
    opened = []
    app = FakeApp({"url": "https://h:59872"}, port=0)
    assert not dialogs.open_server_admin_page(
        app, opener=lambda link: opened.append(link) or True)
    assert opened == []
    assert app.toasts == [(dialogs.ADMIN_PAGE_OFF_TEXT, "warn")]


def test_a_server_without_admin_web_opens_nothing():
    opened = []
    app = FakeApp({"url": "https://h:59872"}, features=["vaults", "admin"])
    assert not dialogs.open_server_admin_page(
        app, opener=lambda link: opened.append(link) or True)
    assert opened == []
    assert "no admin page" in app.toasts[0][0]


def test_not_asked_since_the_unlock_the_button_asks_first():
    opened, asked = [], []
    app = FakeApp({"url": "https://h:59872"}, features=None)

    def ask(account):
        asked.append(account)
        account.server_features = ["admin-web"]
        account.server_admin_port = 9443

    assert dialogs.open_server_admin_page(
        app, opener=lambda link: opened.append(link) or True, ask=ask)
    assert asked == [app.account]
    assert opened == ["https://h:9443/admin"]


def test_a_server_that_cannot_be_asked_opens_nothing():
    opened = []
    app = FakeApp({"url": "https://h:59872"}, features=None)

    def ask(account):
        raise SyncError("unreachable")

    assert not dialogs.open_server_admin_page(
        app, opener=lambda link: opened.append(link) or True, ask=ask)
    assert opened == []
    assert app.toasts[0][1] == "warn"


def test_settings_offers_the_button_only_for_a_server_with_the_page():
    source = inspect.getsource(dialogs._sync_section)
    assert dialogs._SECTION_BUILDERS["Sync and server"] is dialogs._sync_section
    gate = source.index("account_sync.admin_page(app.account)")
    assert gate < source.index("open_server_admin_page(app)")
    assert "ADMIN_PAGE_NONE" in source and "ADMIN_PAGE_OFF" in source
    assert "Admin page is off" in source


# ---------------------------------------------------------------------------
# Against the real server copy: what a sync keeps on the account

def test_a_sync_keeps_the_features_and_the_admin_port(server, alice):  # noqa: F811
    assert alice.server_features is None
    account_sync.logged_in(alice).logout()
    assert account_sync.FEATURE_ADMIN_WEB in alice.server_features
    # The copy in sync_server/ (5.1.7) says "admin_port": 0 here: its page
    # was never started.
    assert alice.server_admin_port == 0
    assert account_sync.admin_page(alice) == ("off", None)


def test_a_server_that_does_not_say_its_admin_port(server, alice,  # noqa: F811
                                                   monkeypatch):
    """A server older than 5.1.6 leaves the field out: 443."""
    real = account_sync.AccountServer.health

    def without(self):
        found = dict(real(self))
        found.pop("admin_port", None)
        return found
    monkeypatch.setattr(account_sync.AccountServer, "health", without)
    account_sync.logged_in(alice).logout()
    assert alice.server_admin_port == 443
    state, link = account_sync.admin_page(alice)
    assert (state, link) == ("open", "https://127.0.0.1/admin")


def test_a_server_that_says_its_admin_port(server, alice, monkeypatch):  # noqa: F811
    real = account_sync.AccountServer.health
    for port, expected in ((8443, ("open", "https://127.0.0.1:8443/admin")),
                           (0, ("off", None))):
        monkeypatch.setattr(account_sync.AccountServer, "health",
                            lambda self, p=port: dict(real(self), admin_port=p))
        account_sync.logged_in(alice).logout()
        assert alice.server_admin_port == port
        assert account_sync.admin_page(alice) == expected


def test_asking_without_logging_in_keeps_both(server, alice, monkeypatch):  # noqa: F811
    real = account_sync.AccountServer.health
    monkeypatch.setattr(account_sync.AccountServer, "health",
                        lambda self: dict(real(self), admin_port=7443))
    features = account_sync.server_features(alice)
    assert account_sync.FEATURE_ADMIN_WEB in features
    assert alice.server_features == features
    assert alice.server_admin_port == 7443
