"""
Server admin moved to the server's own web page (DESIGN-ADMIN-WEB.md, 5.1).

The app has no admin window any more and never calls the server's admin API
(/v2/admin, which a 5.1 server answers with 410). Settings -> Sync only links
to https://<server>/admin; these tests check that address and that only it
is handed to the browser (the browser is a stand-in: nothing is opened).
"""

import ast
import inspect
import os

import pytest

import account_sync
import accounts
import dialogs

from test_account_sync import PW, device, new_account  # noqa: F401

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

class FakeApp:
    def __init__(self, server):
        self.account = type("A", (), {"server": server})()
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
    """In Settings -> Sync, the row is in the branch for an account on a
    server, next to the other server rows."""
    source = inspect.getsource(dialogs.settings_dialog)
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
