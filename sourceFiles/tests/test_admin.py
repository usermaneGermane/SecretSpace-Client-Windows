"""
The server admin window (DESIGN-ADMIN.md): the client's admin calls against
the test copy of the server, the server's refusals as the app passes them
on, the feature check, and the plain helpers of admin_ui.py (no window is
opened here).

alice is the admin (as ``secretspace-setup admin add alice`` makes her on
the server); bob is an ordinary account on the same server.
"""

import os
import sys
import time
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "sync_server"))

import account_sync                                             # noqa: E402
import accounts                                                 # noqa: E402
import admin_ui                                                 # noqa: E402
import secretspace_server                                       # noqa: E402
from account_sync import LoginFailed                            # noqa: E402
from sync_client import Conflict409, SyncError                  # noqa: E402

from test_account_sync import (PW, TOKEN, alice, cheap_argon2,  # noqa: F401,E402
                               device, new_account, server)
from test_account_sharing import bob, share, team, with_server  # noqa: F401,E402
from test_account_vaults import sync_all                        # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def make_admins(server, *names):
    """What `sudo secretspace-setup admin add NAME` does on the server."""
    secretspace_server.AccountStore(server.store.root).set_admins(list(names))


def as_admin(account, work):
    session = account_sync.admin_session(account)
    try:
        return work(session)
    finally:
        session.logout()


def without_admin(monkeypatch):
    """The server answers /health as one from before 2.5.0 / 2.4.0."""
    real = account_sync.AccountServer.health

    def health(self):
        found = dict(real(self))
        found["features"] = [f for f in found.get("features", []) if f != "admin"]
        return found
    monkeypatch.setattr(account_sync.AccountServer, "health", health)


@pytest.fixture
def admin(server, alice, bob):                      # noqa: F811
    """alice is the server's admin; bob is not. Device a (alice's)."""
    make_admins(server, "alice")
    return alice


# ---------------------------------------------------------------------------
# A. The feature check
# ---------------------------------------------------------------------------
def test_the_server_says_it_has_the_admin_api(server, alice):     # noqa: F811
    session = account_sync.logged_in(alice)
    try:
        assert session.has_admin()
    finally:
        session.logout()
    assert account_sync.FEATURE_ADMIN in alice.server_features


def test_the_features_are_asked_without_logging_in(server, alice):  # noqa: F811
    store = secretspace_server.AccountStore(server.store.root)
    before = len(store.login_log(50))
    alice.server_features = None
    assert "admin" in account_sync.server_features(alice)
    assert "admin" in alice.server_features
    assert len(store.login_log(50)) == before          # no login line


def test_a_server_without_the_admin_api_is_too_old(server, alice,   # noqa: F811
                                                   monkeypatch):
    make_admins(server, "alice")
    without_admin(monkeypatch)
    with pytest.raises(SyncError) as found:
        account_sync.admin_session(alice)
    assert str(found.value) == account_sync.ADMIN_TOO_OLD
    assert "2.5.0 (Linux) / 2.4.0 (Windows)" in str(found.value)
    assert "admin" not in account_sync.server_features(alice)
    enabled, hint = admin_ui.admin_button_state(alice.server_features)
    assert enabled is False and hint == account_sync.ADMIN_TOO_OLD


def test_the_settings_button_follows_the_features():
    assert admin_ui.admin_button_state(None)[0] is None
    assert admin_ui.admin_button_state(["vaults", "admin"]) == (
        True, admin_ui.SETTINGS_HINT)
    assert admin_ui.admin_button_state(["vaults", "sharing"])[0] is False
    assert admin_ui.admin_button_state([])[0] is False


# ---------------------------------------------------------------------------
# B. Who may: the server's refusals, word for word
# ---------------------------------------------------------------------------
def test_admin_off_says_how_to_turn_it_on(server, alice):        # noqa: F811
    with pytest.raises(SyncError) as found:
        as_admin(alice, lambda s: s.admin_status())
    assert "Admin is off on this server" in str(found.value)
    assert "admin add alice" in str(found.value)
    assert not isinstance(found.value, LoginFailed)


def test_an_account_not_on_the_list_is_told_the_command(server, device, admin,
                                                         bob):     # noqa: F811
    device("b")
    for call in (lambda s: s.admin_status(), lambda s: s.admin_accounts(),
                 lambda s: s.admin_signup(), lambda s: s.admin_log(),
                 lambda s: s.admin_new_signup_code(),
                 lambda s: s.admin_set_disabled("alice", True),
                 lambda s: s.admin_delete_account("alice")):
        with pytest.raises(SyncError) as found:
            as_admin(bob, call)
        assert str(found.value) == ("bob is not an admin of this server. On "
                                    "the server: " +
                                    secretspace_server.admin_add_command("bob"))
    device("a")
    assert not any(a["disabled"] for a in as_admin(
        admin, lambda s: s.admin_accounts()))


def test_no_session_is_a_login_failure(server, admin):
    session = account_sync.admin_session(admin)
    session.logout()
    with pytest.raises(LoginFailed):
        session.admin_status()


def test_an_admin_cannot_act_on_their_own_account(server, admin):
    for call in (lambda s: s.admin_set_disabled("alice", True),
                 lambda s: s.admin_set_disabled("alice", False),
                 lambda s: s.admin_delete_account("alice")):
        with pytest.raises(SyncError, match="An admin cannot do that to their "
                                            "own account here."):
            as_admin(admin, call)
    mine = [a for a in as_admin(admin, lambda s: s.admin_accounts())
            if a["username"] == "alice"]
    assert mine and not mine[0]["disabled"]


def test_no_such_account(server, admin):
    with pytest.raises(SyncError, match="There is no such account."):
        as_admin(admin, lambda s: s.admin_set_disabled("nobody", True))
    with pytest.raises(SyncError, match="There is no such account."):
        as_admin(admin, lambda s: s.admin_delete_account("nobody"))


# ---------------------------------------------------------------------------
# C. Status and accounts
# ---------------------------------------------------------------------------
def test_status(server, admin):
    status = as_admin(admin, lambda s: s.admin_status())
    assert status["version"] == secretspace_server.SERVER_VERSION
    assert status["accounts"] == 2
    assert status["vaults"] >= 1                  # bob's synced personal vault
    assert status["admins"] == ["alice"]
    assert status["signup_open"] is True
    assert status["tls"] == {"on": False}
    assert status["disk"]["total"] >= status["disk"]["free"] > 0
    assert status["started_at"]
    sections = dict(admin_ui.status_sections(status))
    assert list(sections) == ["Server", "Storage", "HTTPS", "Sign-up and admins"]
    facts = {label: (value, style) for rows in sections.values()
             for label, value, style in rows}
    assert facts["Version"][0] == "SecretSpace Server " + (status["version"] or "?")
    assert facts["Accounts"][0] == "2"
    assert facts["Admins"][0] == "alice"
    assert facts["HTTPS"][1] == "warn" and "http://" in facts["HTTPS"][0]
    assert facts["Sign-up"][0].startswith("Open")
    assert " free of " in facts["Disk"][0]
    assert facts["Oldest app it takes"][0] == "Android 5.0.0  ·  Ios 5.0.0  ·  Linux 5.0.0  ·  Windows 5.0.0"


def test_status_with_https_shows_the_certificate(server, admin, tmp_path):
    from test_https import OPENSSL, certificate
    if OPENSSL is None:
        pytest.skip("no openssl here")
    cert, _ = certificate(str(tmp_path))
    server.tls_cert = cert
    status = as_admin(admin, lambda s: s.admin_status())
    assert status["tls"]["on"] is True and len(status["tls"]["sha256"]) == 64
    facts = {label: (value, style) for _, rows in admin_ui.status_sections(status)
             for label, value, style in rows}
    assert facts["HTTPS"] == ("On", None)
    # The certificate is good for 30 days: that is the warning's limit.
    assert facts["Certificate"][0].startswith("Valid until ")
    assert facts["SHA-256"][1] == "mono"
    assert facts["SHA-256"][0].replace(":", "").replace("\n", "") == \
        status["tls"]["sha256"].upper()


def test_the_account_list(server, admin, team):              # noqa: F811
    found = {a["username"]: a for a in as_admin(admin, lambda s: s.admin_accounts())}
    assert set(found) == {"alice", "bob"}
    assert found["alice"]["admin"] and not found["bob"]["admin"]
    assert found["alice"]["vaults"] == 2 and found["bob"]["vaults"] == 2   # + Team
    assert found["bob"]["bytes"] > 0 and found["bob"]["last_login"]
    assert not found["bob"]["disabled"]
    assert admin_ui.account_marks(found["alice"], "alice") == "You  ·  admin"
    assert admin_ui.account_marks(found["bob"], "alice") == ""
    line = admin_ui.account_line(found["bob"])
    assert "2 vaults" in line and "last login " in line and "never" not in line


def test_disable_ends_the_sessions_and_enable_lets_in_again(server, device,
                                                            admin, bob):  # noqa: F811
    device("b")
    bobs = account_sync.logged_in(bob)            # a session from before
    device("a")
    as_admin(admin, lambda s: s.admin_set_disabled("bob", True))
    with pytest.raises(LoginFailed):
        bobs.me()
    device("b")
    with pytest.raises(LoginFailed):
        account_sync.logged_in(bob)
    device("a")
    listed = {a["username"]: a for a in as_admin(admin, lambda s: s.admin_accounts())}
    assert listed["bob"]["disabled"]
    assert admin_ui.account_marks(listed["bob"], "alice") == "Disabled"
    as_admin(admin, lambda s: s.admin_set_disabled("bob", False))
    device("b")
    with_server(bob, lambda s: s.me())            # logs in again
    device("a")
    events = as_admin(admin, lambda s: s.admin_log())["events"]
    done = [(e["event"], e.get("account")) for e in events
            if e["event"].startswith("admin_")]
    assert done[:2] == [("admin_enable", "bob"), ("admin_disable", "bob")]


def test_delete_takes_the_account_out_of_shared_vaults(server, device, admin,
                                                       team):    # noqa: F811
    _, bob_account, vault_id = team
    done = as_admin(admin, lambda s: s.admin_delete_account("bob"))
    assert done == {"vaults_deleted": 1, "vaults_left": 1}
    members = with_server(admin, lambda s: s.members(vault_id))
    assert "bob" not in str(members)
    names = [a["username"] for a in as_admin(admin, lambda s: s.admin_accounts())]
    assert names == ["alice"]
    device("b")
    with pytest.raises(LoginFailed):
        account_sync.logged_in(bob_account)


def test_the_only_owner_of_a_shared_vault_is_not_deleted(server, device, admin,
                                                         bob):   # noqa: F811
    device("b")
    vault_id = bob.create_vault("Bobs").hex
    sync_all(bob)
    share(bob, vault_id, "alice")
    device("a")
    with pytest.raises(Conflict409) as found:
        as_admin(admin, lambda s: s.admin_delete_account("bob"))
    assert str(found.value) == (
        "bob is the only owner of 1 shared vault(s) with other members. Make "
        "one of those members an owner first (Members, on a device of bob), "
        "then delete the account.")
    names = [a["username"] for a in as_admin(admin, lambda s: s.admin_accounts())]
    assert "bob" in names


# ---------------------------------------------------------------------------
# D. The sign-up code
# ---------------------------------------------------------------------------
def test_the_sign_up_code_is_the_token_until_one_is_made(server, device, admin):
    first = as_admin(admin, lambda s: s.admin_signup())
    assert first == {"open": True, "code": TOKEN, "source": "token"}
    assert "server's token" in admin_ui.signup_source_text(first)

    made = as_admin(admin, lambda s: s.admin_new_signup_code())
    assert made["open"] and made["source"] == "admin"
    assert made["code"] != TOKEN and len(made["code"]) >= 16
    assert admin_ui.signup_source_text(made).startswith("Set here")
    assert as_admin(admin, lambda s: s.admin_signup()) == made

    device("c")
    carol = new_account("carol").save()
    with pytest.raises(LoginFailed, match="did not accept that token"):
        account_sync.connect(carol, server.url, "", TOKEN)
    assert account_sync.connect(carol, server.url, "", made["code"]) == "created"


def test_a_new_code_does_not_touch_existing_accounts(server, device, admin,
                                                     bob):       # noqa: F811
    as_admin(admin, lambda s: s.admin_new_signup_code())
    device("b")
    sync_all(bob)                                 # bob syncs as before


def test_sign_up_turned_off(server, device, admin):
    off = as_admin(admin, lambda s: s.admin_close_signup())
    assert off == {"open": False, "code": "", "source": "admin"}
    assert as_admin(admin, lambda s: s.admin_status())["signup_open"] is False
    assert admin_ui.signup_source_text(off).startswith("Sign-up is off")
    device("c")
    carol = new_account("carol").save()
    for code in (TOKEN, "some-other-code-that-is-long"):
        with pytest.raises(SyncError, match="Sign-up is closed on this server"):
            account_sync.connect(carol, server.url, "", code)
    device("a")
    again = as_admin(admin, lambda s: s.admin_new_signup_code())
    assert again["open"] and again["code"]
    events = [e["event"] for e in as_admin(admin, lambda s: s.admin_log())["events"]]
    assert events.index("admin_signup_new") < events.index("admin_signup_off")


# ---------------------------------------------------------------------------
# E. The log
# ---------------------------------------------------------------------------
def test_the_log_is_newest_first_and_limited(server, admin):
    as_admin(admin, lambda s: s.admin_set_disabled("bob", True))
    log = as_admin(admin, lambda s: s.admin_log(50))
    # Newest: the login of this very call, then the disable before it.
    assert [(e["event"], e["by"]) for e in log["events"][:2]] == [
        ("login", "alice"), ("admin_disable", "alice")]
    stamps = [e["at"] for e in log["events"]]
    assert stamps == sorted(stamps, reverse=True)
    assert any("/v2/admin/" in line for line in log["access"])
    assert not any("?limit" in line for line in log["access"])
    one = as_admin(admin, lambda s: s.admin_log(1))
    assert len(one["events"]) == 1 and len(one["access"]) == 1
    rows = admin_ui.event_rows(log["events"])
    assert rows[1][1] == ("alice (admin) disabled the account bob   ·   "
                          "from 127.0.0.1")
    text = admin_ui.access_text(log["access"])
    assert "POST /v2/admin/accounts/bob/disable" in text and "Z " not in text


# ---------------------------------------------------------------------------
# F. The window's session
# ---------------------------------------------------------------------------
def test_the_window_logs_in_once_and_out_at_the_end(server, admin):
    logins = []

    def login(account):
        logins.append(account.username)
        return account_sync.admin_session(account)

    session = admin_ui.AdminSession(admin, login)
    assert session.call(lambda s: s.admin_status())["admins"] == ["alice"]
    session.call(lambda s: s.admin_accounts())
    session.call(lambda s: s.admin_signup())
    assert logins == ["alice"]
    token = session._server.token
    session.close()
    store = secretspace_server.AccountStore(server.store.root)
    for _ in range(100):                         # the logout runs on its own thread
        if store.session_user(token) is None:
            break
        time.sleep(0.02)
    assert store.session_user(token) is None
    with pytest.raises(SyncError, match="closed"):
        session.call(lambda s: s.admin_status())


def test_an_expired_session_is_renewed_once(server, admin):
    logins = []

    def login(account):
        logins.append(1)
        return account_sync.admin_session(account)

    session = admin_ui.AdminSession(admin, login)
    session.call(lambda s: s.admin_status())
    session._server.token = "expired"
    assert session.call(lambda s: s.admin_status())["accounts"] == 2
    assert len(logins) == 2
    session.close()


def test_a_refusal_is_not_retried(server, alice):                # noqa: F811
    logins = []

    def login(account):
        logins.append(1)
        return account_sync.admin_session(account)

    session = admin_ui.AdminSession(alice, login)
    with pytest.raises(SyncError, match="Admin is off"):
        session.call(lambda s: s.admin_status())
    assert len(logins) == 1
    session.close()


# ---------------------------------------------------------------------------
# G. The window's words (plain helpers)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("n,text", [
    (0, "0 B"), (512, "512 B"), (1023, "1023 B"), (1024, "1.0 KB"),
    (1536, "1.5 KB"), (5 * 1024 ** 2, "5.0 MB"), (int(2.5 * 1024 ** 3), "2.5 GB"),
    (3 * 1024 ** 4, "3.0 TB"), (5000 * 1024 ** 4, "5000.0 TB"),
    (None, "unknown"), ("x", "unknown"), (-1, "unknown")])
def test_sizes(n, text):
    assert admin_ui.human_size(n) == text


def test_times():
    assert admin_ui.when("") == "never"
    assert admin_ui.when(None, "not known") == "not known"
    stamp = "2026-11-29T10:00:00Z"
    local = datetime(2026, 11, 29, 10, tzinfo=timezone.utc).astimezone()
    assert admin_ui.when(stamp) == local.strftime("%d %b %Y, %H:%M")


def test_the_certificate_fingerprint_reads_like_a_browsers():
    sha = "ab" * 32
    text = admin_ui.fingerprint_text(sha)
    first, second = text.split("\n")
    assert first == ":".join(["AB"] * 16) + ":" and second == ":".join(["AB"] * 16)
    assert admin_ui.fingerprint_text("") == "unknown"
    assert admin_ui.fingerprint_text("abc") == "ABC"


def test_the_certificates_end():
    now = datetime(2026, 11, 29, tzinfo=timezone.utc)

    def stamp(days):
        return (now + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    assert admin_ui.cert_line({"expires": stamp(400)}, now)[1] is False
    soon = admin_ui.cert_line({"expires": stamp(10)}, now)
    assert soon[1] is True and "10 days left" in soon[0]
    gone = admin_ui.cert_line({"expires": stamp(-1)}, now)
    assert gone[1] is True and "EXPIRED" in gone[0]
    assert admin_ui.cert_line({}, now) == ("Valid until: not known", False)


def test_little_free_disk_is_a_warning():
    rows = dict(admin_ui.status_sections(
        {"disk": {"free": 1, "total": 100}}))["Storage"]
    assert rows[0][2] == "warn"
    rows = dict(admin_ui.status_sections(
        {"disk": {"free": 50, "total": 100}}))["Storage"]
    assert rows[0][2] is None
    rows = dict(admin_ui.status_sections({}))["Storage"]
    assert rows[0][1] == "not known"


def test_your_own_account_is_known_whatever_the_case():
    assert admin_ui.is_me({"username": "Alice"}, "alice")
    assert admin_ui.is_me({"username": "alice"}, "ALICE")
    assert not admin_ui.is_me({"username": "alice2"}, "alice")
    assert not admin_ui.is_me({}, "alice")


def test_delete_needs_the_name_typed_exactly():
    assert admin_ui.delete_confirmed("bob", "bob")
    assert admin_ui.delete_confirmed("  bob ", "bob")
    assert not admin_ui.delete_confirmed("Bob", "bob")
    assert not admin_ui.delete_confirmed("bo", "bob")
    assert not admin_ui.delete_confirmed("", "bob")
    assert not admin_ui.delete_confirmed("", "")


def test_the_delete_message_says_what_goes():
    text = admin_ui.delete_message("bob")
    for part in ("the account itself", "bob's personal vault",
                 "every shared vault that only bob was in",
                 "taken out of the vaults shared with others"):
        assert part in text


def test_the_confirmations_say_what_is_not_touched():
    assert "old code stops working" in admin_ui.NEW_CODE_MESSAGE
    assert "Accounts that already exist are not affected" in admin_ui.NEW_CODE_MESSAGE
    assert "2.x vault sync" in admin_ui.NEW_CODE_MESSAGE
    assert "Nobody can make a new account" in admin_ui.SIGNUP_OFF_MESSAGE


@pytest.mark.parametrize("line,text", [
    ({"event": "login", "by": "bob"}, "bob logged in"),
    ({"event": "login_failed", "by": "bob", "status": 401}, "A login as bob failed"),
    ({"event": "login_failed", "by": "bob", "status": 429},
     "Too many wrong logins as bob: paused"),
    ({"event": "account_created", "by": "bob"}, "bob's account was made"),
    ({"event": "account_recovered", "by": "bob"},
     "bob recovered the account with the recovery phrase"),
    ({"event": "recovery_failed", "by": "bob"},
     "A recovery of bob with a recovery phrase failed"),
    ({"event": "password_changed", "by": "bob"}, "bob changed the master password"),
    ({"event": "account_converted", "by": "bob"},
     "bob's account was converted to the current format"),
    ({"event": "recovery_phrase_changed", "by": "bob"},
     "bob made a new recovery phrase"),
    ({"event": "admin_disable", "by": "alice", "account": "bob"},
     "alice (admin) disabled the account bob"),
    ({"event": "admin_enable", "by": "alice", "account": "bob"},
     "alice (admin) enabled the account bob again"),
    ({"event": "admin_delete", "by": "alice", "account": "bob"},
     "alice (admin) deleted the account bob"),
    ({"event": "admin_signup_new", "by": "alice"},
     "alice (admin) made a new sign-up code"),
    ({"event": "admin_signup_off", "by": "alice"}, "alice (admin) turned sign-up off"),
    ({"event": "something_new", "by": "x"}, "x: something_new"),
    ({}, "?: something happened"),
    ({"event": "login", "by": "bob", "address": "10.0.0.5"},
     "bob logged in   ·   from 10.0.0.5"),
])
def test_log_lines_read_as_sentences(line, text):
    assert admin_ui.describe_event(line) == text


def test_event_rows_keep_the_order_and_skip_junk():
    rows = admin_ui.event_rows([{"event": "login", "by": "b", "at": ""},
                                "junk", {"event": "login", "by": "a"}])
    assert [r[1] for r in rows] == ["b logged in", "a logged in"]
    assert rows[0][0] == "unknown time"


def test_access_lines_get_local_times():
    text = admin_ui.access_text(["2026-11-29T10:00:00Z 1.2.3.4 - \"GET /health "
                                 "HTTP/1.1\" 200 -", "odd line"])
    first, second = text.split("\n")
    local = datetime(2026, 11, 29, 10, tzinfo=timezone.utc).astimezone()
    assert first == local.strftime("%d %b %H:%M:%S") + \
        "  1.2.3.4 - \"GET /health HTTP/1.1\" 200 -"
    assert second == "odd line"
    assert admin_ui.access_text([]) == ""


def test_accounts_know_their_server_features_only_once_asked(device):
    account = new_account().save()
    assert account.server_features is None
    assert accounts.unlock("alice", PW).server_features is None
