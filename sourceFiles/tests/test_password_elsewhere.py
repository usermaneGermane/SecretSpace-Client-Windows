"""
"Changed it on another device?" (6.0.1): after a wrong master password the
login screen offers to fetch the account's new keyset from its own server.

The real window on a withdrawn root, against the real (test copy of the) sync
server.
"""

import json
import os

import pytest

import account_sync
import account_sync_ui
import accounts
import hello
import lockout
import secret_store
import sync_client

gui = pytest.importorskip("gui", reason="needs tkinter (bundled with Python)")

from test_account_sync import PW, cheap_argon2, device, server  # noqa: E402,F401
from test_list_speed import app, list_height, root  # noqa: E402,F401
from test_new_look import everything, frame_modal, labels  # noqa: E402,F401
from test_no_lost_edits import (elsewhere, names, on_the_other_device,  # noqa: E402,F401,E501
                                press, window)
from test_sync_after_change import add  # noqa: E402

NEW = "a new and longer password"
LINK = "Changed it on another device?"


@pytest.fixture(params=["dpapi", "password"])
def scheme(request, monkeypatch):
    """How this device keeps the Secret Key: as Windows does, and under the
    master password, as elsewhere."""
    if request.param == "dpapi":
        if os.name != "nt":
            pytest.skip("Windows only")
    else:
        monkeypatch.setattr(secret_store, "default_scheme",
                            lambda: secret_store.SCHEME_PASSWORD)
    return request.param


@pytest.fixture
def locked(window):                                             # noqa: F811
    """The password was changed on device b, this PC is locked, and has an
    entry it never synced."""
    window.kit = window.account.secret_key_text
    account_sync.set_sync_after_change(window.account, True)
    add(window, "Only here")
    change_elsewhere(window)
    window.lock_vault()
    return window


def change_elsewhere(window):                                   # noqa: F811
    window.device("b")
    account_sync.change_password(window.other, NEW)
    window.device("a")


def try_password(window, password):                             # noqa: F811
    window.password_entry.delete(0, "end")
    window.password_entry.insert(0, password)
    window.unlock_vault()


def offered(window):                                            # noqa: F811
    return bool(window.elsewhere_button.winfo_manager())


def dialog(window, *values):                                    # noqa: F811
    window.elsewhere_button.invoke()
    top = window.modals[-1]
    fields = [w for w in everything(top) if isinstance(w, gui.ctk.CTkEntry)]
    fill_in(fields, values)
    return top, fields


def fill_in(fields, values):
    for box, text in zip(fields, values):
        box.delete(0, "end")
        box.insert(0, text)


def text_of(top):
    return " ".join(l.cget("text") for l in labels(top))


def files(folder):
    found = {}
    for where, _, inside in os.walk(folder):
        for name in inside:
            path = os.path.join(where, name)
            with open(path, "rb") as f:
                found[os.path.relpath(path, folder)] = f.read()
    return found


# --- when it is offered --------------------------------------------------------------
def test_only_after_a_wrong_password(locked):
    assert locked.elsewhere_button.cget("text") == LINK
    assert not offered(locked)
    try_password(locked, "")
    assert not offered(locked)
    try_password(locked, "wrong")
    assert offered(locked)
    locked._pick_login_user("alice")                    # looked away
    assert not offered(locked)


def test_not_for_an_account_that_is_only_here(app):             # noqa: F811
    app.lock_vault()
    try_password(app, "wrong")
    assert "Incorrect master password" in app.login_error.cget("text")
    assert not offered(app)


def test_nothing_is_asked_of_the_server_by_itself(locked, monkeypatch):
    monkeypatch.setattr(sync_client.SyncClient, "_request",
                        lambda *a, **k: pytest.fail("asked the server"))
    try_password(locked, NEW)
    assert offered(locked)
    top, fields = dialog(locked)
    assert len(fields) == (1 if os.name == "nt" else 3)


# --- it works --------------------------------------------------------------------------
def test_the_new_password_opens_the_account(scheme, locked, server):  # noqa: F811
    hello._kept["alice"] = ("x",) * 3
    try_password(locked, NEW)
    top, fields = dialog(locked, NEW, PW)
    text = text_of(top)
    assert "New master password from another device" in text
    assert (f"SecretSpace gets it from your server: {server.url}. This needs "
            "a connection to the server once.") in text
    assert len(fields) == (1 if scheme == "dpapi" else 3)
    press(top, "Unlock")
    assert locked.account is not None and locked.master_password == NEW
    assert not top.winfo_exists() and not locked._syncing
    # What was never synced is still here, and on the server by now.
    assert "Only here" in names(locked.vault)
    assert account_sync.unsynced(locked.account) == []
    assert "Only here" in names(on_the_other_device(locked))
    # Afterwards as after any change of the password.
    assert "alice" not in hello._kept and lockout.failures("alice") == 0
    locked.lock_vault()
    try_password(locked, PW)
    assert locked.account is None
    try_password(locked, NEW)
    assert locked.account is not None


def test_with_the_secret_key_instead_of_the_old_password(locked,
                                                         monkeypatch):
    monkeypatch.setattr(accounts, "secret_needs",
                        lambda name: accounts.OLD_PASSWORD)
    try_password(locked, NEW)
    top, fields = dialog(locked, NEW, "", locked.kit)
    press(top, "Unlock")
    assert locked.account is not None and "Only here" in names(locked.vault)


@pytest.mark.skipif(os.name != "nt", reason="Windows only")
def test_a_secret_key_this_windows_user_cannot_read(locked, monkeypatch, error_boxes):
    def cannot(*_a, **_k):
        raise secret_store.Unavailable("another PC")
    monkeypatch.setattr(secret_store, "unprotect", cannot)
    locked._offer_elsewhere("alice")    # (an unlock asks for the kit first)
    top, fields = dialog(locked, NEW)
    assert len(fields) == 2
    press(top, "Unlock")
    assert "Enter your Secret Key." in (text_of(top) + " ".join(error_boxes))
    fields[1].insert(0, locked.kit)
    press(top, "Unlock")
    assert locked.account is not None


@pytest.mark.parametrize("asks", [accounts.NOTHING, accounts.OLD_PASSWORD])
def test_after_a_recovery_with_a_new_secret_key(window, monkeypatch, asks, error_boxes):  # noqa: F811,E501
    """The other device could not read the Secret Key and made a new one. The
    one stored here is of no use then: the new one can be entered."""
    import recovery
    monkeypatch.setattr(accounts, "secret_needs", lambda name: asks)
    monkeypatch.setattr(accounts, "stored_secret",
                        lambda name, password: window.account_secret)
    window.account_secret = window.account._secret
    add(window, "Only here")
    window.device("b")
    phrase = recovery.NewPhrase(window.other)
    phrase.save()
    opened = recovery.open_with_phrase("alice", phrase.recovery_phrase)
    with monkeypatch.context() as other:
        other.setattr(secret_store, "unprotect", lambda *a: (
            _ for _ in ()).throw(secret_store.Unavailable("no")))
        pending = recovery.prepare(opened, NEW)
    pending.save()
    window.device("a")
    assert pending.new_secret
    window.lock_vault()
    try_password(window, NEW)
    top, fields = dialog(window, NEW, PW)
    press(top, "Unlock")
    assert "does not accept this new master password." in refused(window, error_boxes)
    assert "Secret Key" in (text_of(top) + " ".join(error_boxes))
    fields = [w for w in everything(top) if isinstance(w, gui.ctk.CTkEntry)]
    fields[-1].insert(0, pending.secret_key_text)
    press(top, "Unlock")
    assert window.account is not None and "Only here" in names(window.vault)
    assert account_sync.unsynced(window.account) == []


# --- it does not ------------------------------------------------------------------------
def refused(window, error_boxes):                                       # noqa: F811
    assert window.account is None and window.modals[-1].winfo_exists()
    assert not window._holding
    text = error_boxes[-1]
    assert "Nothing on this PC was changed." in text
    return text


def test_three_ways_to_fail_say_three_things(locked, monkeypatch, server, error_boxes):  # noqa: F811,E501
    monkeypatch.setattr(secret_store, "default_scheme",
                        lambda: secret_store.SCHEME_PASSWORD)
    account = accounts.unlock("alice", PW)
    account.change_info(secret_key=secret_store.protect(
        account._secret, "alice", PW))
    before = files(accounts.account_dir("alice"))
    try_password(locked, NEW)
    top, fields = dialog(locked, "not the new one", PW)
    press(top, "Unlock")
    assert "does not accept this new master password." in refused(locked, error_boxes)
    fill_in(fields, (NEW, "not the old one"))
    failures = lockout.failures("alice")
    press(top, "Unlock")
    assert "The old master password is not right." in refused(locked, error_boxes)
    assert lockout.failures("alice") == failures + 1    # no way to guess it
    fill_in(fields, (NEW, PW))
    with monkeypatch.context() as away:
        def nobody(*_a, **_k):
            raise sync_client.ServerUnreachable("no route")
        away.setattr(sync_client.SyncClient, "_request", nobody)
        press(top, "Unlock")
        assert "Your server cannot be reached." in refused(locked, error_boxes)
    assert files(accounts.account_dir("alice")) == before
    press(top, "Unlock")                                # ... and then it works
    assert locked.account is not None


def test_guessing_the_old_password_is_slowed_down(locked, monkeypatch, error_boxes):
    monkeypatch.setattr(accounts, "secret_needs",
                        lambda name: accounts.OLD_PASSWORD)
    for _ in range(4):
        lockout.record_failure("alice")
    monkeypatch.setattr(account_sync, "sign_in_again",
                        lambda *a: pytest.fail("tried"))
    locked._offer_elsewhere("alice")
    top, _ = dialog(locked, NEW, "guess")
    press(top, "Unlock")
    assert "Too many attempts." in (text_of(top) + " ".join(error_boxes))


def test_a_forgotten_login_asks_as_the_sign_in_does(locked, monkeypatch):
    seen, real = [], account_sync.sign_in_again

    def forgotten(*args):
        seen.append(args[-1])
        if not args[-1]:
            raise account_sync.LoginForgotten()
        return real(*args)
    monkeypatch.setattr(account_sync, "sign_in_again", forgotten)
    answers = [False, True]
    monkeypatch.setattr(account_sync_ui, "ask_register_again",
                        lambda app: answers.pop(0))
    try_password(locked, NEW)
    top, _ = dialog(locked, NEW, PW)
    press(top, "Unlock")
    assert locked.account is None and seen == [False]   # Cancel
    press(top, "Unlock")
    assert locked.account is not None and seen == [False, False, True]


def test_the_server_that_forgot_is_not_believed(locked, server):    # noqa: F811
    """The real check of 6.0 (logins_known), on this path too."""
    path = os.path.join(server.store.root, "_v2", "accounts", "alice.json")
    with open(path, encoding="utf-8") as f:
        record = json.load(f)
    del record["login_public"]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f)
    before = files(accounts.account_dir("alice"))
    with pytest.raises(account_sync.LoginForgotten):
        account_sync.sign_in_again("alice", NEW, PW)
    assert files(accounts.account_dir("alice")) == before


def test_a_connection_that_breaks_after_the_password_was_taken(locked,
                                                               monkeypatch):
    """This PC then has the new password: said as it is, not as a failure."""
    def breaks(*_a, **_k):
        raise sync_client.ServerUnreachable("gone")
    monkeypatch.setattr(account_sync, "reconcile_vaults", breaks)
    try_password(locked, NEW)
    top, _ = dialog(locked, NEW, PW)
    press(top, "Unlock")
    assert locked.account is not None and "Only here" in names(locked.vault)
    assert accounts.unlock("alice", NEW)


def test_in_use_elsewhere(locked, monkeypatch, error_boxes):
    try_password(locked, NEW)
    top, _ = dialog(locked, NEW, PW)
    monkeypatch.setattr(locked, "_hold_account", lambda name: False)
    press(top, "Unlock")
    assert locked.account is None and "in use" in (text_of(top) + " ".join(error_boxes))
