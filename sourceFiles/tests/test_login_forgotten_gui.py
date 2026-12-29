"""
6.0, what the user sees when a server says that it does not know the
account's login any more (account_sync.LoginForgotten): one question, with
buttons that say what they do, wherever a login is made by hand -- and none
at an unlock, where nobody asked for one.

The real dialogs on a withdrawn window, against the real server.
"""

import pytest

import account_sync
import account_sync_ui

gui = pytest.importorskip("gui", reason="needs tkinter (bundled with Python)")
import widgets  # noqa: E402

from test_account_sync import PW, TOKEN, cheap_argon2  # noqa: E402,F401
from test_check_members import look  # noqa: E402,F401
from test_list_speed import root, app, list_height, pump  # noqa: E402,F401
from test_login_signature import server  # noqa: E402,F401
from test_new_look import everything, frame_modal, labels  # noqa: E402,F401


@pytest.fixture
def window(app, server, monkeypatch, frame_modal):              # noqa: F811
    """The app with its account on the server, which has lost the login."""
    def at_once(app, work, done, on_error):
        try:
            got = work()
        except Exception as e:                  # noqa: BLE001 - as the real one
            return on_error(e)
        done(got)
    monkeypatch.setattr(account_sync_ui, "_in_background", at_once)
    monkeypatch.setattr(app, "_fit_modal", lambda top: None)
    app.kit = app.account.secret_key_text
    account_sync.connect(app.account, server.url, "", TOKEN)
    server.edit(login_public=None)
    app.asked, app.answer, app.toasts = [], True, []

    def confirm(title, message, danger=True, ok_text=None, cancel_text=None,
                enter_confirms=True):
        assert not enter_confirms
        app.asked.append((title, message, danger, ok_text, cancel_text))
        return app.answer
    monkeypatch.setattr(app, "_confirm", confirm)
    monkeypatch.setattr(app, "toast",
                        lambda m, kind="info": app.toasts.append((m, kind)))
    app.modals = frame_modal
    return app


def press(top, text):
    button = next(b for b in everything(top)
                  if isinstance(b, gui.ctk.CTkButton)
                  and b.cget("text") == text)
    button.invoke()


def entries(top):
    return [e for e in everything(top) if isinstance(e, gui.ctk.CTkEntry)]


def the_question(window):
    assert len(window.asked) == 1
    title, message, danger, ok_text, cancel_text = window.asked[0]
    assert title == "The server has forgotten this login"
    assert "put back a backup from before the update to 6.0" in message
    assert danger is True and ok_text == "Register again" and not cancel_text
    return True


def test_sync_asks_and_goes_on(window, server):
    account_sync_ui.run_sync(window)
    assert the_question(window) and server.record()["login_public"]
    assert window.toasts[-1][0].startswith("Synced") and not window._syncing


def test_cancel_changes_nothing(window, server):
    window.answer = False
    account_sync_ui.run_sync(window)
    assert the_question(window) and "login_public" not in server.record()
    assert window.toasts[-1] == ("Not synced: the server does not know this "
                                 "account's login any more", "warn")
    assert not window._syncing


def test_a_yes_after_the_account_was_locked_does_nothing(window, server,
                                                         monkeypatch):
    def locked_meanwhile(*_a, **_k):
        window._session += 1
        return True
    monkeypatch.setattr(window, "_confirm", locked_meanwhile)
    account_sync_ui.run_sync(window)
    assert "login_public" not in server.record()


def test_nothing_is_asked_at_unlock(window, server):
    account_sync_ui.run_sync(window, offline_hint="Not synced")
    assert not window.asked and "login_public" not in server.record()
    text, kind = window.toasts[-1]
    assert "Press Sync in the app" in text and kind == "error"
    window.toasts.clear()
    account_sync_ui.check_membership(window)            # quiet, as ever
    assert not window.asked and not window.toasts


@pytest.mark.parametrize("yes", [True, False])
def test_the_sync_settings_ask_too(window, server, yes):
    window.answer = yes
    window.account.set_server(None)
    account_sync_ui.server_dialog(window)
    top = window.modals[-1]
    assert "It needs SecretSpace Server 6.0.0 or newer." in \
        " ".join(l.cget("text") for l in labels(top))
    entries(top)[0].insert(0, server.url)
    press(top, "Connect & sync")
    assert the_question(window)
    assert bool(window.account.server) is yes
    assert ("login_public" in server.record()) is yes


@pytest.mark.parametrize("yes", [True, False])
def test_so_does_signing_in(window, server, yes, monkeypatch):
    window.answer, opened = yes, []
    monkeypatch.setattr(window, "open_account", lambda *a: opened.append(a))
    monkeypatch.setattr(account_sync_ui, "run_sync", lambda app: None)
    account_sync_ui.sign_in_dialog(window)
    top = window.modals[-1]
    for field, text in zip(entries(top), (server.url, "", "alice", PW)):
        field.insert(0, text)
    press(top, "Sign in")
    assert the_question(window)
    assert bool(opened) is yes and ("login_public" in server.record()) is yes


def test_the_box_has_room_for_its_words(window, root, look, monkeypatch):  # noqa: F811,E501
    """The real box: nothing is cut off, and its buttons say what they do."""
    seen = {}

    def modal(parent, title, w, h, icon_path=None):
        top = gui.ctk.CTkFrame(parent, width=w, height=h)
        top.pm_width = w
        seen["top"] = top
        return top
    monkeypatch.setattr(widgets, "modal", modal)
    monkeypatch.setattr(root, "wait_window", lambda top: None)
    monkeypatch.setattr(window, "_confirm", lambda *a, **k: widgets.confirm(
        root, *a, **k))
    account_sync_ui.ask_register_again(window)
    top = seen["top"]
    root.update_idletasks()
    assert top.pm_buttons == ("Cancel", "Register again")
    width = max(l.winfo_reqwidth() for l in labels(top))
    assert width <= top._apply_widget_scaling(widgets.CONFIRM_WIDTH)
