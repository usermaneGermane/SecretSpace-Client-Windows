"""
"Log out of this device" (6.0.1): an account on a server leaves this PC only
when nothing is only here, or when the user saw what is and said so.

The real window on a withdrawn root, against the real (test copy of the) sync
server.
"""

import os

import pytest

import account_sync
import account_sync_ui
import accounts
import sync_client

gui = pytest.importorskip("gui", reason="needs tkinter (bundled with Python)")
import dialogs  # noqa: E402
import hello  # noqa: E402
import logout_ui  # noqa: E402

from test_account_sync import PW, cheap_argon2, device, server  # noqa: E402,F401
from test_list_speed import app, list_height, root  # noqa: E402,F401
from test_new_look import everything, frame_modal, labels  # noqa: E402,F401
from test_no_lost_edits import (by_name, edit, elsewhere, names,  # noqa: E402,F401
                                once, on_the_other_device, press, window)
from test_sync_after_change import add, down  # noqa: E402

DONE = ("Logged out. Your account is still on the server.", "info")


@pytest.fixture
def out(window, monkeypatch):                                   # noqa: F811
    """The window with the dialog open, the password typed and the box
    ticked. ``out.asked``: what the second window said."""
    window.asked, window.answer = [], False

    def confirm(title, message, danger=True, ok_text=None, cancel_text=None,
                enter_confirms=True):
        assert danger and ok_text == "Log out anyway" and not enter_confirms
        window.asked.append(message)
        return window.answer
    monkeypatch.setattr(window, "_confirm", confirm)

    def open_it(password=PW, tick=True):
        logout_ui.log_out_dialog(window)
        window.top = window.modals[-1]
        fields = [w for w in everything(window.top)
                  if isinstance(w, gui.ctk.CTkEntry)]
        fields[0].insert(0, password)
        box, = [w for w in everything(window.top)
                if isinstance(w, gui.ctk.CTkCheckBox)]
        if tick:
            box.select()
        press(window.top, "Log out")
    window.log_out = open_it
    return window


def still_here(window):                                         # noqa: F811
    assert accounts.account_exists("alice")
    assert window.account is not None and not window.account.closed
    assert not window._syncing
    # ... and usable:
    add(window, "Afterwards")
    assert "Afterwards" in names(accounts.unlock("alice", PW).load_vault())
    return True


def text_of(top):
    return " ".join(l.cget("text") for l in labels(top))


# --- the setting ------------------------------------------------------------------
def test_the_card_takes_the_place_of_the_danger_zone(window):   # noqa: F811
    window.show_settings("Backup and export")
    text = text_of(window.settings_page.main)
    assert "This device" in text and "Log out of this device" in text
    assert ("Removes “alice” from this PC. The account stays on your server."
            in text)
    assert "Danger zone" not in text and "Delete this account" not in text


def test_an_account_only_here_keeps_what_it_has(app):           # noqa: F811
    app.show_settings("Backup and export")
    text = text_of(app.settings_page.main)
    assert "Danger zone" in text and "Delete this account" in text
    assert "Log out" not in text
    with pytest.raises(ValueError):
        account_sync.log_out(app.account, anyway=True)
    assert accounts.account_exists("alice")


def test_what_the_dialog_says(out, error_boxes):
    out.log_out(tick=False)
    text = (text_of(out.top) + " ".join(error_boxes))
    assert ("This removes the account and its vaults from this PC. They stay "
            "on your server and on your other devices. To come back you sign "
            "in with the server address, your master password and your Secret "
            "Key.") in text
    assert "I have my Secret Key or Emergency Kit" in text
    assert "tick the box" in text and still_here(out)


def test_the_kit_can_be_saved_from_the_dialog(out, monkeypatch):
    saved = []
    monkeypatch.setattr(dialogs, "ask_master_password", lambda *a, **k: True)
    monkeypatch.setattr(dialogs, "_save_kit_file",
                        lambda app, name, key: saved.append((name, key)))
    logout_ui.log_out_dialog(out)
    press(out.modals[-1], "Save kit…")
    assert saved == [("alice", out.account.secret_key_text)]


def test_a_wrong_password_does_nothing(out, monkeypatch, error_boxes):
    monkeypatch.setattr(account_sync_ui, "run_sync",
                        lambda *a, **k: pytest.fail("synced"))
    out.log_out(password="wrong")
    assert "Incorrect master password." in (text_of(out.top) + " ".join(error_boxes))
    assert accounts.account_exists("alice")


# --- everything is on the server --------------------------------------------------------
def test_logged_out(out, monkeypatch):
    """A change not synced yet goes first; then nothing is left here."""
    forgotten = []
    out.browser_guard = type("G", (), {
        "forget": lambda self, name: forgotten.append(name),
        "close": lambda self: None})()
    hello._kept["alice"] = ("x",) * 3
    folder, session = accounts.account_dir("alice"), out._session
    add(out, "Just now")
    out.log_out()
    assert not out.asked
    assert not os.path.exists(folder) and accounts.list_accounts() == []
    assert out.toasts[-1] == DONE
    assert out.account is None and out.master_password is None and not out.vaults
    assert forgotten == ["alice"] and "alice" not in hello._kept
    assert out._session > session and not out._holding
    assert not out.top.winfo_exists() and out.login_error.winfo_exists()
    assert out.auto_sync._job is None
    assert "Just now" in names(on_the_other_device(out))


def test_and_signed_in_again(out, server):                      # noqa: F811
    kit = out.account.secret_key_text
    add(out, "Just now")
    out.log_out()
    account, _ = account_sync.sign_in(server.url, "", "alice", PW, kit)
    assert "Just now" in names(account.load_vault())


def test_a_change_made_during_its_sync_is_not_removed(out, monkeypatch):
    """Saved after the vault went up: the comparison finds it."""
    add(out, "Before")
    once(monkeypatch, accounts.VaultFile, "save_base",
         lambda: add(out, "Slipped in"), after=True)
    out.log_out()
    assert "“Personal”: 1 entry changed here" in out.asked[0]
    assert still_here(out)


# --- something is only here ------------------------------------------------------------------
def test_the_server_is_away(out, monkeypatch):
    add(out, "One")
    add(out, "Two")
    down(monkeypatch)
    out.log_out()
    message, = out.asked
    assert message.startswith("no route.")
    assert "“Personal”: 2 entries changed here" in message
    assert still_here(out)                              # Cancel
    press(out.top, "Log out")                           # and once more
    out.answer = True
    press(out.top, "Log out")
    assert not accounts.account_exists("alice")
    assert out.toasts[-1] == DONE


def test_away_with_nothing_unsynced_asks_as_well(out, monkeypatch):
    """The server did not confirm anything: never taken for "all is there"."""
    down(monkeypatch)
    out.log_out()
    assert "could not check that with your server" in out.asked[0]
    assert still_here(out)


@pytest.mark.parametrize("error", [
    TimeoutError("timed out"), ValueError("odd"), KeyError("revision"),
    sync_client.SyncError("Unexpected reply from the server")])
def test_no_exception_removes_anything(out, monkeypatch, error):
    down(monkeypatch, error)
    out.log_out()
    assert len(out.asked) == 1 and still_here(out)


def test_a_comparison_that_fails_removes_nothing(out, monkeypatch, error_boxes):
    real = account_sync._unsynced_vault

    def fails(account, vault_id, name):
        if vault_id == out.work_id:
            raise OSError("cannot be read")
        return real(account, vault_id, name)
    monkeypatch.setattr(account_sync, "_unsynced_vault", fails)
    out.log_out()
    assert "“Work”: could not be compared" in out.asked[0]
    assert accounts.account_exists("alice")

    def broken(account):
        raise RuntimeError("broken")
    monkeypatch.setattr(account_sync, "unsynced", broken)
    press(out.top, "Log out")
    assert "could not be removed: broken" in (text_of(out.top) + " ".join(error_boxes))
    assert accounts.account_exists("alice") and not out.account.closed


def test_a_vault_that_failed(out, monkeypatch):
    real = account_sync.AccountSync.prepare

    def prepare(self, data=None):
        if self.file.hex == out.work_id:
            raise sync_client.SyncError("it is damaged")
        return real(self, data)
    monkeypatch.setattr(account_sync.AccountSync, "prepare", prepare)
    edit(out.vaults[out.work_id], "Work 1", password="mine")
    out._save()
    add(out, "One")                                     # this one arrives
    out.log_out()
    message, = out.asked
    assert "“Work” was not synced: it is damaged" in message
    assert "“Work”: 1 entry changed here" in message
    assert "“Personal”" not in message
    assert still_here(out)


def test_a_cancelled_question(out, monkeypatch):
    elsewhere(out, lambda d: edit(d, "Personal 1", password="theirs"))
    edit(out.vault, "Personal 1", password="mine")
    out._save()
    asked = []
    monkeypatch.setattr(account_sync_ui, "conflict_dialog",
                        lambda *a, **k: asked.append(1))        # None: closed
    out.log_out()
    assert asked and "Sync cancelled" in out.asked[0]
    assert "“Personal”: 1 entry changed here" in out.asked[0]
    assert still_here(out)
    # Answered this time: everything goes up and the account leaves.
    monkeypatch.setattr(account_sync_ui, "conflict_dialog",
                        lambda app, result, where="": {
                            c.id: "local" for c in result.conflicts})
    press(out.top, "Log out")
    assert len(out.asked) == 1 and not accounts.account_exists("alice")


def test_a_vault_that_is_not_on_the_server_any_more(out):
    session = account_sync.logged_in(out.account)
    session.delete_vault(out.work_id)
    session.logout()
    out.log_out()
    assert "“Work”: not on the server any more, 4 entries" in out.asked[0]
    assert still_here(out)


def test_closing_the_dialog_during_the_sync(out, monkeypatch):
    add(out, "One")
    once(monkeypatch, account_sync.AccountServer, "put_vault",
         lambda: out.top.destroy())
    real = out._modal

    def modal(*a):
        out.top = real(*a)
        return out.top
    monkeypatch.setattr(out, "_modal", modal)
    logout_ui.log_out_dialog(out)
    fields = [w for w in everything(out.top)
              if isinstance(w, gui.ctk.CTkEntry)]
    fields[0].insert(0, PW)
    next(w for w in everything(out.top)
         if isinstance(w, gui.ctk.CTkCheckBox)).select()
    press(out.top, "Log out")
    assert not out.asked and still_here(out)


def test_a_late_sync_does_not_bring_the_account_back(out):
    """One that was still running when the account left (locked and opened
    again in between) writes nothing."""
    late = out.account
    session = account_sync.AccountSync(late)
    add(out, "One")
    session.prepare(None)
    out.answer = True
    out.log_out()
    assert not accounts.account_exists("alice")
    with pytest.raises(accounts.AccountClosed):
        session.commit(None)
    with pytest.raises(OSError):
        late.change_info(sync_on_unlock=True)
    assert not os.path.exists(accounts.account_dir("alice"))
    session.close()


def test_many_vaults_are_not_all_named():
    left = [account_sync.Unsynced(str(i), f"Vault {i}",
                                  account_sync.NOT_THERE, i)
            for i in range(20)]
    text = logout_ui.only_here_text("", left)
    assert "“Vault 1”: not on the server, 1 entry\n" in text
    assert "Vault 9" not in text and "and 12 more vaults" in text
