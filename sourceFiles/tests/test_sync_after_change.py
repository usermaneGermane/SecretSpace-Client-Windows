"""
"Sync after every change" (6.0.1): when a sync starts by itself, what it says
(nothing, mostly) and what it never does (ask). And account_sync.unsynced,
which decides whether anything here waits for a sync.

The real window on a withdrawn root, against the real (test copy of the) sync
server; its timers are run by hand.
"""

import os
import time

import pytest

import account_sync
import account_sync_ui
import accounts
import sync_client
import vault

gui = pytest.importorskip("gui", reason="needs tkinter (bundled with Python)")
import auto_sync  # noqa: E402

from test_account_sharing import bob, share, team  # noqa: E402,F401
from test_account_sync import (PW, TOKEN, alice, cheap_argon2, device,  # noqa: E402,F401,E501
                               server)
from test_account_vaults import put_entry, sync_all  # noqa: E402
from test_list_speed import app, list_height, pump, root  # noqa: E402,F401
from test_new_look import everything, frame_modal, labels  # noqa: E402,F401
from test_no_lost_edits import (by_name, edit, elsewhere, names, once,  # noqa: E402,F401,E501
                                on_the_other_device, press, window)


class Timers:
    """root.after, run by hand: only what auto_sync asked for."""

    def __init__(self, root, monkeypatch):                      # noqa: F811
        self.jobs, self._n = {}, 0
        real_after, real_cancel = root.after, root.after_cancel

        def after(delay, call=None, *args):
            if getattr(call, "__self__", None).__class__ is auto_sync.AutoSync:
                self._n += 1
                self.jobs[f"job{self._n}"] = (delay, call)
                return f"job{self._n}"
            return real_after(delay, call, *args) if call else \
                real_after(delay)
        monkeypatch.setattr(root, "after", after)
        monkeypatch.setattr(root, "after_cancel", lambda job: self.jobs.pop(
            job, None) if str(job).startswith("job") else real_cancel(job))

    @property
    def delays(self):
        return [delay for delay, _ in self.jobs.values()]

    def fire(self):
        (job, (_, call)), = self.jobs.items()
        del self.jobs[job]
        call()


@pytest.fixture
def timers(root, monkeypatch):                                  # noqa: F811
    return Timers(root, monkeypatch)


@pytest.fixture
def auto(timers, window):                                       # noqa: F811
    window.timers = timers
    window.syncs, real = [], account_sync_ui.run_sync
    window.press_sync = lambda **k: real(window, **k)
    timers.jobs.clear()
    return window


def add(window, name):                                          # noqa: F811
    vault.add_account(window.vault, name, "me", "x")
    assert window._save()


def down(monkeypatch, error=None):
    def nobody(*_a, **_k):
        raise error or sync_client.ServerUnreachable("no route")
    monkeypatch.setattr(account_sync, "logged_in", nobody)


# --- the setting ---------------------------------------------------------------
def test_it_is_on_unless_turned_off_and_only_with_a_server(alice):  # noqa: F811
    assert "sync_after_change" not in alice.info
    assert account_sync.sync_after_change(alice)
    account_sync.set_sync_after_change(alice, False)
    again = accounts.unlock("alice", PW)
    assert not account_sync.sync_after_change(again)
    account_sync.set_sync_after_change(again, True)
    assert account_sync.sync_after_change(accounts.unlock("alice", PW))
    again.set_server(None)
    assert not account_sync.sync_after_change(again)


def settings(window, section):                                  # noqa: F811
    window.show_settings(section)
    return window.settings_page.main


def test_its_row_in_the_settings(auto):
    page = settings(auto, "Sync and server")
    texts = [l.cget("text") for l in labels(page)]
    at = texts.index("Sync after every change")
    assert texts[at + 1] == "On this PC. Questions wait until you press Sync."
    switches = [w for w in everything(page)
                if isinstance(w, gui.ctk.CTkSwitch)]
    assert [s.get() for s in switches] == [0, 1]
    add(auto, "New")
    switches[1].toggle()
    assert not account_sync.sync_after_change(auto.account)
    assert not auto.timers.jobs                 # nothing waits any more
    switches[1].toggle()                        # on again: what waited goes
    assert auto.timers.delays == [0]


def test_without_a_server_there_is_no_row_and_no_sync(auto):
    auto.account.set_server(None)
    page = settings(auto, "Sync and server")
    assert "Sync after every change" not in [
        l.cget("text") for l in labels(page)]
    add(auto, "New")
    assert not auto.timers.jobs


# --- when ----------------------------------------------------------------------
def test_three_seconds_after_the_last_change(auto):
    add(auto, "One")
    add(auto, "Two")
    assert auto.timers.delays == [3000]
    auto.timers.fire()
    assert {"One", "Two"} <= names(on_the_other_device(auto))
    assert not auto.timers.jobs                 # its own writes start nothing
    assert account_sync.unsynced(auto.account) == []


def test_the_syncs_own_writes_start_none(auto):
    elsewhere(auto, lambda d: vault.add_account(d, "Theirs", "me", "x"))
    auto.press_sync()
    assert "Theirs" in names(auto.vault) and not auto.timers.jobs


def test_a_moved_entry_settles_without_another_round(auto):
    import moves
    entry = by_name(auto.vault, "Personal 2")
    moves.move(auto.vault, auto.vaults[auto.work_id], entry["id"], auto.work_id)
    auto._save()
    auto.timers.fire()                          # deletes the original, too
    assert by_name(auto.vault, "Personal 2") is None
    assert not auto.timers.jobs
    assert account_sync.unsynced(auto.account) == []


def test_a_change_during_a_sync_starts_one_more(auto, monkeypatch):
    add(auto, "One")
    once(monkeypatch, account_sync.AccountServer, "put_vault",
         lambda: (add(auto, "Two"), add(auto, "Three")))
    auto.timers.fire()
    assert auto.timers.delays == [3000]
    assert "Two" not in names(on_the_other_device(auto))
    auto.timers.fire()
    assert {"One", "Two", "Three"} <= names(on_the_other_device(auto))
    assert not auto.timers.jobs


def test_it_waits_for_a_running_sync(auto):
    add(auto, "One")
    auto._syncing = True
    auto.timers.fire()
    assert auto.timers.delays == [auto_sync.LOOK_AGAIN_MS]
    auto._syncing = False
    auto.timers.fire()
    assert not auto.timers.jobs


def test_not_while_a_dialog_is_open(auto):
    add(auto, "One")
    top = gui.ctk.CTkToplevel(auto.root)
    top.withdraw()
    for _ in range(3):
        auto.timers.fire()
        assert auto.timers.delays == [auto_sync.LOOK_AGAIN_MS]
    assert account_sync.unsynced(auto.account)
    top.destroy()
    auto.timers.fire()
    assert account_sync.unsynced(auto.account) == []


def test_a_new_vault_goes_too(auto):
    import vaults_ui
    vaults_ui.vaults_dialog(auto)
    real = vaults_ui._ask_name
    vaults_ui._ask_name = lambda app, *a: a[-1]("Garden") or "Garden"
    try:
        press(auto.modals[-1], "New vault…")
    finally:
        vaults_ui._ask_name = real
    assert auto.timers.delays == [3000]
    auto.timers.fire()
    assert account_sync.unsynced(auto.account) == []


def test_locking_stops_the_clock(auto):
    add(auto, "One")
    auto.lock_vault()
    assert not auto.timers.jobs


def test_it_is_not_activity(auto):
    """The automatic lock runs as before."""
    auto._last_activity = 123.0
    add(auto, "One")
    auto.timers.fire()
    assert auto._last_activity == 123.0


# --- after an unlock -------------------------------------------------------------
def unlock_again(window):                                       # noqa: F811
    account = window.account
    window.lock_vault()
    window.timers.jobs.clear()
    again = accounts.unlock(account.username, PW)
    window._sync_after_unlock = lambda: \
        gui.PasswordManagerGUI._sync_after_unlock(window)
    window.open_account(again, again.load_vault(), PW)


def test_what_was_left_unsynced_goes_after_the_next_unlock(auto):
    add(auto, "Closed too early")
    unlock_again(auto)
    assert not account_sync.sync_on_unlock(auto.account)
    assert auto.timers.delays == [0]
    auto.timers.fire()
    assert "Closed too early" in names(on_the_other_device(auto))


def test_nothing_unsynced_means_no_sync_at_unlock(auto):
    unlock_again(auto)
    assert not auto.timers.jobs
    account_sync.set_sync_after_change(auto.account, False)
    add(auto, "One")
    unlock_again(auto)
    assert not auto.timers.jobs                 # turned off


# --- quiet -------------------------------------------------------------------------
def test_it_says_nothing_and_the_time_moves_on(auto):
    auto._synced_at = 1.0
    add(auto, "One")
    auto.timers.fire()
    assert auto.toasts == []
    assert auto._synced_at > 1.0
    assert auto.sync_status.cget("text").startswith("Synced ")


def test_a_conflict_waits_for_a_press_of_sync(auto, monkeypatch):
    asked = []
    monkeypatch.setattr(account_sync_ui, "conflict_dialog",
                        lambda app, result, where="": asked.append(1) or {
                            c.id: "local" for c in result.conflicts})
    elsewhere(auto, lambda d: edit(d, "Personal 1", password="theirs"))
    edit(auto.vault, "Personal 1", password="mine")
    auto._save()
    auto.timers.fire()
    assert not asked and not auto.timers.jobs           # and no loop
    assert len(auto.toasts) == 1 and auto.toasts[0][1] == "warn"
    assert "press Sync to choose what to keep" in auto.toasts[0][0]
    assert auto.sync_status.cget("text") == "Not synced yet"
    edit(auto.vault, "Personal 3", password="another")
    auto._save()
    auto.timers.fire()
    assert not asked and len(auto.toasts) == 1          # said once
    auto.press_sync()
    assert asked and auto.sync_status.cget("text").startswith("Synced ")
    assert account_sync.unsynced(auto.account) == []


def test_register_again_is_not_asked(auto, monkeypatch):
    def forgotten(*_a, **_k):
        raise account_sync.LoginForgotten()
    monkeypatch.setattr(account_sync, "logged_in", forgotten)
    monkeypatch.setattr(account_sync_ui, "ask_register_again",
                        lambda app: pytest.fail("asked"))
    add(auto, "One")
    auto.timers.fire()
    assert len(auto.toasts) == 1 and auto.toasts[0][1] == "warn"
    assert not auto.timers.jobs


def test_members_to_check_are_not_mentioned(auto, monkeypatch):
    monkeypatch.setattr(
        account_sync, "upgrade_vaults", lambda account, server, local:
        account.mark_vault(auto.work_id, check_members=True) or {})
    add(auto, "One")
    auto.timers.fire()
    assert auto.toasts == []
    auto.press_sync()
    assert "check the members of: Work" in auto.toasts[-1][0]


# --- the server is not there ----------------------------------------------------------
def test_away_is_no_pop_up_and_tried_again_every_five_minutes(auto,
                                                              monkeypatch):
    with monkeypatch.context() as away:
        down(away)
        add(auto, "One")
        for _ in range(3):
            auto.timers.fire()
            assert auto.timers.delays == [5 * 60 * 1000]
            assert auto.toasts == []
            text = auto.sync_status.cget("text")
            assert "Not synced yet" in text and "will try again" in text
        add(auto, "Two")                        # a change comes first
        assert auto.timers.delays == [3000]
    auto.timers.fire()
    assert not auto.timers.jobs and auto.toasts == []
    assert auto.sync_status.cget("text").startswith("Synced ")
    assert {"One", "Two"} <= names(on_the_other_device(auto))


def test_a_press_of_sync_that_fails_is_tried_again_only_with_something_to_send(
        auto, monkeypatch):
    with monkeypatch.context() as away:
        down(away)
        auto.press_sync()
        assert auto.toasts[-1] == ("no route", "error")
        assert not auto.timers.jobs
        assert auto.sync_status.cget("text").startswith("Synced ")
        add(auto, "One")
        auto.press_sync()
        auto.timers.fire()
        assert auto.timers.delays == [5 * 60 * 1000]
    auto.press_sync()                           # back: no more tries
    assert not auto.timers.jobs


def test_any_other_error_is_said_once_and_not_repeated(auto, monkeypatch):
    with monkeypatch.context() as bad:
        down(bad, sync_client.SyncError("The disk is full."))
        add(auto, "One")
        auto.timers.fire()
        assert auto.toasts == [("The disk is full.", "warn")]
        assert not auto.timers.jobs             # no loop
        assert auto.sync_status.cget("text") == "Not synced yet"
        add(auto, "Two")                        # the next change tries again
        auto.timers.fire()
        assert len(auto.toasts) == 1 and not auto.timers.jobs
    auto.press_sync()
    assert account_sync.unsynced(auto.account) == []


# --- the server refuses the login -----------------------------------------------------
@pytest.fixture
def logins(auto, monkeypatch):
    """The names of the logins sent to the server."""
    sent, real = [], account_sync.AccountServer.login

    def login(self, username, *args):
        sent.append(username)
        return real(self, username, *args)
    monkeypatch.setattr(account_sync.AccountServer, "login", login)
    return sent


def refuse(auto):                                  # noqa: F811
    """The password was changed on the other device; returns the key that
    lets this one in again."""
    auto.device("b")
    account_sync.change_password(auto.other, "a new and longer password")
    auto.device("a")
    return auto.other.login_key, auto.other.login_seed


def test_three_edits_after_a_refused_login_are_one_login(auto, logins,
                                                         monkeypatch):
    keys = refuse(auto)
    logins.clear()
    for name in ("One", "Two", "Three"):
        add(auto, name)
        if auto.timers.jobs:
            auto.timers.fire()
    assert logins == ["alice"]
    (said, kind), = auto.toasts
    assert kind == "warn" and said == (
        "The server did not accept this account's login. If the master "
        "password was changed on another device, lock SecretSpace, enter the "
        "new password and choose “Changed it on another device?”.")
    assert not auto.timers.jobs
    assert auto.sync_status.cget("text") == "Not synced yet"
    # Nor when the setting is switched off and on.
    for on in (False, True):
        account_sync.set_sync_after_change(auto.account, on)
        auto.auto_sync.switched()
        assert not auto.timers.jobs
    # A press that is refused, or finds no server, changes nothing.
    auto.press_sync()
    with monkeypatch.context() as away:
        down(away)
        auto.press_sync()
    add(auto, "Four")
    assert not auto.timers.jobs and logins == ["alice"] * 2
    assert auto.sync_status.cget("text") == "Not synced yet"
    # One that works turns it on again.
    auto.account.login_key, auto.account.login_seed = keys
    auto.press_sync()
    assert account_sync.unsynced(auto.account) == []
    assert not auto.timers.jobs
    add(auto, "Five")
    assert auto.timers.delays == [3000]
    auto.timers.fire()
    assert {"One", "Two", "Three", "Four", "Five"} <= names(
        on_the_other_device(auto))


def test_a_refused_login_is_forgotten_at_the_next_unlock(auto):
    refuse(auto)
    add(auto, "One")
    auto.timers.fire()
    add(auto, "Two")
    assert not auto.timers.jobs
    unlock_again(auto)
    assert auto.timers.delays == [0]


def test_a_change_during_the_sync_that_gets_in_again_goes_too(auto,
                                                              monkeypatch):
    auto.auto_sync.refused()
    add(auto, "One")
    assert not auto.timers.jobs
    once(monkeypatch, account_sync.AccountServer, "me",
         lambda: add(auto, "Two"))
    once(monkeypatch, accounts.VaultFile, "save_base",
         lambda: add(auto, "Three"), after=True)
    auto.press_sync()
    assert auto.timers.delays == [3000]
    auto.timers.fire()
    assert account_sync.unsynced(auto.account) == []


# --- what is on screen stays ------------------------------------------------------------
def test_the_open_entry_is_not_touched_by_a_sync_that_changed_another(auto):
    auto._select(by_name(auto.vault, "Personal 3")["id"])
    before = auto.detail.winfo_children()
    elsewhere(auto, lambda d: edit(d, "Personal 1", password="theirs"))
    add(auto, "One")
    auto.refresh_account_list()
    before = auto.detail.winfo_children()
    auto.timers.fire()
    assert by_name(auto.vault, "Personal 1")["password"] == "theirs"
    assert auto.detail.winfo_children() == before       # the same widgets
    assert auto._selected_entry()["site"] == "Personal 3"
    elsewhere(auto, lambda d: edit(d, "Personal 3", password="theirs"))
    add(auto, "Two")
    auto.timers.fire()
    assert auto.detail.winfo_children() != before       # it changed: drawn anew
    assert auto._selected_entry()["password"] == "theirs"


def test_the_list_keeps_its_place(auto, list_height):           # noqa: F811
    list_height["px"] = 120
    for n in range(20):
        vault.add_account(auto.vault, f"Entry {n:02d}", "me", "x")
    auto._save()
    auto.refresh_account_list()
    pump(auto)
    auto.entry_list.scroll_to(auto.entry_list._slot_height() * 5)
    at = auto.entry_list.offset
    elsewhere(auto, lambda d: edit(d, "Personal 1", notes="theirs"))
    auto.timers.fire()
    assert at > 0 and auto.entry_list.offset == at


# --- account_sync.unsynced ----------------------------------------------------------------
def only(account):
    one, = account_sync.unsynced(account)
    return one.name, one.why, one.entries


def test_unsynced_compares_with_the_base(server, alice, device):    # noqa: F811
    assert only(alice) == ("Personal", "changed", 0)    # never synced
    sync_all(alice)
    assert account_sync.unsynced(alice) == []
    put_entry(alice, None, "New")
    assert only(alice) == ("Personal", "changed", 1)
    again = accounts.unlock("alice", PW)                # no flag to lose
    assert only(again) == ("Personal", "changed", 1)
    sync_all(alice)
    assert account_sync.unsynced(alice) == []
    file = alice.vault_file()
    data = file.load()
    vault.archive_account(data, data["accounts"][0]["id"])
    file.save(data)
    assert only(alice)[1:] == ("changed", 1)
    vault.purge_account(data, data["accounts"][0]["id"])
    file.save(data)
    assert only(alice)[1:] == ("changed", 1)


def test_unsynced_knows_vaults_that_are_only_here(server, alice):   # noqa: F811
    sync_all(alice)
    work = alice.create_vault("Work").hex
    put_entry(alice, work, "New")
    assert only(alice) == ("Work", "not there", 1)
    sync_all(alice)
    assert account_sync.unsynced(alice) == []
    alice.rename_vault(work, "Office")
    assert only(alice) == ("Office", "changed", None)
    sync_all(alice)
    session = account_sync.logged_in(alice)
    session.delete_vault(work)                          # by another device
    session.logout()
    sync_all(alice)
    assert only(alice) == ("Office", "gone", 1)
    assert not account_sync.unsynced(alice)[0].for_sync


def test_what_cannot_be_read_counts_as_unsynced(server, alice):     # noqa: F811
    put_entry(alice, None, "New")
    sync_all(alice)
    file = alice.vault_file()
    with open(file.base_path, "w") as f:
        f.write("damaged")
    assert only(alice)[1] == "changed"
    sync_all(alice)                                     # and a sync mends it
    assert account_sync.unsynced(alice) == []
    good = file.stored()
    with open(file.path, "w") as f:
        f.write("damaged")
    assert only(alice) == ("Personal", "unknown", None)
    with open(file.path, "w") as f:
        f.write(good)
    account_sync_url = dict(alice.server, url="http://127.0.0.1:9")
    alice.change_info(server=account_sync_url)          # agreed elsewhere
    assert only(alice)[1] == "changed"


def test_a_sync_cut_off_after_its_upload_is_not_unsynced_forever(
        server, alice, monkeypatch):                            # noqa: F811
    sync_all(alice)
    put_entry(alice, None, "New")
    with monkeypatch.context() as cut:
        cut.setattr(accounts.VaultFile, "save_base",
                    lambda *a: (_ for _ in ()).throw(OSError("cut")))
        with pytest.raises(OSError):
            sync_all(alice)
    assert account_sync.unsynced(alice)
    sync_all(alice)                                     # nothing to send
    assert account_sync.unsynced(alice) == []


def test_a_reader_has_nothing_of_its_own(server, device, team):    # noqa: F811
    alice, bob, vault_id = team                                 # noqa: F811
    share(alice, vault_id, "bob", "reader")
    device("b")
    sync_all(bob)
    os.remove(bob.vault_file(vault_id).base_path)
    assert account_sync.unsynced(bob) == []


def test_what_a_reader_changed_before_is_named_at_log_out(
        server, device, team):                                  # noqa: F811
    """bob changed a shared vault, and may only read it before his sync."""
    alice, bob, vault_id = team                                 # noqa: F811
    device("b")
    put_entry(bob, vault_id, "Bob's own")
    device("a")
    share(alice, vault_id, "bob", "reader")
    device("b")
    for _ in range(3):                          # it stays so, sync after sync
        sync_all(bob)
        left = account_sync.unsynced(bob)
        assert [(one.why, one.entries) for one in left] == \
            [(account_sync.READ_ONLY, 1)]
        assert not left[0].for_sync             # nor does it start another one
        assert [one.vault_id for one in account_sync.log_out(bob)] == \
            [vault_id]


def test_a_sync_that_outlives_its_account_writes_nothing(server, alice,
                                                         device):   # noqa: F811
    """Locked while the sync asked the server, and opened again: the late
    sync neither writes the vault nor its old copy of account.json."""
    sync_all(alice)
    put_entry(alice, None, "New")
    session = account_sync.AccountSync(alice)
    session.prepare(None)
    alice.close()
    again = accounts.unlock("alice", PW)
    account_sync.set_sync_on_unlock(again, True)
    with pytest.raises(accounts.AccountClosed):
        session.commit(None)
    alice.note_login_known("https://elsewhere.example")
    assert account_sync.sync_on_unlock(accounts.unlock("alice", PW))
    session.close()


def test_ten_changes_are_well_within_the_servers_login_limits(auto):
    """Its limits are for failed logins and for lookups of a sign-in."""
    for n in range(40):
        add(auto, f"Entry {n}")
        auto.timers.fire()
        assert auto.toasts == [] and not auto.timers.jobs
    assert account_sync.unsynced(auto.account) == []
    assert time.time() - auto._synced_at < 60
