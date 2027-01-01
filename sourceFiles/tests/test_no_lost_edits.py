"""
No edit may ever be lost (6.0.1): what is saved in the window while a sync
talks to the server, on another thread, is still there afterwards -- in
memory, on disk and, after the next sync, on the other devices -- and so is
what the other devices did. The real window on a withdrawn root, against the
real (test copy of the) sync server.
"""

import contextlib
import threading
import time

import pytest

import account_sync
import account_sync_ui
import accounts
import vault

gui = pytest.importorskip("gui", reason="needs tkinter (bundled with Python)")
import dialogs  # noqa: E402
import history_ui  # noqa: E402

from test_account_sync import PW, TOKEN, cheap_argon2, device, server  # noqa: E402,F401,E501
from test_account_vaults import sync_all  # noqa: E402
from test_list_speed import app, list_height, pump, root  # noqa: E402,F401
from test_new_look import everything, frame_modal  # noqa: E402,F401


def at_once(app, work, done, on_error):                         # noqa: F811
    try:
        got = work()
    except Exception as e:                      # noqa: BLE001 - as the real one
        return on_error(e)
    done(got)


@pytest.fixture
def window(server, device, app, monkeypatch, frame_modal):      # noqa: F811
    """The app (device a) with its account on the server and in step, and the
    same account on device b (``window.other``)."""
    import sharing_ui
    window = app
    account = window.account
    window.toasts, window.modals = [], frame_modal
    monkeypatch.setattr(window, "toast",
                        lambda m, kind="info": window.toasts.append((m, kind)))
    monkeypatch.setattr(window, "_fit_modal", lambda top: None)
    monkeypatch.setattr(window, "_confirm", lambda *a, **k: True)
    for module in (account_sync_ui, sharing_ui):
        monkeypatch.setattr(module, "_in_background", at_once)
    account_sync.connect(account, server.url, "", TOKEN)
    account_sync_ui.run_sync(window)
    device("b")
    window.other = account_sync.sign_in(server.url, "", "alice", PW,
                                        account.secret_key_text)[0]
    device("a")
    window.device = device
    window.personal = account.personal_id
    window.toasts.clear()
    return window


def elsewhere(window, change, vault_id=None):
    """``change(data)`` made on the other device, and synced there."""
    window.device("b")
    try:
        sync_all(window.other)
        file = window.other.vault_file(vault_id)
        data = file.load()
        change(data)
        file.save(data)
        sync_all(window.other)
    finally:
        window.device("a")


def on_the_other_device(window, vault_id=None):
    elsewhere(window, lambda data: None, vault_id)
    window.device("b")
    try:
        return window.other.vault_file(vault_id).load()
    finally:
        window.device("a")


def press(top, text):
    next(b for b in everything(top) if isinstance(b, gui.ctk.CTkButton)
         and b.cget("text") == text).invoke()


def by_name(data, name):
    return next((e for e in data["accounts"] if e["site"] == name), None)


def names(data):
    return {e["site"] for e in data["accounts"]}


def edit(data, name, **fields):
    entry = by_name(data, name)
    assert vault.update_entry(entry, **{**vault.snapshot(entry), **fields})


def once(monkeypatch, cls, name, what, after=False):
    """``what()`` happens during the next call of ``cls.name``, once: as if
    the user did it while the sync waits for that."""
    real, left = getattr(cls, name), [what]

    def noting(self, *args, **kwargs):
        if after:
            got = real(self, *args, **kwargs)
            left and left.pop()()
            return got
        left and left.pop()()
        return real(self, *args, **kwargs)
    monkeypatch.setattr(cls, name, noting)
    return left


#: Where in a sync the user saves: while it downloads, right before its merge
#: is written, while it uploads, and after its last write.
MOMENTS = {
    "download": (account_sync.AccountServer, "get_vault", False),
    "write": (account_sync.AccountSync, "commit", False),
    "upload": (account_sync.AccountServer, "put_vault", False),
    "base": (accounts.VaultFile, "save_base", True),
}


@pytest.fixture(params=list(MOMENTS))
def during(request, monkeypatch):
    return lambda what: once(monkeypatch, *MOMENTS[request.param][:2], what,
                             after=MOMENTS[request.param][2])


def settle(window):
    """Syncs until everything is in step."""
    for _ in range(3):
        account_sync_ui.run_sync(window)
        assert not window._syncing


def everywhere(window, vault_id=None):
    """The vault in memory, on disk, and (after the syncs) elsewhere."""
    vault_id = vault_id or window.personal
    yield window.vaults[vault_id]
    yield window.account.vault_file(vault_id).load()
    settle(window)
    yield window.vaults[vault_id]
    yield on_the_other_device(window, vault_id)


def test_an_entry_added_during_a_sync(window, during):
    elsewhere(window, lambda d: vault.add_account(d, "Theirs", "me", "x"))
    vault.add_account(window.vault, "Before", "me", "b")     # so it uploads
    window._save()

    def add():
        vault.add_account(window.vault, "Mine", "me", "secret")
        assert window._save()
    left = during(add)
    account_sync_ui.run_sync(window)
    assert not left and not window._syncing
    for data in everywhere(window):
        assert {"Theirs", "Before", "Mine", "Personal 1"} <= names(data)
        assert by_name(data, "Mine")["password"] == "secret"


def test_an_entry_edited_during_a_sync(window, during):
    """... and the other device's change to another entry is not undone."""
    elsewhere(window, lambda d: edit(d, "Personal 1", password="theirs"))
    edit(window.vault, "Personal 3", notes="before")
    window._save()

    def change():
        edit(window.vault, "Personal 2", password="mine")
        assert window._save()
    left = during(change)
    account_sync_ui.run_sync(window)
    assert not left
    for data in everywhere(window):
        assert by_name(data, "Personal 1")["password"] == "theirs"
        assert by_name(data, "Personal 2")["password"] == "mine"
        assert by_name(data, "Personal 3")["notes"] == "before"


def test_the_same_entry_changed_on_both_sides_keeps_both(window, during):
    """The user's version stands, the other one is in the entry's history."""
    elsewhere(window, lambda d: edit(d, "Personal 1", password="theirs"))
    edit(window.vault, "Personal 3", notes="before")
    window._save()

    def change():
        edit(window.vault, "Personal 1", password="mine")
        assert window._save()
    left = during(change)
    window.asked = []

    def choose(app, result, where=""):          # noqa: F811
        # "download": an edit saved before the merge is read may be asked
        # about in the next sync, as any conflict.
        window.asked.append(result)
        return {c.id: "local" for c in result.conflicts}
    account_sync_ui.conflict_dialog, real = choose, \
        account_sync_ui.conflict_dialog
    try:
        account_sync_ui.run_sync(window)
        assert not left
        for data in everywhere(window):
            entry = by_name(data, "Personal 1")
            versions = [entry["password"]] + [
                r.get("password") for r in entry.get("history") or []]
            assert versions[0] == "mine" and "theirs" in versions
    finally:
        account_sync_ui.conflict_dialog = real


def test_archived_and_deleted_during_a_sync(window, during):
    vault.archive_account(window.vault, by_name(window.vault, "Personal 4")["id"])
    window._save()
    settle(window)
    elsewhere(window, lambda d: edit(d, "Personal 1", password="theirs"))
    edit(window.vault, "Personal 3", notes="before")
    window._save()

    def change():
        data = window.vault
        vault.archive_account(data, by_name(data, "Personal 2")["id"])
        vault.purge_account(data, by_name(data, "Personal 4")["id"])
        assert window._save()
    left = during(change)
    account_sync_ui.run_sync(window)
    assert not left
    for data in everywhere(window):
        assert vault.is_archived(by_name(data, "Personal 2"))
        assert by_name(data, "Personal 4") is None
        assert by_name(data, "Personal 1")["password"] == "theirs"


def test_an_edit_while_the_sync_lists_the_vaults(window, monkeypatch):
    elsewhere(window, lambda d: edit(d, "Personal 1", password="theirs"))

    def change():
        edit(window.vault, "Personal 2", password="mine")
        window._save()
    once(monkeypatch, account_sync.AccountServer, "me", change)
    account_sync_ui.run_sync(window)
    for data in everywhere(window):
        assert by_name(data, "Personal 1")["password"] == "theirs"
        assert by_name(data, "Personal 2")["password"] == "mine"


def test_an_edit_not_saved_yet_when_the_merge_arrives(window, monkeypatch):
    """In memory only, as while Save is still at work."""
    elsewhere(window, lambda d: edit(d, "Personal 1", password="theirs"))
    once(monkeypatch, accounts.VaultFile, "save_base", lambda: edit(
        window.vault, "Personal 2", password="mine"), after=True)
    account_sync_ui.run_sync(window)
    for data in everywhere(window):
        assert by_name(data, "Personal 1")["password"] == "theirs"
        assert by_name(data, "Personal 2")["password"] == "mine"


# --- the vault gets a new key ----------------------------------------------------
def test_an_edit_while_the_key_changes(window, monkeypatch):
    """Members -> a new key for the vault, on the server's thread too."""
    import sharing_ui
    work, account = window.work_id, window.account
    elsewhere(window, lambda d: edit(d, "Work 1", password="theirs"), work)

    def change():
        edit(window.vaults[work], "Work 2", password="mine")
        window._save()
    left = once(monkeypatch, account_sync.AccountServer, "rotate", change)
    sharing_ui.members_dialog(window, work)
    press(window.modals[-1], "Change key")
    assert not left
    assert int(account.vault_record(work)["key_generation"]) == 1
    for found in everywhere(window, work):
        assert by_name(found, "Work 1")["password"] == "theirs"
        assert by_name(found, "Work 2")["password"] == "mine"


# --- what is open meanwhile ----------------------------------------------------------
def lands(window):
    """A sync that changes "Personal 1" ends."""
    elsewhere(window, lambda d: edit(d, "Personal 1", password="theirs"))
    account_sync_ui.run_sync(window)
    assert by_name(window.vault, "Personal 1")["password"] == "theirs"


def test_a_form_opened_before_the_sync_saves_into_the_entry(window):
    dialogs.account_dialog(window, by_name(window.vault, "Personal 1"))
    form = window.modals[-1].form
    form.user.delete(0, "end")
    form.user.insert(0, "typed")
    lands(window)
    assert form.user.get() == "typed"           # nothing was touched
    press(window.modals[-1], "Save changes")
    for data in everywhere(window):
        entry = by_name(data, "Personal 1")
        assert entry["username"] == "typed"
        # The password was not touched in the form: the other device's stays.
        assert entry["password"] == "theirs"


def test_a_sync_that_ends_behind_a_question_of_the_form(window, monkeypatch):
    """"There is already a login..." is open while the sync ends."""
    dialogs.account_dialog(window, by_name(window.vault, "Personal 1"))
    form = window.modals[-1].form
    form.site.delete(0, "end")
    form.site.insert(0, "Personal 2")                   # a duplicate: it asks

    def ask(*_a, **_k):
        lands(window)
        return True
    monkeypatch.setattr(window, "_confirm", ask)
    entry_id = by_name(window.vault, "Personal 1")["id"]
    press(window.modals[-1], "Save changes")
    for data in everywhere(window):
        assert vault.find_entry(data, entry_id)["site"] == "Personal 2"


@pytest.mark.parametrize("what", ["revert", "clear"])
def test_the_history_of_an_entry_a_sync_replaced(window, monkeypatch, what):
    entry = by_name(window.vault, "Personal 0")          # has three versions
    rev = entry["history"][0]

    def ask(*_a, **_k):
        elsewhere(window, lambda d: edit(d, "Personal 0", notes="theirs"))
        account_sync_ui.run_sync(window)
        return True
    monkeypatch.setattr(window, "_confirm", ask)
    if what == "revert":
        history_ui._revert(window, entry, rev)
    else:
        history_ui._clear(window, entry)
    for data in everywhere(window):
        now = by_name(data, "Personal 0")
        if what == "revert":
            assert now["password"] == rev["password"]
        else:
            assert now["notes"] == "theirs" and not now.get("history")


def test_an_import_a_sync_ends_behind(window, monkeypatch, tmp_path):
    """The question of an import is open while the sync ends."""
    old = {"accounts": [{"site": "From 2.x", "username": "u", "password": "p"}]}
    monkeypatch.setattr(vault, "read_vault_file",
                        lambda path, pw: vault.validate_vault(old))
    dialogs._import_2x(window, "x", "old")
    monkeypatch.setattr(window, "_confirm", lambda *a, **k: lands(window) or True)
    press(window.modals[-1], "Import")
    for data in everywhere(window):
        assert by_name(data, "From 2.x") is not None
        assert by_name(data, "Personal 1")["password"] == "theirs"


# --- account.json, written from both threads --------------------------------------------
def test_a_vault_made_and_a_setting_changed_during_a_sync(window, monkeypatch):
    """Both threads write account.json: neither writes the other's away."""
    made = []

    def change():
        made.append(window.account.create_vault("Made meanwhile").hex)
        account_sync.set_sync_on_unlock(window.account, True)
    elsewhere(window, lambda d: edit(d, "Personal 1", password="theirs"))
    once(monkeypatch, account_sync.AccountServer, "me", change, after=True)
    account_sync_ui.run_sync(window)
    again = accounts.unlock("alice", PW)
    assert made[0] in again.vault_ids()
    assert account_sync.sync_on_unlock(again)


@pytest.mark.parametrize("held", [True, False])
def test_a_late_login_and_the_next_unlock_write_the_same_file(window,
                                                              monkeypatch, held):
    """A sync that outlives a lock notes its login while the account, opened
    again, stores a setting: held up between its read and its write. Without
    the lock (``held`` False) the setting is lost, so the lock is needed."""
    late = window.account
    late.close()
    again = accounts.unlock("alice", PW)
    if not held:
        late.lock = again.lock = contextlib.nullcontext()
    reading, go_on = threading.Event(), threading.Event()
    real = accounts._write_info

    def slow(*args):
        if threading.current_thread() is thread:
            reading.set()
            go_on.wait(1 if held else 30)
        return real(*args)
    monkeypatch.setattr(accounts, "_write_info", slow)
    thread = threading.Thread(target=late.note_login_known,
                              args=("https://other.example",))
    thread.start()
    assert reading.wait(30)
    account_sync.set_sync_on_unlock(again, True)    # waits for the lock
    go_on.set()
    thread.join(30)
    now = accounts.unlock("alice", PW)
    assert now.login_known("https://other.example")
    assert account_sync.sync_on_unlock(now) is held


# --- the real threads ---------------------------------------------------------------------
def test_typing_on_while_real_syncs_run(window, monkeypatch):
    """Twenty saves while syncs run on their own thread, as in the app."""
    import sync_ui
    # Without the one that follows a save by itself: after a pause its timer and
    # the last step below are due together, and it would start as the loop ends.
    account_sync.set_sync_after_change(window.account, False)
    monkeypatch.setattr(account_sync_ui, "_in_background",
                        sync_ui._in_background)
    real = account_sync.AccountServer._request

    def slow(self, *args, **kwargs):
        time.sleep(0.01)
        return real(self, *args, **kwargs)
    monkeypatch.setattr(account_sync.AccountServer, "_request", slow)
    elsewhere(window, lambda d: vault.add_account(d, "Theirs", "me", "x"))
    # Long: late in the whole suite GitHub's machines took 2 s for one save.
    root, typed, end = window.root, [], time.monotonic() + 300

    def step():
        if time.monotonic() > end or (len(typed) == 20
                                      and not window._syncing):
            return root.quit()
        if len(typed) < 20:
            if not window._syncing:
                account_sync_ui.run_sync(window)
            typed.append(vault.add_account(
                window.vault, f"Typed {len(typed)}", "me", "x"))
            saved.append(window._save())
        root.after(30, step)

    saved = []
    root.after(0, step)
    root.mainloop()
    assert len(typed) == 20 and all(saved) and not window._syncing
    monkeypatch.setattr(account_sync_ui, "_in_background", at_once)
    for data in everywhere(window):
        assert {f"Typed {i}" for i in range(20)} | {"Theirs"} <= names(data)
