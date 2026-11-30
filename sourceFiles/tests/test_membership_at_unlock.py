"""
The membership check right after every unlock (owner, 2026-11-30): a vault
this account was removed from goes from the device at once -- always, not
only with "Sync when I unlock" -- and nothing else changes until a sync.

End to end through the test copy of the sync server, then the window's part
with the app and its Tk root stubbed.
"""

import os
import queue

import pytest

import account_sync
import accounts
import sync_client

from test_account_sync import (PW, TOKEN, alice, cheap_argon2, device,  # noqa: F401
                               new_account, secretspace_server, server)
from test_account_sharing import add_entry, bob, rotate, team, with_server  # noqa: F401
from test_account_vaults import sites, sync_all


# ---------------------------------------------------------------------------
# account_sync.check_membership
# ---------------------------------------------------------------------------
def test_a_member_still_in_the_vault_keeps_it(team, device):
    alice, bob, vault_id = team
    device("b")
    assert account_sync.check_membership(bob) == []
    assert sites(bob, vault_id) == ["Router"]


def test_a_removed_member_loses_the_vault_at_the_check(team, device):
    alice, bob, vault_id = team
    rotate(alice, vault_id, remove=["bob"])
    device("b")
    path = bob.vault_file(vault_id).path
    assert account_sync.check_membership(bob) == ["Team"]
    assert vault_id not in bob.vault_ids()
    assert not os.path.exists(path)
    assert account_sync.check_membership(bob) == []
    assert not sync_all(bob)            # the sync after has nothing left to do


def test_a_vault_deleted_by_its_owner_goes_from_a_member(team, device):
    alice, bob, vault_id = team
    account_sync.delete_vault(alice, vault_id)
    device("b")
    assert account_sync.check_membership(bob) == ["Team"]
    assert vault_id not in bob.vault_ids()


def test_an_owners_copy_is_left_for_the_sync_to_mark(team, device):
    alice, bob, vault_id = team
    with_server(alice, lambda s: s.put_member(vault_id, "bob",
                                              accounts.ROLE_OWNER))
    device("b")
    sync_all(bob)
    device("a")
    account_sync.delete_vault(alice, vault_id)
    device("b")
    assert account_sync.check_membership(bob) == []
    assert sites(bob, vault_id) == ["Router"]


def test_a_vault_made_here_and_not_yet_sent_stays(alice):   # noqa: F811
    vault_id = alice.create_vault("Home").hex
    assert account_sync.check_membership(alice) == []
    assert vault_id in alice.vault_ids()


def test_nothing_else_is_taken_or_sent(team, device):
    """A new entry on either side waits for a sync."""
    alice, bob, vault_id = team
    add_entry(alice, vault_id, "Printer")
    sync_all(alice)
    device("b")
    add_entry(bob, vault_id, "Fax")
    assert account_sync.check_membership(bob) == []
    assert sites(bob, vault_id) == ["Fax", "Router"]
    device("a")
    sync_all(alice)
    assert sites(alice, vault_id) == ["Printer", "Router"]


def test_an_unreachable_server_changes_nothing(team, device, monkeypatch):
    alice, bob, vault_id = team
    rotate(alice, vault_id, remove=["bob"])
    device("b")

    def unreachable(*_a, **_k):
        raise sync_client.ServerUnreachable("no route")
    monkeypatch.setattr(account_sync, "logged_in", unreachable)
    with pytest.raises(sync_client.ServerUnreachable):
        account_sync.check_membership(bob)
    assert sites(bob, vault_id) == ["Router"]


# ---------------------------------------------------------------------------
# The window
# ---------------------------------------------------------------------------
gui = pytest.importorskip("gui", reason="needs tkinter (bundled with Python)")
account_sync_ui = pytest.importorskip("account_sync_ui")


class FakeRoot:
    def __init__(self):
        self.scheduled = queue.Queue()

    def after(self, _delay, callback):
        self.scheduled.put(callback)

    def run_next(self, timeout=5):
        self.scheduled.get(timeout=timeout)()


class FakeAccount:
    def __init__(self, on, server=True):
        self.server = {"url": "https://example.invalid"} if server else None
        self.info = {"sync_on_unlock": on}


class FakeWindow:
    _sync_after_unlock = gui.PasswordManagerGUI._sync_after_unlock

    def __init__(self, on, server=True):
        self.root = FakeRoot()
        self.account = FakeAccount(on, server)
        self.vault = {"accounts": []}
        self._session = 1
        self._syncing = False
        self.syncs = []
        self.toasts = []
        self.loaded = self.refreshed = 0

    def sync_now(self, **options):
        self.syncs.append(options)

    def toast(self, message, kind="info"):
        self.toasts.append((message, kind))

    def load_vaults(self):
        self.loaded += 1
        return []

    def refresh_account_list(self):
        self.refreshed += 1


@pytest.fixture
def checks(monkeypatch):
    ran = []
    monkeypatch.setattr(account_sync_ui, "check_membership", ran.append)
    return ran


def test_setting_off_the_check_still_runs_after_unlock(checks):
    w = FakeWindow(on=False)
    w._sync_after_unlock()
    assert checks == []                 # not inline: the window draws first
    w.root.run_next()
    assert checks == [w] and w.syncs == []


def test_setting_on_the_full_sync_runs_and_covers_it(checks):
    w = FakeWindow(on=True)
    w._sync_after_unlock()
    w.root.run_next()
    assert len(w.syncs) == 1 and checks == []


def test_no_server_no_check(checks):
    w = FakeWindow(on=False, server=False)
    w._sync_after_unlock()
    assert w.root.scheduled.empty()


def test_locked_before_the_delayed_start_means_no_check(checks):
    w = FakeWindow(on=False)
    w._sync_after_unlock()
    w._session += 1
    w.root.run_next()
    assert checks == []


def run_check(monkeypatch, outcome):
    def work(_account):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome
    monkeypatch.setattr(account_sync, "check_membership", work)
    w = FakeWindow(on=False)
    w.current_user, w.master_password = "bob", "pw"
    account_sync_ui.check_membership(w)
    assert w._syncing is True           # a Sync press waits meanwhile
    return w


def test_a_removal_is_shown_and_the_vault_list_redrawn(monkeypatch):
    w = run_check(monkeypatch, ["Team"])
    w.root.run_next()
    assert w._syncing is False and w.loaded == 1 and w.refreshed == 1
    assert w.toasts == [("No longer shared with you, so removed from this "
                         "device: Team", "warn")]


def test_nothing_removed_says_nothing(monkeypatch):
    w = run_check(monkeypatch, [])
    w.root.run_next()
    assert w._syncing is False and w.toasts == [] and w.loaded == 0


def test_an_unreachable_server_says_nothing(monkeypatch):
    w = run_check(monkeypatch, sync_client.ServerUnreachable("no route"))
    w.root.run_next()
    assert w._syncing is False and w.toasts == []


def test_a_sync_already_running_is_not_joined(monkeypatch):
    ran = []
    monkeypatch.setattr(account_sync, "check_membership", ran.append)
    w = FakeWindow(on=False)
    w._syncing = True
    account_sync_ui.check_membership(w)
    assert ran == []
