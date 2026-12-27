"""
A vault that cannot be synced does not stop the others (SEC-64): it is left
alone for the rest of the sync, nothing of it is sent, and the user is told
its name and the reason. A server that cannot be reached still ends the sync.

Against the real (test copy of the) sync server.
"""

import pytest

import account_sync
import account_sync_ui
import accounts
import cli
import sync_client

from test_account_sync import (PW, alice, cheap_argon2, device,  # noqa: F401
                               secretspace_server, server)
from test_account_sharing import edit_entry
from test_account_key_trust import swap_key
from test_account_vaults import put_entry, sites, sync_all
from test_cli import other_device, run


@pytest.fixture
def three(server, alice):                            # noqa: F811
    """alice with Personal, Team and Work on the server, each with an entry
    that is on this device only."""
    team = alice.create_vault("Team").hex
    work = alice.create_vault("Work").hex
    sync_all(alice)
    for vault_id in (alice.personal_id, team, work):
        put_entry(alice, vault_id, "Only here")
    return alice, team, work


@pytest.fixture
def sent(monkeypatch):
    """Everything the app sends, as (method, path)."""
    found = []
    real = sync_client.SyncClient._request

    def noting(self, method, path, body=None, headers=None):
        found.append((method, path))
        return real(self, method, path, body, headers)
    monkeypatch.setattr(sync_client.SyncClient, "_request", noting)
    return found


def writes(found, vault_id):
    return [(m, p) for m, p in found if m != "GET" and vault_id in p]


class App:
    """The part of the window account_sync_ui.run_sync uses."""

    def __init__(self, account):
        self.account = account
        self._session, self._syncing = 1, False
        self.toasts, self.settled = [], []
        self.load_vaults()

    def load_vaults(self):
        self.vaults = {}
        for vault_id in self.account.vault_ids():
            file = self.account.vault_file(vault_id)
            try:
                self.vaults[vault_id] = file.load() if file.has_file \
                    else {"accounts": []}
            except Exception:
                pass                    # left out, as the window does
        self.vault = self.vaults[self.account.personal_id]

    def toast(self, message, kind="info"):
        self.toasts.append((message, kind))

    def refresh_account_list(self):
        pass

    def vault_name(self, vault_id):
        return self.account.vault_file(vault_id).name

    def set_vault_data(self, vault_id, data, saved=False):
        self.vaults[vault_id] = data

    def finish_moves(self):
        return self.settled


@pytest.fixture
def press_sync(monkeypatch):
    def at_once(app, work, done, on_error):
        try:
            got = work()
        except Exception as e:
            return on_error(e)
        done(got)
    monkeypatch.setattr(account_sync_ui, "_in_background", at_once)

    def press(account, settled=(), **options):
        app = App(account)
        app.settled = list(settled)
        account_sync_ui.run_sync(app, **options)
        assert app._syncing is False
        return app.toasts[-1]
    return press


def fail_at(monkeypatch, bad_id, error):
    """The contents of one vault cannot be synced."""
    real = account_sync.AccountSync.prepare

    def prepare(self, data):
        if self.file.hex == bad_id:
            raise error
        return real(self, data)
    monkeypatch.setattr(account_sync.AccountSync, "prepare", prepare)


def on_server(server, device, account, vault_id):    # noqa: F811
    """The entries another device of the account gets."""
    other = other_device(device, server, account.kit)
    sync_all(other)
    found = sites(other, vault_id)
    device("a")
    return found


# --- a key that is not to be trusted -------------------------------------------
@pytest.mark.parametrize("generation", [0, 3])       # another key; a newer one
def test_an_untrusted_key_stops_its_own_vault_only(
        server, three, sent, press_sync, monkeypatch, generation):  # noqa: F811
    alice, team, work = three                        # noqa: F811
    swap_key(server, team, "alice", generation)
    offered = []
    for name in ("convert_vaults", "upgrade_vaults"):
        monkeypatch.setattr(account_sync, name,
                            lambda a, s, local: offered.append(set(local)) or {})
    # As if every vault were due for the current format, once synced.
    real_moves = App.finish_moves

    def finish_moves(self):
        alice.vault_format = lambda vault_id: None
        return real_moves(self)
    monkeypatch.setattr(App, "finish_moves", finish_moves)
    sent.clear()
    said, kind = press_sync(alice, settled=[team])
    del alice.vault_format

    assert kind == "error"
    assert "“Team” was not synced: " in said and "2 vaults updated" in said
    assert "up to date" not in said
    assert writes(sent, team) == []                  # nothing under that key
    assert offered == [{work}, {work}]               # no new key for it either
    assert sites(alice, team) == ["Only here"]
    for vault_id in (alice.personal_id, work):
        assert writes(sent, vault_id)


def test_a_new_vault_with_an_untrusted_key_is_left_and_the_rest_synced(
        server, device, three, press_sync):          # noqa: F811
    alice, team, work = three                        # noqa: F811
    other = other_device(device, server, alice.kit)
    device("a")
    fresh = alice.create_vault("Fresh").hex
    sync_all(alice)
    swap_key(server, fresh, "alice", 0)
    device("b")
    said, kind = press_sync(other)
    assert kind == "error" and "A new vault on the server was not synced: " in said
    assert fresh not in other.vault_ids()
    assert sites(other, work) == ["Only here"]


def test_without_keep_going_the_first_failure_is_raised(server, three):  # noqa: F811
    alice, team, _ = three                           # noqa: F811
    swap_key(server, team, "alice", 3)
    session = account_sync.logged_in(alice)
    try:
        with pytest.raises(account_sync.KeyNotTrusted):
            account_sync.reconcile_vaults(alice, session)
        changes = account_sync.reconcile_vaults(alice, session, keep_going=True)
        assert [(v, n) for v, n, _ in changes.failed] == [(team, "Team")]
    finally:
        session.logout()


# --- its contents ---------------------------------------------------------------
@pytest.mark.parametrize("error", [sync_client.SyncError("It is broken."),
                                   sync_client.Conflict409("moved on")])
def test_the_first_vault_fails_and_the_rest_are_synced(
        server, device, three, press_sync, monkeypatch, error):  # noqa: F811
    alice, team, work = three                        # noqa: F811
    with monkeypatch.context() as m:
        fail_at(m, alice.personal_id, error)
        said, kind = press_sync(alice)
    assert kind == "error" and "2 vaults updated" in said
    assert f"“Personal” was not synced: {str(error).rstrip('.')}" in said
    for vault_id in (team, work):
        assert on_server(server, device, alice, vault_id) == ["Only here"]


def test_a_vault_whose_file_cannot_be_read_is_left_and_the_rest_synced(
        server, device, three, sent, press_sync):    # noqa: F811
    """SEC-66: it ended the sync with "Something went wrong"."""
    alice, team, work = three                        # noqa: F811
    path = alice.vault_file(team).path
    for name in (path, path + ".bak"):
        with open(name, "w", encoding="utf-8") as f:
            f.write("damaged")
    sent.clear()
    said, kind = press_sync(alice)
    assert kind == "error" and "2 vaults updated" in said
    assert "“Team” was not synced: its file on this device cannot be read" in said
    # Nothing is sent for it: an empty stand-in would delete its entries.
    assert writes(sent, team) == []
    for vault_id in (alice.personal_id, work):
        assert on_server(server, device, alice, vault_id) == ["Only here"]


def test_the_only_vault_fails_as_before(alice, press_sync, monkeypatch):  # noqa: F811
    fail_at(monkeypatch, alice.personal_id, sync_client.SyncError("It is broken."))
    assert press_sync(alice) == ("It is broken.", "error")


@pytest.mark.parametrize("error", [sync_client.ServerUnreachable("no route"),
                                   account_sync.LoginFailed("not accepted")])
def test_a_server_that_is_away_or_refuses_still_ends_the_sync(
        three, sent, press_sync, monkeypatch, error):
    alice, team, work = three                        # noqa: F811
    fail_at(monkeypatch, alice.personal_id, error)
    sent.clear()
    assert press_sync(alice) == (str(error), "error")
    assert writes(sent, team) == writes(sent, work) == []


# --- a conflict -----------------------------------------------------------------
@pytest.fixture
def conflict(server, device, three):                 # noqa: F811
    """Personal's entry changed here and on another device."""
    alice, team, work = three                        # noqa: F811
    sync_all(alice)
    other = other_device(device, server, alice.kit)
    sync_all(other)
    edit_entry(other, other.personal_id, "Only here", password="from b")
    sync_all(other)
    device("a")
    edit_entry(alice, alice.personal_id, "Only here", password="from a")
    put_entry(alice, work, "Second")
    return alice, work


def test_a_conflict_at_unlock_is_left_and_the_rest_synced(
        server, device, conflict, press_sync):       # noqa: F811
    alice, work = conflict                           # noqa: F811
    said, kind = press_sync(alice, offline_hint="Not synced")
    assert kind == "warn" and "1 vault updated" in said
    assert "“Personal” was changed here and on another device" in said
    assert "press Sync" in said
    assert alice.load_vault()["accounts"][0]["password"] == "from a"
    assert "Second" in on_server(server, device, alice, work)


def test_cancel_in_the_conflict_window_still_ends_the_sync(
        conflict, sent, press_sync, monkeypatch):
    alice, work = conflict                           # noqa: F811
    monkeypatch.setattr(account_sync_ui, "conflict_dialog", lambda *a: None)
    sent.clear()
    said, kind = press_sync(alice)
    assert said.startswith("Sync cancelled") and kind == "warn"
    assert writes(sent, work) == []


# --- the command line -----------------------------------------------------------
def test_the_command_line_goes_on_too(server, device, three, sent):  # noqa: F811
    alice, team, work = three                        # noqa: F811
    swap_key(server, team, "alice", 3)
    sent.clear()
    term = run("sync", code=cli.UNDECIDED)
    assert "“Team” was not synced: " in term.trouble
    assert "Not everything was synced" in term.trouble
    assert "Updated: Work" in term.text and "Updated: Personal" in term.text
    assert writes(sent, team) == []


def test_the_command_line_when_a_vaults_contents_fail(
        server, device, three, monkeypatch):         # noqa: F811
    alice, team, work = three                        # noqa: F811
    with monkeypatch.context() as m:
        fail_at(m, alice.personal_id, sync_client.SyncError("It is broken."))
        term = run("sync", code=cli.UNDECIDED)
        assert "“Personal” was not synced: It is broken." in term.trouble
        assert "Updated: Work" in term.text
        fail_at(m, alice.personal_id, sync_client.ServerUnreachable("no route"))
        term = run("sync", code=1)
        assert "no route" in term.trouble and "Updated" not in term.text
    assert accounts.unlock("alice", PW).load_vault()["accounts"]
