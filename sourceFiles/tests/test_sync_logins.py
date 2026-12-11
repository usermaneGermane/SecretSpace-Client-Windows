"""
One sync is one login (5.1.3): the session from the start of a sync is used
for every vault in it, a session that ends half-way is logged in again once,
the sync ends with one logout and leaves no session open on the server, and
a shared vault's member list is asked for once per sync -- never kept from
one sync to the next.

Against the real (test copy of the) sync server.
"""

import os
from collections import Counter

import pytest

import account_sync
import accounts
import sync_client

from test_account_sync import (PW, TOKEN, alice, cheap_argon2, device,  # noqa: F401
                               new_account, secretspace_server, server)
from test_account_sharing import add_entry, bob, team  # noqa: F401
from test_account_vaults import sync_all


@pytest.fixture
def calls(monkeypatch):
    """Every request the app sends, as (method, path)."""
    sent = []
    real = sync_client.SyncClient._request

    def counting(self, method, path, body=None, headers=None):
        sent.append((method, path))
        return real(self, method, path, body, headers)
    monkeypatch.setattr(sync_client.SyncClient, "_request", counting)
    return sent


@pytest.fixture
def four(team, device):
    """alice with her personal vault, Team (shared with bob) and two more."""
    owner, _, team_id = team
    device("a")
    for name in ("Home", "Work"):
        vault_id = owner.create_vault(name).hex
        add_entry(owner, vault_id, f"{name} router")
    sync_all(owner)
    return owner, team_id


def sessions(server):
    folder = os.path.join(server.store.root, "_v2", "sessions")
    return os.listdir(folder) if os.path.isdir(folder) else []


def full_sync(account, between=None):
    """What one press of Sync runs (account_sync_ui.run_sync), in a row."""
    session = account_sync.logged_in(account)
    try:
        account_sync.reconcile_vaults(account, session)
        if between:
            between()
        for vault_id in account_sync.syncable_vaults(account, session):
            one = account_sync.AccountSync(account, session, vault_id)
            local = one.file.load()
            one.prepare(local)
            if one.has_work():
                one.commit(local, {})
        owned = {v: account.vault_file(v).load() for v in account.vault_ids()
                 if v != account.personal_id
                 and account.vault_role(v) == accounts.ROLE_OWNER}
        account_sync.upgrade_vaults(account, session, owned)
    finally:
        session.logout()


def count(sent, method, path):
    return sum(1 for m, p in sent if m == method and p == path)


def test_a_sync_of_four_vaults_logs_in_once_and_out_once(server, four, calls):
    owner, _ = four
    before = set(sessions(server))
    full_sync(owner)
    assert count(calls, "GET", "/health") == 1
    assert count(calls, "POST", "/v2/login") == 1
    assert count(calls, "POST", "/v2/logout") == 1
    assert set(sessions(server)) == before          # nothing left open


def test_each_member_list_is_asked_for_once_per_sync(server, four, calls):
    owner, team_id = four
    full_sync(owner)
    lists = Counter(p for m, p in calls
                    if m == "GET" and p.endswith("/members"))
    assert lists[f"/v2/vaults/{team_id}/members"] == 1
    assert lists and max(lists.values()) == 1
    # The next sync asks again: nothing is kept from one sync to the next.
    calls.clear()
    full_sync(owner)
    assert count(calls, "GET", f"/v2/vaults/{team_id}/members") == 1


def test_a_session_that_ends_half_way_is_logged_in_again(server, four, calls):
    owner, _ = four

    def expire():
        for name in sessions(server):
            os.remove(os.path.join(server.store.root, "_v2", "sessions", name))
    full_sync(owner, between=expire)
    assert count(calls, "POST", "/v2/login") == 2
    assert count(calls, "POST", "/v2/logout") == 1
    assert sessions(server) == []


def test_a_login_that_is_refused_again_is_not_tried_a_third_time(server, four,
                                                                calls):
    owner, _ = four

    def expire_and_break():
        for name in sessions(server):
            os.remove(os.path.join(server.store.root, "_v2", "sessions", name))
        owner.login_key = b"\1" * 32
        owner.old_login_key = None
        # A change here, so the vault is downloaded (5.1.4: a vault in step
        # on both sides is not) and the expired session is met there.
        add_entry(owner, owner.personal_id, "changed meanwhile")
    with pytest.raises(account_sync.LoginFailed):
        full_sync(owner, between=expire_and_break)
    assert count(calls, "POST", "/v2/login") == 2


def test_a_change_to_a_vaults_members_drops_the_list_kept(server, four):
    owner, team_id = four
    session = account_sync.logged_in(owner)
    try:
        first = session.members_once(team_id)
        assert session.members_once(team_id) is first
        session.put_member(team_id, "bob", accounts.ROLE_READER)
        assert session.members_once(team_id) is not first
    finally:
        session.logout()
    assert session._members == {}


def test_the_membership_check_at_unlock_always_asks_the_server(server, four,
                                                               calls):
    owner, _ = four
    account_sync.check_membership(owner)
    account_sync.check_membership(owner)
    assert count(calls, "GET", "/v2/me") == 2
    assert count(calls, "POST", "/v2/logout") == 2
