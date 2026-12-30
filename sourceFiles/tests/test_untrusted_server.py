"""
5.4: what a sync server says is never enough to hand out a vault's key, to
delete the user's own vault, to bring an old key back, to lose the newest
password or the way back in with the 12 words, or to get the login.

The attacks of the security review of December 2026, each against the real
(test copy of the) server with a dishonest one in front of it. Every test
asserts what must hold; before 5.4 each attack worked.
"""

import copy
import http.server
import json
import os
import threading

import pytest

import account_crypto
import account_sync
import accounts
import recovery
import sync_client
import vault
from account_crypto import CryptoError
from account_sync import KeyNotTrusted, MembersNotConfirmed
from sync_client import SyncError

from test_account_sync import (PW, TOKEN, alice, cheap_argon2, device,  # noqa: F401
                               new_account, old_server, secretspace_server,
                               server)
from test_account_sharing import (add_entry, bob, confirm, edit_entry,  # noqa: F401
                                  rotate, server_blob, share, team, with_server)
from test_account_vaults import sites, sync_all


# ---------------------------------------------------------------------------
# The dishonest server
# ---------------------------------------------------------------------------
def someone(name="eve"):
    """(keyset, the public-key reply) of an account the server made up."""
    keyset = account_crypto.new_keyset()
    return keyset, {
        "username": name,
        "public_key": account_crypto._b64(account_crypto.public_key_of(keyset)),
        "signing_key": account_crypto._b64(account_crypto.signing_key_of(keyset)),
        **account_crypto.sign_pq_keys(keyset, name)}


@pytest.fixture
def lying(monkeypatch):
    """lying(fn): every call goes through fn(honest, method, path, body)."""
    honest = account_sync.AccountServer._request

    def use(fn):
        def request(self, method, path, body=None, headers=None):
            return fn(lambda: honest(self, method, path, body, headers),
                      method, path, body)
        monkeypatch.setattr(account_sync.AccountServer, "_request", request)
    use.honest = lambda: monkeypatch.setattr(
        account_sync.AccountServer, "_request", honest)
    return use


def app_sync(account):
    """One press of Sync, as run_sync does it: the list of vaults, each
    vault, then the key changes that happen by themselves."""
    session = account_sync.logged_in(account)
    try:
        changes = account_sync.reconcile_vaults(account, session,
                                                keep_going=True)
        failed = {v for v, _, _ in changes.failed}
        data = {}
        for vault_id in account_sync.syncable_vaults(account, session):
            if vault_id in failed:
                continue
            one = account_sync.AccountSync(account, session, vault_id)
            local = one.file.load() if one.file.has_file else {"accounts": []}
            one.prepare(local)
            data[vault_id] = one.commit(local) if one.has_work() else local
        account_sync.convert_vaults(account, session, data)
        changes.upgraded = account_sync.upgrade_vaults(account, session, data)
        return changes
    finally:
        session.logout()


def exists(account, vault_id):
    return vault_id in account.vault_ids() and \
        os.path.exists(account.vault_file(vault_id).path)


# ---------------------------------------------------------------------------
# S1. Who gets a vault key
# ---------------------------------------------------------------------------
def invent_member(vault_id, reply, sent, name="eve", wrap="classic"):
    def fn(honest, method, path, body):
        if path.endswith(f"/accounts/{name}/public-key"):
            return reply
        if path == f"/v2/vaults/{vault_id}/members":
            found = honest()
            for member in found["members"]:
                member["wrap"] = wrap           # "it needs a new key"
            found["members"].append({"username": name, "role": "reader",
                                     "format": 2, "wrap": "pq"})
            return found
        if path.endswith("/rotate"):
            sent.update(body)
            return {"revision": body["revision"] + 1}
        return honest()
    return fn


def test_an_invented_member_never_gets_a_key_by_itself(server, alice, lying):
    """The critical one: a vault never shared with anyone."""
    vault_id = alice.create_vault("Private").hex
    add_entry(alice, vault_id, "Bank", "hunter2-secret")
    app_sync(alice)
    sent = {}
    lying(invent_member(vault_id, someone()[1], sent))
    changes = app_sync(alice)
    assert sent == {} and changes.upgraded == {}
    assert alice.vault_file(vault_id).generation == 0
    assert alice.vault_record(vault_id)["check_members"] is True
    assert not changes.failed                       # the sync went on
    # ... nor when the user changes the key without looking
    with pytest.raises(MembersNotConfirmed, match="eve"):
        rotate(alice, vault_id)
    assert sent == {}
    # An honest server again: the mark goes by itself.
    lying.honest()
    app_sync(alice)
    assert not alice.vault_record(vault_id)["check_members"]


def test_a_contact_from_another_vault_is_not_a_member_of_this_one(team, lying):
    """bob is known and checked, for Team. That says nothing about Private."""
    alice, bob, _ = team
    vault_id = alice.create_vault("Private").hex
    add_entry(alice, vault_id, "Bank")
    app_sync(alice)
    assert alice.contact("bob")["verified"]
    real = with_server(alice, lambda s: s.public_keys("bob"))
    sent = {}
    lying(invent_member(vault_id, real, sent, "bob"))
    assert app_sync(alice).upgraded == {}
    with pytest.raises(MembersNotConfirmed, match="bob"):
        rotate(alice, vault_id)
    assert sent == {}


def test_a_reply_about_another_name_is_refused(team, lying):
    """The server answers for "bob" with "bob2": no pin under that name."""
    alice, bob, vault_id = team
    reply, sent = someone("bob2")[1], {}

    def fn(honest, method, path, body):
        if path.endswith("/public-key"):
            return reply
        if path.endswith("/rotate"):
            sent.update(body)
        return honest()
    lying(fn)
    with pytest.raises(SyncError, match="answered about “bob2”"):
        rotate(alice, vault_id)
    assert sent == {} and alice.contact("bob2") is None


def test_the_letter_case_of_a_name_does_not_make_a_stranger(team, lying):
    alice, bob, vault_id = team
    reply = someone("BOB")[1]
    lying(lambda honest, m, path, b: reply if path.endswith("/public-key")
          else honest())
    keys = with_server(alice, lambda s: account_sync.lookup_contact(
        alice, s, "bob"))
    assert keys["status"] == "changed" and not keys["verified"]
    with pytest.raises(account_sync.KeyChanged):
        rotate(alice, vault_id)


def test_sharing_confirms_and_the_next_key_change_just_works(team, device):
    alice, bob, vault_id = team
    assert alice.confirmed_members(vault_id) == {"bob": bob.fingerprint}
    rotate(alice, vault_id)
    device("b")
    assert app_sync(bob).rekeyed == ["Team"]
    # sealed, and there after a lock
    device("a")
    again = accounts.unlock("alice", PW)
    assert again.confirmed_members(vault_id) == {"bob": bob.fingerprint}
    with open(accounts._path("alice", accounts.ACCOUNT_FILE),
              encoding="utf-8") as f:
        text = f.read()
    assert "confirmed_members" not in text and "vault_keys_seen" not in text


def test_a_vault_from_before_the_list_is_checked_once(team, device):
    alice, bob, vault_id = team
    alice.mark_vault(vault_id, confirmed_members={})        # as 5.3 left it
    with pytest.raises(MembersNotConfirmed):
        rotate(alice, vault_id)
    assert alice.vault_file(vault_id).generation == 0
    confirm(alice, vault_id, "bob")
    rotate(alice, vault_id)
    rotate(alice, vault_id)                                 # not asked again
    assert alice.vault_file(vault_id).generation == 2


def test_an_unconfirmed_member_can_be_removed(team, device):
    alice, bob, vault_id = team
    alice.mark_vault(vault_id, confirmed_members={})
    rotate(alice, vault_id, remove=["bob"])
    device("b")
    assert app_sync(bob).removed == ["Team"]


def test_removing_a_member_takes_the_confirmation_away(team):
    alice, bob, vault_id = team
    rotate(alice, vault_id, remove=["bob"])
    assert alice.confirmed_members(vault_id) == {}


def test_a_member_who_left_is_asked_about_again(team, device, lying):
    alice, bob, vault_id = team
    real = with_server(alice, lambda s: s.public_keys("bob"))
    device("b")
    account_sync.delete_vault(bob, vault_id)
    device("a")
    app_sync(alice)
    assert alice.confirmed_members(vault_id) == {}
    sent = {}
    lying(invent_member(vault_id, real, sent, "bob"))
    assert app_sync(alice).upgraded == {} and sent == {}
    assert alice.vault_record(vault_id)["check_members"] is True


def test_confirmed_with_other_keys_is_not_confirmed(team):
    """Another pin for bob since: the list is about the keys seen then."""
    alice, bob, vault_id = team
    pub = someone("bob")[1]
    raw = {k: account_crypto._unb64(pub[k], k) for k in (
        "public_key", "signing_key", "mlkem_public", "mldsa_public")}
    alice.remember_contact("bob", raw["public_key"], raw["signing_key"], True,
                           raw["mlkem_public"], raw["mldsa_public"])
    assert not alice.member_confirmed(vault_id, "bob")


# ---------------------------------------------------------------------------
# S2. Vault ids
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("ident,ok", [
    ("ab" * 16, True), ("AB" * 16, False), ("ab" * 15 + "a ", False),
    ("ab" * 16 + "\n", False), ("ab " + "ab" * 15, False), ("ab" * 15, False),
    ("ab" * 17, False), ("..", False), ("", False), (None, False), (7, False)])
def test_a_vault_id_is_written_one_way(ident, ok):
    assert accounts.valid_vault_id(ident) is ok


@pytest.mark.parametrize("alias", ["upper", "space"])
def test_the_personal_vault_has_no_second_name(server, device, lying, alias,
                                               monkeypatch):
    # An id with a letter in it, so that upper case makes a difference.
    ids = iter([bytes.fromhex("ab" * 16)])
    real_id = account_crypto.new_vault_id
    monkeypatch.setattr(account_crypto, "new_vault_id",
                        lambda: next(ids, None) or real_id())
    alice = new_account().save()
    account_sync.connect(alice, server.url, "", TOKEN)
    data = alice.load_vault()
    vault.add_account(data, "Precious", "me", "pw")
    alice.save_vault(data)
    app_sync(alice)
    pid = alice.personal_id
    other = pid.upper() if alias == "upper" else pid[:2] + " " + pid[2:]
    keyset, reply = someone("bob")
    raw, key = bytes.fromhex(other), os.urandom(32)
    wrapped = account_crypto.wrap_key_pq(
        account_crypto.public_key_of(alice.keyset),
        account_crypto.mlkem_public_of(alice.keyset), key, raw, "alice")
    message = account_sync.key_message(other, 0, "alice", wrapped, "bob")
    fake = {"id": other, "kind": "shared", "role": "reader",
            "key_generation": 0, "members": 2, "revision": 0,
            "wrapped_key": wrapped, "key_signer": "bob",
            "key_sig": account_crypto.sign(keyset, message),
            "key_sig_pq": account_crypto.sign_pq(keyset, message),
            "name": account_crypto.seal_vault_name(key, raw, "Team")}
    listing = {"on": True}

    def fn(honest, method, path, body):
        if path.endswith("/public-key"):
            return reply
        found = honest()
        if path == "/v2/me" and listing["on"]:
            found["vaults"].append(fake)
        return found
    lying(fn)
    changes = app_sync(alice)
    assert changes.added == []
    assert [why for _, _, why in changes.failed] == [
        "the server gives it an id that is not a vault's"]
    listing["on"] = False
    assert account_sync.check_membership(alice) == []
    assert sites(alice) == ["Precious"]
    with pytest.raises(ValueError):
        alice.adopt_vault(other, wrapped, fake["name"], "reader")


def test_an_alias_taken_by_an_older_version_is_dropped(alice):
    """5.3 may have such a record already: deleting it would have deleted
    the personal vault's files."""
    info = dict(alice.info)
    info["vaults"] = {alice.personal_id[:2] + " " + alice.personal_id[2:]:
                      {"name": "Team", "role": "reader", "on_server": True}}
    alice.save_info(info)
    assert alice.vault_ids() == [alice.personal_id]
    assert account_sync.check_membership(alice) == []
    assert os.path.exists(alice.vault_path)


# ---------------------------------------------------------------------------
# S3. A reply never destroys the user's own vault
# ---------------------------------------------------------------------------
def test_a_409_keeps_the_new_vault(alice, lying):
    vault_id = alice.create_vault("Fresh").hex
    add_entry(alice, vault_id, "OnlyHere")

    def fn(honest, method, path, body):
        if (method, path) == ("POST", "/v2/vaults"):
            raise sync_client.Conflict409("in use")
        return honest()
    lying(fn)
    changes = app_sync(alice)
    assert changes.removed == [] and changes.gone == ["Fresh"]
    assert sites(alice, vault_id) == ["OnlyHere"]
    record = alice.vault_record(vault_id)
    assert record["gone_from_server"] and record["id_taken"]
    assert not app_sync(alice)                      # said once
    # Put on the server again: as a new vault, the old id being taken.
    lying.honest()
    fresh = account_sync.put_vault_back(alice, vault_id)
    assert fresh != vault_id and vault_id not in alice.vault_ids()
    assert app_sync(alice).uploaded == ["Fresh"]
    assert sites(alice, fresh) == ["OnlyHere"]


def test_a_409_for_a_vault_another_device_just_put_there(server, device, alice,
                                                         lying):
    """Both devices move the account to a server: the second one's create
    answers 409, and the vault is this account's by then."""
    vault_id = alice.create_vault("Work").hex
    add_entry(alice, vault_id, "Here")
    device("b")
    other, _ = account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    info = dict(other.info, vaults=copy.deepcopy(alice.info["vaults"]))
    other.save_info(info)
    other.vault_file(vault_id).save({"accounts": []})
    add_entry(other, vault_id, "There")
    device("a")

    def fn(honest, method, path, body):
        if (method, path) == ("POST", "/v2/vaults"):
            lying.honest()
            device("b")
            app_sync(other)
            device("a")
        return honest()
    lying(fn)
    changes = app_sync(alice)
    assert not changes.gone and not changes.removed and not changes.failed
    assert sites(alice, vault_id) == ["Here", "There"]


def test_a_demoted_and_unlisted_owner_keeps_the_vault(alice, lying):
    vault_id = alice.create_vault("Private").hex
    add_entry(alice, vault_id, "Bank")
    app_sync(alice)
    state = {"listed": True}

    def fn(honest, method, path, body):
        found = honest()
        if path == "/v2/me":
            if state["listed"]:
                for there in found["vaults"]:
                    if there["id"] == vault_id:
                        there["role"] = "reader"
            else:
                found["vaults"] = [v for v in found["vaults"]
                                   if v["id"] != vault_id]
        return found
    lying(fn)
    app_sync(alice)
    assert alice.vault_role(vault_id) == accounts.ROLE_READER
    state["listed"] = False
    assert account_sync.check_membership(alice) == []
    assert exists(alice, vault_id)
    changes = app_sync(alice)
    assert changes.gone == ["Private"] and changes.removed == []
    assert sites(alice, vault_id) == ["Bank"]
    # 5.3 would delete a vault that is not an owner's, so it is one now.
    assert alice.vault_record(vault_id)["role"] == accounts.ROLE_OWNER


def test_a_member_who_moved_first_does_not_cost_the_owner_the_vault(
        server, team, device, tmp_path):
    alice, bob, vault_id = team
    second = secretspace_server.SyncServer(("127.0.0.1", 0),
                                           secretspace_server.Handler)
    second.store = secretspace_server.Store(str(tmp_path / "store2"))
    second.token = TOKEN
    os.makedirs(second.store.root, exist_ok=True)
    threading.Thread(target=second.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{second.server_address[1]}"
    try:
        device("b")
        account_sync.connect(bob, url, "", TOKEN)
        assert app_sync(bob).uploaded == ["Team"]
        device("a")
        account_sync.connect(alice, url, "", TOKEN)
        changes = app_sync(alice)
        assert changes.gone == ["Team"] and changes.removed == []
        assert sites(alice, vault_id) == ["Router"]
        # bob shares it with her there: the same key, so it is synced again
        device("b")
        share(bob, vault_id, "alice")
        device("a")
        assert not app_sync(alice).failed
        assert not alice.vault_record(vault_id)["gone_from_server"]
        assert sites(alice, vault_id) == ["Router"]
    finally:
        second.shutdown()
        second.server_close()


# ---------------------------------------------------------------------------
# S4. No way back to an old key
# ---------------------------------------------------------------------------
def test_an_old_key_is_refused_also_after_the_vault_was_gone(server, team,
                                                             device, lying):
    alice, bob, vault_id = team
    device("b")
    old = copy.deepcopy(next(v for v in with_server(bob, lambda s: s.me())[
        "vaults"] if v["id"] == vault_id))
    old_blob = server_blob(server, vault_id)
    device("a")
    rotate(alice, vault_id)
    add_entry(alice, vault_id, "After")
    sync_all(alice)
    device("b")
    sync_all(bob)
    assert bob.vault_file(vault_id).generation == 1
    state, sent = {"back": False}, {}

    def fn(honest, method, path, body):
        if path == f"/v2/vaults/{vault_id}":
            if method == "PUT":
                sent.update(body)
                return {"revision": 100}
            return {"blob": old_blob, "revision": 99}
        found = honest()
        if path == "/v2/me":
            found["vaults"] = [v for v in found["vaults"]
                               if v["id"] != vault_id]
            if state["back"]:
                found["vaults"].append(dict(old, revision=99))
        return found
    lying(fn)
    assert account_sync.check_membership(bob) == ["Team"]
    state["back"] = True
    bob = accounts.unlock("bob", PW)                # it is remembered on disk
    changes = app_sync(bob)
    assert changes.added == [] and len(changes.failed) == 1
    assert "older key" in changes.failed[0][2]
    assert sent == {} and vault_id not in bob.vault_ids()


def test_an_old_key_under_a_new_number_is_refused(team):
    """The generation alone does not say it: after a vault was put back the
    count starts again."""
    alice, _, vault_id = team
    old = alice.vault_record(vault_id)["wrapped_key"]
    rotate(alice, vault_id)
    with pytest.raises(accounts.OldKey):
        alice.rekey_vault(vault_id, old, 5)
    assert alice.vault_file(vault_id).generation == 1


def test_a_vault_put_back_is_taken_by_the_other_device(server, device, alice):
    """Deleted on one device, put on the server again by the other: it
    starts at generation 0 with the key it had, which is no old key."""
    vault_id = alice.create_vault("Work").hex
    add_entry(alice, vault_id, "Mail")
    sync_all(alice)
    rotate(alice, vault_id)
    device("b")
    other, _ = account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    device("a")
    account_sync.delete_vault(alice, vault_id)
    device("b")
    assert app_sync(other).gone == ["Work"]
    account_sync.put_vault_back(other, vault_id)
    assert app_sync(other).uploaded == ["Work"]
    device("a")
    assert app_sync(alice).added == ["Work"]
    assert sites(alice, vault_id) == ["Mail"]
    device("b")
    rotate(other, vault_id)
    device("a")
    assert app_sync(alice).rekeyed == ["Work"]


def test_another_server_starts_the_count_afresh_but_knows_the_old_keys(team):
    alice, _, vault_id = team
    old = alice.vault_file(vault_id)._key
    rotate(alice, vault_id)
    now = alice.vault_file(vault_id)._key
    alice.set_server("http://127.0.0.1:1")
    assert alice.key_is_old(vault_id, old, 3)
    assert not alice.key_is_old(vault_id, now, 0)
    assert not alice.key_is_old(vault_id, os.urandom(32), 1)
    assert alice.confirmed_members(vault_id) == {}


# ---------------------------------------------------------------------------
# S5. No silent loss of a newer entry
# ---------------------------------------------------------------------------
def test_a_rolled_back_vault_does_not_lose_the_newest_password(server, alice,
                                                               lying):
    vault_id = alice.create_vault("V").hex
    add_entry(alice, vault_id, "Mail", "old")
    app_sync(alice)
    blob = server_blob(server, vault_id)
    edit_entry(alice, vault_id, "Mail", password="NEWEST", totp="JBSWY3DPEHPK3PXP")
    app_sync(alice)

    def fn(honest, method, path, body):
        if path == f"/v2/vaults/{vault_id}":
            return {"revision": 51} if method == "PUT" else \
                {"blob": blob, "revision": 50}
        found = honest()
        if path == "/v2/me":
            for there in found["vaults"]:
                if there["id"] == vault_id:
                    there["revision"] = 50
        return found
    lying(fn)
    app_sync(alice)
    entry = alice.vault_file(vault_id).load()["accounts"][0]
    assert entry["password"] == "old"
    assert [(r["password"], r.get("totp")) for r in entry["history"]] == [
        ("NEWEST", "JBSWY3DPEHPK3PXP")]


def test_an_ordinary_edit_elsewhere_adds_nothing(server, device, alice):
    """The edit recorded the old version itself: no second copy, and no
    upload to say so."""
    vault_id = alice.create_vault("V").hex
    add_entry(alice, vault_id, "Mail", "one")
    sync_all(alice)
    device("b")
    other, _ = account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    edit_entry(other, vault_id, "Mail", password="two")
    sync_all(other)
    device("a")
    session = account_sync.logged_in(alice)
    one = account_sync.AccountSync(alice, session, vault_id)
    local = one.file.load()
    result = one.prepare(local)
    assert result.stats["updated"] == 1 and not result.needs_push
    merged = one.commit(local)
    session.logout()
    assert [r["password"] for r in merged["accounts"][0]["history"]] == ["one"]


def test_a_history_cleared_elsewhere_stays_cleared(server, device, alice):
    vault_id = alice.create_vault("V").hex
    add_entry(alice, vault_id, "Mail", "one")
    sync_all(alice)
    device("b")
    other, _ = account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    data = other.vault_file(vault_id).load()
    vault.update_entry(data["accounts"][0], password="two")
    vault.clear_history(data["accounts"][0])
    other.vault_file(vault_id).save(data)
    sync_all(other)
    device("a")
    sync_all(alice)
    entry = alice.vault_file(vault_id).load()["accounts"][0]
    assert entry["password"] == "two" and not entry.get("history")


# ---------------------------------------------------------------------------
# S6. The recovery copy
# ---------------------------------------------------------------------------
@pytest.fixture
def anna(server, device):                               # noqa: F811
    """An account whose 12 words the test knows."""
    new = new_account("anna")
    account = new.save()
    account.phrase, account.kit = new.recovery_phrase, new.secret_key_text
    account_sync.connect(account, server.url, "", TOKEN)
    return account


def me_says(lying, **fields):
    def fn(honest, method, path, body):
        found = honest()
        if path == "/v2/me":
            found.update(fields)
        return found
    lying(fn)


def opens(account, phrase):
    return accounts.check_recovery_phrase(account.username, phrase)


def other_copy(account, phrase=None):
    phrase = phrase or account_crypto.new_recovery_phrase()
    return phrase, account_crypto.seal_recovery(phrase, account.username,
                                                account.keyset)


def test_the_string_that_is_signed():
    assert account_crypto.recovery_message("anna", "AAAA") == (
        b'["SecretSpace4 recovery copy","anna","'
        b'63c1dd951ffedf6f7fd968ad4efa39b8ed584f162f46e715114ee184f8de9201"]')


@pytest.mark.parametrize("junk", ["AAAA", "", None, 7, "not base64 !",
                                  "A" * 20000], ids=[
                                      "short", "empty", "none", "number",
                                      "text", "long"])
def test_junk_does_not_replace_the_recovery_copy(anna, lying, junk):
    before = accounts.read_recovery_copy("anna")
    me_says(lying, recovery=junk, recovery_sig="")
    app_sync(anna)
    assert accounts.read_recovery_copy("anna") == before
    assert opens(anna, anna.phrase)


def test_a_well_formed_copy_without_a_signature_does_not_push_the_real_one_out(
        anna, lying):
    for _ in range(3):
        junk = account_crypto.seal_recovery(
            account_crypto.new_recovery_phrase(), "anna",
            account_crypto.new_keyset())
        me_says(lying, recovery=junk, recovery_sig="")
        app_sync(anna)
        assert opens(anna, anna.phrase)
        opened = recovery.open_with_phrase("anna", anna.phrase)
        assert opened.keyset == anna.keyset
    # ... and a new phrase from an app that does not sign works too
    phrase, sealed = other_copy(anna)
    me_says(lying, recovery=sealed, recovery_sig="")
    app_sync(anna)
    assert opens(anna, phrase) and opens(anna, anna.phrase)


def test_a_wrong_signature_is_ignored(anna, lying):
    phrase, sealed = other_copy(anna)
    before = accounts.read_recovery_copy("anna")
    for signature in (account_crypto.sign_recovery(
            account_crypto.new_keyset(), "anna", sealed),
            account_crypto.sign_recovery(anna.keyset, "anna", before), "junk"):
        me_says(lying, recovery=sealed, recovery_sig=signature)
        app_sync(anna)
        assert accounts.read_recovery_copy("anna") == before
        assert not opens(anna, phrase)


def test_a_signed_copy_replaces_and_the_old_phrase_opens_nothing(anna, lying):
    first = accounts.read_recovery_copy("anna")
    phrase, sealed = other_copy(anna)
    me_says(lying, recovery=sealed, recovery_sig=account_crypto.sign_recovery(
        anna.keyset, "anna", sealed))
    app_sync(anna)
    assert opens(anna, phrase) and not opens(anna, anna.phrase)
    # The one it replaced cannot come back, signed or not.
    for signature in ("", account_crypto.sign_recovery(anna.keyset, "anna",
                                                       first)):
        me_says(lying, recovery=first, recovery_sig=signature)
        app_sync(anna)
        assert opens(anna, phrase) and not opens(anna, anna.phrase)


def test_a_new_phrase_is_sent_with_its_signature(anna, lying):
    sent = {}

    def fn(honest, method, path, body):
        if path == "/v2/me/recovery":
            sent.update(body)
        return honest()
    lying(fn)
    made = recovery.NewPhrase(anna)
    made.save()
    assert account_crypto.recovery_signed(anna.keyset, "anna",
                                          sent["recovery"], sent["recovery_sig"])
    assert opens(anna, made.recovery_phrase) and not opens(anna, anna.phrase)
    assert anna.sealed_files()["recovery_sig"] == sent["recovery_sig"]


@pytest.mark.parametrize("which", ["server", "old_server"])
def test_sign_up_and_recovery_send_the_signature(request, which, device, lying):
    server = request.getfixturevalue(which)             # noqa: F811
    bodies = {}

    def fn(honest, method, path, body):
        if method == "POST":
            bodies[path] = body("-") if callable(body) else body
        return honest()
    lying(fn)
    new = new_account("anna")
    account = new.save()
    account_sync.connect(account, server.url, "", TOKEN)
    pending = recovery.prepare(recovery.open_with_phrase(
        "anna", new.recovery_phrase), "another password")
    recovered, _ = pending.save()
    for path in ("/v2/accounts", "/v2/recovery"):
        assert account_crypto.recovery_signed(
            account.keyset, "anna", bodies[path]["recovery"],
            bodies[path]["recovery_sig"])
    # Also with a server that does not keep signatures.
    assert opens(recovered, pending.recovery_phrase)
    assert not opens(recovered, new.recovery_phrase)


def test_signing_in_on_a_new_device_does_not_store_junk(server, device, anna,
                                                        lying):
    device("b")
    me_says(lying, recovery="AAAA", recovery_sig="")
    other, _ = account_sync.sign_in(server.url, "", "anna", PW, anna.kit)
    assert accounts.read_recovery_copy("anna") == ""
    assert not opens(other, anna.phrase)
    with pytest.raises(CryptoError, match="no recovery copy"):
        accounts.recover_here("anna", anna.phrase)
    lying.honest()
    app_sync(other)
    assert opens(other, anna.phrase)


# ---------------------------------------------------------------------------
# S7. Replies
# ---------------------------------------------------------------------------
class Odd(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    reply = None                        # (status, headers, body pieces)
    seen = []

    def do_GET(self):
        type(self).seen.append((self.server.server_address[1], self.path,
                                self.headers.get("Authorization")))
        status, headers, pieces = type(self).reply
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        try:
            for piece in pieces:
                self.wfile.write(piece)
        except OSError:
            pass                        # the app hung up, as it should
        self.close_connection = True

    def log_message(self, *_args):
        pass


@pytest.fixture
def odd():
    made = []

    def start():
        one = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Odd)
        one.daemon_threads = True
        threading.Thread(target=one.serve_forever, daemon=True).start()
        made.append(one)
        return f"http://127.0.0.1:{one.server_address[1]}"
    Odd.seen = []
    yield start
    for one in made:
        one.shutdown()
        one.server_close()


@pytest.fixture(params=["kept connection", "urllib"])
def client(request):
    def make(url):
        made = sync_client.SyncClient(url, "the-session")
        made._direct = request.param == "kept connection"
        return made
    return make


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_is_never_followed(odd, client, status):
    here, elsewhere = odd(), odd()
    Odd.reply = (status, {"Location": elsewhere + "/v2/me",
                          "Content-Length": "0"}, [])
    with pytest.raises(SyncError, match="another address"):
        client(here)._request("GET", "/v2/me")
    port = int(here.rsplit(":", 1)[1])
    assert [p for p, _, _ in Odd.seen] == [port]


@pytest.mark.parametrize("said", [True, False])
@pytest.mark.parametrize("path,limit", [
    ("/v2/me", sync_client.MAX_REPLY),
    ("/v2/vaults/" + "ab" * 16, sync_client.MAX_VAULT_REPLY)])
def test_a_reply_is_read_no_further_than_its_limit(odd, client, path, limit,
                                                   said):
    piece, sent = b" " * (1 << 20), []

    def pieces():
        for _ in range(64):
            sent.append(1)
            yield piece
    Odd.reply = (200, {"Content-Length": str(64 << 20)} if said else
                 {"Connection": "close"}, pieces())
    with pytest.raises(SyncError, match="far larger"):
        client(odd())._request("GET", path)
    assert len(sent) < 60               # (what the sockets buffer comes on top)


def test_a_large_vault_still_arrives(odd, client):
    body = json.dumps({"blob": "A" * (8 << 20), "revision": 1}).encode()
    Odd.reply = (200, {"Content-Length": str(len(body))}, [body])
    got = client(odd())._request("GET", "/v2/vaults/" + "ab" * 16)
    assert len(got["blob"]) == 8 << 20


def test_a_reply_that_breaks_off_is_an_error(odd, client):
    Odd.reply = (200, {"Content-Length": "100"}, [b"{}"])
    with pytest.raises(SyncError):
        client(odd())._request("GET", "/v2/me")


def test_a_sign_in_takes_no_other_name(monkeypatch):
    """Nor may a server send a sign-in to another account of this computer."""
    monkeypatch.setattr(account_sync.AccountServer, "check_api",
                        lambda self: None)
    monkeypatch.setattr(account_sync.AccountServer, "prelogin",
                        lambda self, name: {"username": "bob2", "kdf": {}})
    with pytest.raises(SyncError, match="answered about “bob2”"):
        account_sync.sign_in("http://127.0.0.1:9", "", "bob", "a password")
    assert account_sync._same_name("bob", {"username": "Bob"}) == "Bob"
