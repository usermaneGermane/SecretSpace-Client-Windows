"""
Post-quantum protection, step 2a (DESIGN-PQC.md §11): an ML-DSA-65
signature (``key_sig_pq``) next to the Ed25519 ``key_sig`` on every wrapped
vault key, over the same account_sync.key_message.

- written at create, share, Change key and set_key_sig (5.0: always; the
  server refuses a wrapped key without it);
- checked whenever a vault key is taken: present -> it must verify with the
  signer's checked ML-DSA key, or the key is refused; missing -> refused
  when the signer's PQ keys are known here (test_v5), else Ed25519 alone
  (the back-fill window);
- back-filled during sync onto the copies this account signed before it
  had PQ keys. Such copies are made here by taking key_sig_pq off the
  server's files (strip_pq_sigs), as a server from before 4.16 left them.

As in test_account_key_trust, the server's files are edited directly where a
dishonest server is played.
"""

import base64
import json
import os

import pytest

import account_crypto as ac
import account_sync
from account_sync import KeyNotTrusted
from sync_client import SyncError

from test_account_sync import (PW, TOKEN, alice, cheap_argon2, device,  # noqa: F401
                               new_account, secretspace_server, server)
from test_account_vaults import sites, sync_all, sync_vault
from test_account_sharing import (add_entry, bob, rotate, share,  # noqa: F401
                                  team, with_server)
from test_account_key_trust import read_members, write_members
from test_pq import VECTORS, pq_on, server_record


def unb64(text):
    return base64.b64decode(text)


def entry_of(server, vault_id, member):
    return read_members(server, vault_id)["members"][member]


def message_for(server, vault_id, member):
    members = read_members(server, vault_id)
    e = members["members"][member]
    return account_sync.key_message(vault_id, int(members.get("key_generation", 0)),
                                     member, e["wrapped_key"], e["key_signer"])


def pq_signed_by(server, vault_id, member, keyset):
    """Does ``member``'s entry carry a key_sig_pq by ``keyset`` over the
    entry's own key_message?"""
    e = entry_of(server, vault_id, member)
    return bool(e.get("key_sig_pq")) and ac.verify_pq(
        ac.mldsa_public_of(keyset), message_for(server, vault_id, member),
        e["key_sig_pq"])


def without_pq2(monkeypatch):
    real = account_sync.AccountServer.health

    def health(self):
        found = dict(real(self))
        found["features"] = [f for f in found.get("features", []) if f != "pq2"]
        return found
    monkeypatch.setattr(account_sync.AccountServer, "health", health)


def spy_requests(monkeypatch):
    """Every (method, path, body) the client sends."""
    sent = []
    real = account_sync.AccountServer._request

    def request(self, method, path, body=None, headers=None):
        sent.append((method, path, body))
        return real(self, method, path, body=body, headers=headers)
    monkeypatch.setattr(account_sync.AccountServer, "_request", request)
    return sent


def mentions_pq_sig(sent):
    return [(m, p) for m, p, b in sent
            if "key-sig-pq" in p or (isinstance(b, dict) and (
                "key_sig_pq" in b or "key_sigs_pq" in b))]


# ===========================================================================
# A. The crypto
# ===========================================================================
def test_sign_and_verify_round_trip_and_every_tampering_is_no():
    ks, other = ac.new_keyset(), ac.new_keyset()
    sig = ac.sign_pq(ks, b"the message")
    assert len(unb64(sig)) == 3309
    public = ac.mldsa_public_of(ks)
    assert ac.verify_pq(public, b"the message", sig)
    assert ac.verify_pq(public, b"the message", ac.sign_pq(ks, b"the message"))
    raw = bytearray(unb64(sig))
    raw[100] ^= 1
    for key, message, signature in (
            (public, b"the messagE", sig),
            (public, b"the message", base64.b64encode(bytes(raw)).decode()),
            (ac.mldsa_public_of(other), b"the message", sig),
            (public, b"the message", base64.b64encode(unb64(sig)[:-1]).decode()),
            (public, b"the message", ""),
            (public, b"the message", "not base64 !"),
            (public[:-1], b"the message", sig),
            (b"", b"the message", sig)):
        assert ac.verify_pq(key, message, signature) is False   # never raises


def test_the_pq_signature_is_over_the_same_key_message_as_ed25519(server, alice):
    session = account_sync.logged_in(alice)
    try:
        sig = account_sync.sign_key_pq(alice, session, "ab" * 16, 2, "bob", "WRAP")
    finally:
        session.logout()
    message = account_sync.key_message("ab" * 16, 2, "bob", "WRAP", "alice")
    assert ac.verify_pq(ac.mldsa_public_of(alice.keyset), message, sig)
    assert ac.verify(ac.signing_key_of(alice.keyset), message,
                     account_sync.sign_key(alice, "ab" * 16, 2, "bob", "WRAP"))


# ===========================================================================
# B. What is written
# ===========================================================================
def test_create_is_dual_signed_when_pq_is_ready(server, alice):
    vault_id = alice.create_vault("Box").hex
    sync_all(alice)
    e = entry_of(server, vault_id, "alice")
    assert ac.verify(ac.signing_key_of(alice.keyset),
                     message_for(server, vault_id, "alice"), e["key_sig"])
    assert pq_signed_by(server, vault_id, "alice", alice.keyset)


def test_share_and_change_key_are_dual_signed_and_the_member_takes_them(
        server, device, team):
    alice, bob, vault_id = team
    rotate(alice, vault_id)
    for member in ("alice", "bob"):
        assert pq_signed_by(server, vault_id, member, alice.keyset)
    # bob looks alice's PQ keys up (checked by her pinned signing key) and
    # takes the new key.
    device("b")
    assert sync_all(bob).rekeyed == ["Team"]
    assert sites(bob, vault_id) == ["Router"]
    assert bob.contact("alice")["mldsa_public"] == ac.mldsa_public_of(alice.keyset)


def test_a_share_is_dual_signed_and_a_new_contact_takes_it(server, device, alice,
                                                           bob):
    vault_id = alice.create_vault("Team").hex
    add_entry(alice, vault_id, "Router")
    sync_all(alice)
    share(alice, vault_id, "bob")
    assert pq_signed_by(server, vault_id, "bob", alice.keyset)
    device("b")
    assert sync_all(bob).added == ["Team"]
    assert sites(bob, vault_id) == ["Router"]
    assert bob.contact("alice")["mldsa_public"] == ac.mldsa_public_of(alice.keyset)


def test_a_second_device_of_the_account_takes_its_dual_signed_vault(
        server, device, alice):
    vault_id = alice.create_vault("Box").hex
    add_entry(alice, vault_id, "Bank")
    sync_all(alice)
    assert pq_signed_by(server, vault_id, "alice", alice.keyset)
    device("b")
    other, _ = account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    assert other.pq_enabled
    assert sites(other, vault_id) == ["Bank"]


def test_an_old_vault_signed_now_gets_both_signatures(server, alice):
    vault_id = alice.create_vault("Old").hex
    sync_all(alice)
    members = read_members(server, vault_id)
    for k in ("key_sig", "key_signer", "key_sig_pq"):
        members["members"]["alice"].pop(k)
    write_members(server, vault_id, members)
    sync_all(alice)                             # set_key_sig with key_sig_pq
    assert entry_of(server, vault_id, "alice")["key_signer"] == "alice"
    assert pq_signed_by(server, vault_id, "alice", alice.keyset)


# ===========================================================================
# C. What is refused, and what is taken in the transition
# ===========================================================================
@pytest.fixture
def dual(server, alice):
    """alice's vault Box with a secret, dual-signed on the server."""
    vault_id = alice.create_vault("Box").hex
    add_entry(alice, vault_id, "Bank")
    sync_all(alice)
    assert pq_signed_by(server, vault_id, "alice", alice.keyset)
    return alice, vault_id


def strip_pq_sigs(server, vault_id, names=None):
    """The copies as SecretSpace before 4.16 left them: no key_sig_pq."""
    members = read_members(server, vault_id)
    for name, e in members["members"].items():
        if names is None or name in names:
            e["key_sig_pq"] = ""
    write_members(server, vault_id, members)


def set_pq_sig(server, vault_id, member, value):
    members = read_members(server, vault_id)
    members["members"][member]["key_sig_pq"] = value
    write_members(server, vault_id, members)


def test_a_forged_pq_signature_is_refused_and_nothing_is_taken(server, device,
                                                               dual):
    alice, vault_id = dual
    message = message_for(server, vault_id, "alice")
    # signed by a key that is not alice's (the server's own) ...
    set_pq_sig(server, vault_id, "alice", ac.sign_pq(ac.new_keyset(), message))
    device("b")
    with pytest.raises(KeyNotTrusted, match="post-quantum signature"):
        account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    # ... or alice's, but over another message (another generation)
    other = account_sync.key_message(vault_id, 7, "alice",
                                     entry_of(server, vault_id, "alice")["wrapped_key"],
                                     "alice")
    set_pq_sig(server, vault_id, "alice", ac.sign_pq(alice.keyset, other))
    device("c")
    with pytest.raises(KeyNotTrusted, match="post-quantum signature"):
        account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    # Ed25519 alone still holds, so only the PQ check stopped it; and the
    # real one is taken.
    assert ac.verify(ac.signing_key_of(alice.keyset), message,
                     entry_of(server, vault_id, "alice")["key_sig"])
    set_pq_sig(server, vault_id, "alice", ac.sign_pq(alice.keyset, message))
    device("d")
    other_device, _ = account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    assert sites(other_device, vault_id) == ["Bank"]


def test_a_missing_pq_signature_is_taken_on_ed25519_alone_in_the_window(
        server, device, dual):
    """A new device has not seen its account's PQ keys on the server yet:
    the back-fill window (test_v5 has the refusal once they are known)."""
    alice, vault_id = dual
    set_pq_sig(server, vault_id, "alice", "")
    device("b")
    other, _ = account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    assert sites(other, vault_id) == ["Bank"]


def test_a_forged_pq_signature_on_a_share_is_refused_and_the_contact_not_kept(
        server, device, alice, bob):
    vault_id = alice.create_vault("Team").hex
    sync_all(alice)
    share(alice, vault_id, "bob")
    set_pq_sig(server, vault_id, "bob",
               ac.sign_pq(ac.new_keyset(), message_for(server, vault_id, "bob")))
    device("b")
    with pytest.raises(KeyNotTrusted, match="post-quantum signature"):
        sync_all(bob)
    assert vault_id not in bob.vault_ids()
    assert bob.contact("alice") is None                 # nothing changed


def test_a_pq_signature_by_a_signer_whose_pq_keys_do_not_check_is_refused(
        server, device, alice, bob):
    vault_id = alice.create_vault("Team").hex
    sync_all(alice)
    share(alice, vault_id, "bob")
    # The server withholds alice's PQ keys: bob cannot check her ML-DSA one.
    record, path = server_record(server, "alice")
    for k in ("mlkem_public", "mldsa_public", "pq_sig", "pq_sig_mldsa"):
        record[k] = ""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f)
    device("b")
    with pytest.raises(KeyNotTrusted, match="cannot check"):
        sync_all(bob)
    assert vault_id not in bob.vault_ids()


def test_a_known_contacts_pq_keys_that_changed_are_refused(server, device, team):
    alice, bob, vault_id = team
    rotate(alice, vault_id)
    # The server swaps in a whole new set of keys under alice's name -- a
    # signing key and PQ keys that check out against EACH OTHER -- and signs
    # bob's new key with them. bob pinned alice's real signing key, so the
    # account is "changed" and its PQ key is not taken.
    fake_ks = ac.new_keyset()
    fake = ac.sign_pq_keys(fake_ks, "alice")
    record, path = server_record(server, "alice")
    record.update(fake)
    record["signing_key"] = base64.b64encode(ac.signing_key_of(fake_ks)).decode()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f)
    set_pq_sig(server, vault_id, "bob",
               ac.sign_pq(fake_ks, message_for(server, vault_id, "bob")))
    held = bob.vault_record(vault_id)["key_generation"]
    device("b")
    with pytest.raises(KeyNotTrusted):
        sync_all(bob)
    assert bob.vault_record(vault_id)["key_generation"] == held
    assert bob.contact("alice")["mldsa_public"] == ac.mldsa_public_of(alice.keyset)


def test_a_rotate_without_pq_signatures_is_refused_and_changes_nothing(
        server, device, team, monkeypatch):
    alice, bob, vault_id = team
    rotate(alice, vault_id)
    assert pq_signed_by(server, vault_id, "bob", alice.keyset)
    before = read_members(server, vault_id)
    # A rotate from an app without step 2a: no key_sigs_pq. 5.0 refuses it.
    monkeypatch.setattr(account_sync, "signs_pq", lambda account, server: False)
    with pytest.raises(SyncError, match="post-quantum signature"):
        rotate(alice, vault_id)
    assert read_members(server, vault_id) == before


# ===========================================================================
# D. Back-fill
# ===========================================================================
def test_back_fill_signs_this_accounts_own_signed_copy_once(
        server, device, alice, bob, monkeypatch):
    mine = alice.create_vault("Mine").hex
    sync_all(alice)
    # bob's vault shared with alice: bob signed alice's copy, not alice.
    device("b")
    theirs = bob.create_vault("Theirs").hex
    sync_all(bob)
    share(bob, theirs, "alice")
    device("a")
    sync_all(alice)
    strip_pq_sigs(server, mine)
    strip_pq_sigs(server, theirs)
    sent = spy_requests(monkeypatch)
    sync_all(alice)
    posted = [(p, b["member"]) for m, p, b in sent if p.endswith("/key-sig-pq")]
    assert posted == [(f"/v2/vaults/{mine}/key-sig-pq", "alice")]
    assert pq_signed_by(server, mine, "alice", alice.keyset)
    assert entry_of(server, theirs, "alice")["key_sig_pq"] == ""
    assert entry_of(server, theirs, "alice")["key_signer"] == "bob"
    # once: the next sync sends nothing
    del sent[:]
    sync_all(alice)
    assert mentions_pq_sig(sent) == []
    # bob back-fills the copy he signed with his own next sync, and the
    # account's other devices take both (5.0 requires the signature, since
    # bob's PQ keys are known)
    device("b")
    sync_all(bob)
    assert pq_signed_by(server, theirs, "alice", bob.keyset)
    device("c")
    other, _ = account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    assert sorted(other.vault_ids()) == sorted(alice.vault_ids())


def test_back_fill_runs_at_every_sync(server, alice):
    mine = alice.create_vault("Mine").hex
    sync_all(alice)
    for _ in range(2):
        strip_pq_sigs(server, mine)
        sync_all(alice)
        assert pq_signed_by(server, mine, "alice", alice.keyset)


def test_back_fill_signs_only_the_key_this_device_holds(server, alice):
    mine = alice.create_vault("Mine").hex
    sync_all(alice)
    strip_pq_sigs(server, mine)
    session = account_sync.logged_in(alice)
    try:
        there = dict(next(v for v in session.me()["vaults"] if v["id"] == mine))
        # an Ed25519 signature that is not over this key: nothing is signed
        assert not account_sync.backfill_key_sig_pq(
            alice, session, mine, dict(there, key_sig=ac.sign(alice.keyset, b"x")))
        # a key that is not the one held here: nothing is signed
        assert not account_sync.backfill_key_sig_pq(
            alice, session, mine, dict(there, key_generation=5))
        # a key alice really signed once, but not the one held here now (a
        # replayed older generation, or another wrapped key): nothing signed
        def signed(**change):
            e = dict(there, **change)
            e["key_sig"] = account_sync.sign_key(
                alice, mine, int(e["key_generation"]), "alice", e["wrapped_key"])
            return e
        assert not account_sync.backfill_key_sig_pq(
            alice, session, mine, signed(key_generation=5))
        other_wrap = alice.wrap_for_self(ac.new_vault_key(), bytes.fromhex(mine))
        assert not account_sync.backfill_key_sig_pq(
            alice, session, mine, signed(wrapped_key=other_wrap))
        # someone else's signature: not ours to add to
        assert not account_sync.backfill_key_sig_pq(
            alice, session, mine, dict(there, key_signer="bob"))
        assert entry_of(server, mine, "alice")["key_sig_pq"] == ""
        assert account_sync.backfill_key_sig_pq(alice, session, mine, there)
    finally:
        session.logout()
    assert pq_signed_by(server, mine, "alice", alice.keyset)


def person(server, device, name, where):              # noqa: F811
    """An account on device ``where`` that keeps its Secret Key (``kit``)
    for a second device; device a is current afterwards."""
    device(where)
    new = new_account(name)
    account = new.save()
    assert account_sync.connect(account, server.url, "", TOKEN) == "created"
    account.kit = new.secret_key_text
    sync_all(account)
    device("a")
    return account


def posted_for(sent):
    return sorted(b["member"] for m, p, b in sent if p.endswith("/key-sig-pq"))


@pytest.fixture
def shared_before_pq(server, device, alice):
    """alice's vault Team shared with dave and erin before she had PQ keys
    (the server's copies without key_sig_pq); dave has fetched it, erin has
    not. Returns (alice, dave, erin, id)."""
    dave = person(server, device, "dave", "d")
    erin = person(server, device, "erin", "e")
    vault_id = alice.create_vault("Team").hex
    add_entry(alice, vault_id, "Router")
    sync_all(alice)
    share(alice, vault_id, "dave")
    share(alice, vault_id, "erin")
    device("d")
    sync_all(dave)
    device("a")
    strip_pq_sigs(server, vault_id)
    for member in ("alice", "dave", "erin"):
        assert entry_of(server, vault_id, member)["key_sig_pq"] == ""
    return alice, dave, erin, vault_id


def test_back_fill_also_signs_the_copies_this_account_signed_for_others(
        server, device, shared_before_pq, monkeypatch):
    alice, dave, erin, vault_id = shared_before_pq
    sent = spy_requests(monkeypatch)
    sync_all(alice)
    assert posted_for(sent) == ["alice", "dave", "erin"]
    for member in ("alice", "dave", "erin"):
        assert pq_signed_by(server, vault_id, member, alice.keyset)
    del sent[:]
    sync_all(alice)                                     # once
    assert mentions_pq_sig(sent) == []
    # erin's first fetch and a new device of dave take their dual-signed key
    device("e")
    assert sync_all(erin).added == ["Team"]
    assert sites(erin, vault_id) == ["Router"]
    device("f")
    again, _ = account_sync.sign_in(server.url, "", "dave", PW, dave.kit)
    assert sites(again, vault_id) == ["Router"]
    assert again.contact("alice")["mldsa_public"] == ac.mldsa_public_of(alice.keyset)


def test_back_fill_never_touches_a_copy_someone_else_signed(
        server, device, alice, monkeypatch):
    dave = person(server, device, "dave", "d")
    erin = person(server, device, "erin", "e")
    device("d")
    vault_id = dave.create_vault("Daves").hex
    sync_all(dave)
    share(dave, vault_id, "alice", role="owner")
    device("a")
    sync_all(alice)
    share(alice, vault_id, "erin")                      # alice signs erin's
    strip_pq_sigs(server, vault_id)
    sent = spy_requests(monkeypatch)
    sync_all(alice)
    assert posted_for(sent) == ["erin"]
    assert pq_signed_by(server, vault_id, "erin", alice.keyset)
    for member in ("dave", "alice"):                    # dave signed these
        assert entry_of(server, vault_id, member)["key_signer"] == "dave"
        assert entry_of(server, vault_id, member)["key_sig_pq"] == ""


def tampered_members(monkeypatch, change):
    real = account_sync.AccountServer.members

    def members(self, vault_id):
        listing = json.loads(json.dumps(real(self, vault_id)))
        change(listing)
        return listing
    monkeypatch.setattr(account_sync.AccountServer, "members", members)


def test_back_fill_signs_no_copy_the_server_changed(server, device,
                                                   shared_before_pq, monkeypatch):
    alice, dave, erin, vault_id = shared_before_pq
    other_wrap = ac.wrap_key(ac.public_key_of(dave.keyset), ac.new_vault_key(),
                             bytes.fromhex(vault_id), "dave")

    def change(listing):
        for m in listing["members"]:
            if m["username"] == "dave":
                m["signed"]["wrapped_key"] = other_wrap
    tampered_members(monkeypatch, change)
    sent = spy_requests(monkeypatch)
    sync_all(alice)
    assert posted_for(sent) == ["alice", "erin"]
    assert entry_of(server, vault_id, "dave")["key_sig_pq"] == ""


def test_the_own_copy_is_signed_only_from_what_this_device_holds(
        server, device, shared_before_pq, monkeypatch):
    alice, dave, erin, vault_id = shared_before_pq
    # The listing offers alice "her" copy: a wrap she did sign once, but not
    # the key this PC holds. Her own copy goes by /v2/me and the held key.
    generation = int(alice.vault_record(vault_id).get("key_generation", 0) or 0)
    stray = alice.wrap_for_self(ac.new_vault_key(), bytes.fromhex(vault_id))
    stray_sig = account_sync.sign_key(alice, vault_id, generation, "alice", stray)

    def change(listing):
        for m in listing["members"]:
            if m["username"] == "alice":
                m["signed"] = {"wrapped_key": stray, "key_sig": stray_sig,
                               "key_sig_pq": ""}
    tampered_members(monkeypatch, change)
    sent = spy_requests(monkeypatch)
    sync_all(alice)
    assert posted_for(sent) == ["alice", "dave", "erin"]
    assert pq_signed_by(server, vault_id, "alice", alice.keyset)


def test_back_fill_waits_when_the_listing_is_of_another_generation(
        server, device, shared_before_pq, monkeypatch):
    alice, dave, erin, vault_id = shared_before_pq

    def change(listing):
        listing["key_generation"] += 1
    tampered_members(monkeypatch, change)
    sent = spy_requests(monkeypatch)
    sync_all(alice)
    assert posted_for(sent) == ["alice"]


def test_a_server_without_signed_copies_back_fills_the_own_copy_only(
        server, device, shared_before_pq, monkeypatch):
    alice, dave, erin, vault_id = shared_before_pq

    def change(listing):
        for m in listing["members"]:
            m.pop("signed", None)
    tampered_members(monkeypatch, change)
    sent = spy_requests(monkeypatch)
    sync_all(alice)
    assert posted_for(sent) == ["alice"]
    assert pq_signed_by(server, vault_id, "alice", alice.keyset)
    for member in ("dave", "erin"):
        assert entry_of(server, vault_id, member)["key_sig_pq"] == ""


def test_the_back_fill_endpoint_rules(server, device, alice, bob):
    vault_id = alice.create_vault("Team").hex
    sync_all(alice)
    share(alice, vault_id, "bob")
    message = message_for(server, vault_id, "bob")
    sig = entry_of(server, vault_id, "bob")["key_sig_pq"]
    # identical again: fine; another one: 409
    with_server(alice, lambda s: s.put_key_sig_pq(vault_id, "bob", sig))
    with pytest.raises(SyncError):
        with_server(alice, lambda s: s.put_key_sig_pq(
            vault_id, "bob", ac.sign_pq(alice.keyset, message)))
    set_pq_sig(server, vault_id, "bob", "")
    # only the entry's key_signer may add it
    device("b")
    with pytest.raises(SyncError):
        with_server(bob, lambda s: s.put_key_sig_pq(
            vault_id, "bob", ac.sign_pq(bob.keyset, message)))
    # not without a key_sig
    device("a")
    members = read_members(server, vault_id)
    members["members"]["bob"]["key_sig"] = ""
    write_members(server, vault_id, members)
    with pytest.raises(SyncError):
        with_server(alice, lambda s: s.put_key_sig_pq(vault_id, "bob", sig))
    assert entry_of(server, vault_id, "bob")["key_sig_pq"] == ""


def test_the_server_says_pq2(server, alice):
    session = account_sync.logged_in(alice)
    try:
        assert session.has_pq2()
    finally:
        session.logout()


# ===========================================================================
# E. The vectors every port is held to
# ===========================================================================
def test_the_pq_key_sig_vectors(server):
    with open(VECTORS, encoding="utf-8") as f:
        vectors = json.load(f)
    cases = vectors["pq_key_sigs"]
    good = [c for c in cases if c["valid"]]
    bad = [c for c in cases if not c["valid"]]
    assert len(good) >= 3 and len(bad) >= 5
    for c in good:
        message = account_sync.key_message(c["vault_hex"], c["generation"],
                                           c["member"], c["wrapped"], c["signer"])
        assert base64.b64encode(message).decode() == c["message"]
        assert ac.verify(unb64(c["signing_key"]), message, c["key_sig"])
    for c in cases:
        assert ac.verify_pq(unb64(c["mldsa_public"]), unb64(c["message"]),
                            c["key_sig_pq"]) is c["valid"], c["why"]
