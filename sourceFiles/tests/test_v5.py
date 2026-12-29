"""
SecretSpace 5.0: post-quantum only (DESIGN-PQC.md §14, "Clients 5.0.0" items
1-9; owner decisions V and U), end to end through the test copy of the
server, which is patched to the 5.0 server contract (pq-only).

- 1: no switch: post-quantum is always on; keys are published at sign-up and
  at the first sync of an account that has none on the server;
- 2: only hybrid wraps, always with key_sig_pq; every batch sealed;
- 3: key_sig_pq required when the signer's PQ keys are known here;
- 4: Activity marks: post-quantum / not sealed yet / classic;
- 5: an owner's sync upgrades its vaults by itself (U);
- 6: fingerprint v2;
- 7: sharing refuses accounts without PQ keys;
- 8: a direct jump from 4.14-style data (no PQ at all) works.

Where a world from before post-quantum is needed, it is built with 5.0 and
then the server's files and this PC's account files are taken back to what
SecretSpace 4.14 left (as test_account_key_trust edits the server's files).
"""

import base64
import hashlib
import json
import os

import pytest

import account_crypto as ac
import account_sync
import accounts
import changelog
from account_sync import KeyNotTrusted
from sync_client import SyncError

from test_account_sync import (PW, TOKEN, alice, cheap_argon2, device,  # noqa: F401
                               new_account, secretspace_server, server)
from test_account_vaults import sync_all, sync_vault
from test_account_sharing import (add_entry, bob, confirm, rotate, share,  # noqa: F401
                                  team, with_server)
from test_account_key_trust import read_members, write_members
from test_pq import VECTORS, server_record

PQ_FIELDS = ("mlkem_public", "mldsa_public", "pq_sig", "pq_sig_mldsa")


def unb64(text):
    return base64.b64decode(text)


def spy_requests(monkeypatch):
    sent = []
    real = account_sync.AccountServer._request

    def request(self, method, path, body=None, headers=None):
        sent.append((method, path, body))
        return real(self, method, path, body=body, headers=headers)
    monkeypatch.setattr(account_sync.AccountServer, "_request", request)
    return sent


def wrapped_keys_sent(sent):
    """Every wrapped key the client sent, from any request."""
    found = []
    for _, _, body in sent:
        if not isinstance(body, dict):
            continue
        if body.get("wrapped_key"):
            found.append(body["wrapped_key"])
        found += list((body.get("wrapped_keys") or {}).values())
    return found


def entry_of(server, vault_id, member):
    return read_members(server, vault_id)["members"][member]


def pq_signed(server, vault_id, member, keyset):
    members = read_members(server, vault_id)
    e = members["members"][member]
    message = account_sync.key_message(
        vault_id, int(members.get("key_generation", 0)), member,
        e["wrapped_key"], e["key_signer"])
    return bool(e.get("key_sig_pq")) and ac.verify_pq(
        ac.mldsa_public_of(keyset), message, e["key_sig_pq"])


def server_wraps(server, vault_id):
    return {n: ac.wrap_kind(m["wrapped_key"])
            for n, m in read_members(server, vault_id)["members"].items()}


# ===========================================================================
# A world from before post-quantum (SecretSpace 4.14)
# ===========================================================================
def to_4_14(server, device, people, vaults):
    """
    Take the server and the devices back to what SecretSpace 4.14 left:
    no PQ keys on the server, every vault key wrapped the classic way and
    signed with Ed25519 only, no seals, nothing post-quantum remembered on
    any device. ``people``: [(device, account)]; ``vaults``: {vault id: key}.
    Built with 5.0 with sealing off, so the vaults hold no seals already.
    Returns the accounts unlocked anew from their files.
    """
    keysets = {a.username: a.keyset for _, a in people}
    publics = {a.username: ac.public_key_of(a.keyset) for _, a in people}
    for name in keysets:
        record, path = server_record(server, name)
        for field in PQ_FIELDS:
            record.pop(field, None)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(record, f)
    classic = {}
    for vault_id, key in vaults.items():
        members = read_members(server, vault_id)
        generation = int(members.get("key_generation", 0))
        for name, e in members["members"].items():
            wrapped = ac.wrap_key(publics[name], key, bytes.fromhex(vault_id),
                                  name)
            e["wrapped_key"] = wrapped
            e["key_sig"] = ac.sign(keysets[e["key_signer"]], account_sync.key_message(
                vault_id, generation, name, wrapped, e["key_signer"]))
            e.pop("key_sig_pq", None)
            classic[(vault_id, name)] = wrapped
        write_members(server, vault_id, members)
    again = []
    for where, account in people:
        device(where)
        info = accounts._read_info(account.username, account.keyset)
        info.pop("pq_published", None)
        info.pop("pq_keys_seen", None)
        info.pop("pq_on", None)
        for vault_id, record in (info.get("vaults") or {}).items():
            record.pop("wrap_kinds", None)
            if (vault_id, account.username) in classic:
                record["wrapped_key"] = classic[(vault_id, account.username)]
        for seen in (info.get("fingerprints_seen") or {}).values():
            seen.pop("mlkem_public", None)
            seen.pop("mldsa_public", None)
        accounts._write_info(account.username, info, account.keyset)
        again.append(accounts.unlock(account.username, PW))
    device(people[0][0])
    return again


@pytest.fixture
def old_team(server, device, alice, bob, monkeypatch):    # noqa: F811
    """alice's vault Team shared with bob, an entry by each, both devices
    synced -- then everything taken back to 4.14 (no PQ anywhere)."""
    # (A context of its own: undoing the whole monkeypatch would also undo
    # the data folder and the cheap Argon2 of the other fixtures.)
    with monkeypatch.context() as m:
        m.setattr(changelog, "make_seal", lambda *a, **k: None)
        vault_id = alice.create_vault("Team").hex
        add_entry(alice, vault_id, "Router")
        sync_all(alice)
        share(alice, vault_id, "bob")
        device("b")
        sync_all(bob)
        add_entry(bob, vault_id, "Printer")
        sync_all(bob)
        device("a")
        sync_all(alice)
        key = alice.vault_file(vault_id)._key
    a, b = to_4_14(server, device, [("a", alice), ("b", bob)], {vault_id: key})
    assert all(not server_record(server, n)[0].get("mlkem_public")
               for n in ("alice", "bob"))
    assert set(server_wraps(server, vault_id).values()) == {"classic"}
    assert not changelog.seals_of(a.vault_file(vault_id).load())
    return a, b, vault_id


# ===========================================================================
# 1. No switch
# ===========================================================================
def test_post_quantum_is_always_on_even_for_an_old_switched_off_file(device):
    account = new_account().save()
    info = dict(account.info, pq_on=False)          # what 4.15 - 4.17 wrote
    accounts._write_info("alice", info, account.keyset)
    again = accounts.unlock("alice", PW)
    assert again.pq_enabled and again.pq_ready
    assert again.info.get("pq_on") is False         # read, left as it is
    assert not hasattr(account_sync, "set_pq_protection")
    assert not hasattr(again, "set_pq_enabled")


def test_settings_shows_a_status_line_and_no_switch(server, alice):
    import dialogs
    assert dialogs.pq_hint(alice).startswith("Always on.")
    assert "on the server" in dialogs.pq_hint(alice)
    import inspect
    assert "CTkSwitch" not in inspect.getsource(dialogs.pq_setting)


def test_sign_up_carries_the_pq_keys(server, device, monkeypatch):
    sent = spy_requests(monkeypatch)
    account = new_account().save()
    assert account_sync.connect(account, server.url, "", TOKEN) == "created"
    body = next(b for m, p, b in sent if (m, p) == ("POST", "/v2/accounts"))
    assert all(body.get(f) for f in PQ_FIELDS)
    assert ac.verify_pq_keys(ac.signing_key_of(account.keyset), "alice", body)
    record = server_record(server, "alice")[0]
    assert unb64(record["mlkem_public"]) == ac.mlkem_public_of(account.keyset)
    assert account.pq_published


def test_the_server_refuses_a_sign_up_without_pq_keys(server, device, monkeypatch):
    monkeypatch.setattr(ac, "sign_pq_keys", lambda keyset, username: {})
    account = new_account().save()
    with pytest.raises(SyncError):
        account_sync.connect(account, server.url, "", TOKEN)
    assert account.server is None


def test_keys_missing_on_the_server_are_published_at_the_next_sync(server, alice):
    record, path = server_record(server, "alice")
    for field in PQ_FIELDS:
        record.pop(field)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f)
    alice.set_pq_published(False)
    sync_all(alice)
    assert server_record(server, "alice")[0]["mlkem_public"]
    assert alice.pq_published


def test_joining_a_server_publishes_missing_keys(server, device, alice):
    record, path = server_record(server, "alice")
    for field in PQ_FIELDS:
        record.pop(field)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f)
    again = accounts.unlock("alice", PW)
    assert account_sync.connect(again, server.url, "", "") == "joined"
    assert server_record(server, "alice")[0]["mldsa_public"]


def test_a_server_older_than_5_0_is_refused(server, alice, monkeypatch):
    real = account_sync.AccountServer.health

    def health(self):
        found = dict(real(self))
        found["features"] = [f for f in found["features"] if f != "pq-only"]
        return found
    monkeypatch.setattr(account_sync.AccountServer, "health", health)
    with pytest.raises(SyncError, match="5.0.0 or newer"):
        sync_all(alice)


def test_the_server_says_pq_only_and_5_0(server):
    health = account_sync.AccountServer(server.url).health()
    assert "pq-only" in health["features"]
    # (The version comes from version.py beside the server, which the test
    # copy has not: the server repositories' own tests check "5.0.0".)
    assert health["min_client"]["windows"] == "5.0.0"


# ===========================================================================
# 2. Writes: only hybrid, always key_sig_pq; every batch sealed
# ===========================================================================
def test_create_share_and_rotate_write_only_hybrid_dual_signed(
        server, device, alice, bob, monkeypatch):           # noqa: F811
    sent = spy_requests(monkeypatch)
    vault_id = alice.create_vault("Box").hex
    add_entry(alice, vault_id, "Bank")
    sync_all(alice)
    share(alice, vault_id, "bob")
    rotate(alice, vault_id)
    keys = wrapped_keys_sent(sent)
    assert len(keys) >= 4
    assert all(len(unb64(k)) == ac.WRAPPED_PQ_LEN for k in keys)
    rotate_body = next(b for m, p, b in sent if p.endswith("/rotate"))
    assert sorted(rotate_body["key_sigs_pq"]) == ["alice", "bob"]
    assert server_wraps(server, vault_id) == {"alice": "pq", "bob": "pq"}
    assert pq_signed(server, vault_id, "alice", alice.keyset)
    assert pq_signed(server, vault_id, "bob", alice.keyset)


def test_the_server_refuses_a_classic_wrap_and_a_missing_pq_signature(
        server, alice):
    vault_id = ac.new_vault_id()
    key = ac.new_vault_key()
    classic = ac.wrap_key(ac.public_key_of(alice.keyset), key, vault_id, "alice")
    hybrid = ac.wrap_key_pq(ac.public_key_of(alice.keyset),
                            ac.mlkem_public_of(alice.keyset), key, vault_id,
                            "alice")
    name = ac.seal_vault_name(key, vault_id, "X")

    def create(wrapped, with_pq):
        sig = account_sync.sign_key(alice, vault_id.hex(), 0, "alice", wrapped)
        pq = ac.sign_pq(alice.keyset, account_sync.key_message(
            vault_id.hex(), 0, "alice", wrapped, "alice")) if with_pq else ""
        return with_server(alice, lambda s: s.create_vault(
            vault_id.hex(), name, wrapped, sig, pq))
    with pytest.raises(SyncError, match="not post-quantum"):
        create(classic, True)
    with pytest.raises(SyncError, match="post-quantum signature is missing"):
        create(hybrid, False)
    create(hybrid, True)


def test_every_batch_is_sealed_with_no_switch(server, alice):
    vault_id = alice.create_vault("Box").hex
    add_entry(alice, vault_id, "One")
    add_entry(alice, vault_id, "Two")
    sync_all(alice)
    data = alice.vault_file(vault_id).load()
    seals = changelog.seals_of(data)
    assert len(seals) == 1
    mine = ac.mldsa_public_of(alice.keyset)
    assert all(changelog.pq_checked(l, seals, vault_id, mine)
               for l in changelog.lines_of(data))


# ===========================================================================
# 3. The key check
# ===========================================================================
def listed(server, account, vault_id):
    return next(v for v in with_server(account, lambda s: s.me())["vaults"]
                if v["id"] == vault_id)


def strip_pq_sig(server, vault_id, member):
    members = read_members(server, vault_id)
    members["members"][member]["key_sig_pq"] = ""
    write_members(server, vault_id, members)


def check(account, there, **kw):
    return with_server(account, lambda s: account_sync.check_key(
        account, s, there, "Box", **kw))


def test_own_key_without_pq_signature_is_refused_once_own_keys_are_known(
        server, alice):
    vault_id = alice.create_vault("Box").hex
    sync_all(alice)
    strip_pq_sig(server, vault_id, "alice")
    there = listed(server, alice, vault_id)
    assert alice.pq_published and alice.pq_keys_seen
    with pytest.raises(KeyNotTrusted, match="requires it"):
        check(alice, there)
    # Before this device knew its keys to be published (the first 5.0 sync
    # of an older account): the back-fill window, Ed25519 alone.
    assert check(alice, there, own_pq_known=False) == "alice"


def test_a_server_hiding_the_own_keys_later_does_not_reopen_the_window(
        server, device, alice):
    vault_id = alice.create_vault("Box").hex
    sync_all(alice)
    strip_pq_sig(server, vault_id, "alice")
    record, path = server_record(server, "alice")
    for field in PQ_FIELDS:
        record.pop(field)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f)
    # (another device of alice's would now take the key on Ed25519 alone;
    # this one has seen her keys there and does not)
    sync_all(alice)                         # publishes them again
    strip_pq_sig(server, vault_id, "alice")  # (the sync back-filled it)
    alice.set_pq_published(False)           # as if the server said otherwise
    assert alice.pq_keys_seen
    with pytest.raises(KeyNotTrusted, match="requires it"):
        check(alice, listed(server, alice, vault_id))


def test_a_pinned_contacts_key_without_pq_signature_is_refused(team, server, device):
    alice, bob, vault_id = team
    device("b")
    assert bob.contact("alice")["mldsa_public"]           # pinned with PQ keys
    strip_pq_sig(server, vault_id, "bob")
    there = listed(server, bob, vault_id)
    with pytest.raises(KeyNotTrusted, match="requires it"):
        check(bob, there)
    # A new vault from alice whom bob has never met: her keys are looked up
    # and checked, so known too.
    info = accounts._read_info("bob", bob.keyset)
    info["fingerprints_seen"] = {}
    accounts._write_info("bob", info, bob.keyset)
    fresh = accounts.unlock("bob", PW)
    with pytest.raises(KeyNotTrusted, match="requires it"):
        check(fresh, there)
    assert fresh.contact("alice") is None                # nothing kept


def test_a_contact_without_known_pq_keys_is_taken_on_ed25519(team, server, device):
    alice, bob, vault_id = team
    device("b")
    strip_pq_sig(server, vault_id, "bob")
    info = accounts._read_info("bob", bob.keyset)
    for seen in info["fingerprints_seen"].values():
        seen.pop("mlkem_public")
        seen.pop("mldsa_public")
    accounts._write_info("bob", info, bob.keyset)
    fresh = accounts.unlock("bob", PW)
    there = listed(server, fresh, vault_id)
    assert check(fresh, there, held_from="alice") == "alice"


def test_a_present_pq_signature_must_still_verify(team, server, device):
    alice, bob, vault_id = team
    members = read_members(server, vault_id)
    e = members["members"]["bob"]
    e["key_sig_pq"] = ac.sign_pq(bob.keyset, b"something else")
    write_members(server, vault_id, members)
    device("b")
    with pytest.raises(KeyNotTrusted):
        check(bob, listed(server, bob, vault_id))


# ===========================================================================
# 4. Activity
# ===========================================================================
def test_activity_marks_sealed_not_sealed_yet_and_classic(team, device):
    import sharing_ui
    alice, bob, vault_id = team
    device("a")
    sync_all(alice)                         # alice's lines sealed
    add_entry(alice, vault_id, "Fresh")     # not synced yet: no seal
    data = alice.vault_file(vault_id).load()
    rows = sharing_ui.activity_rows(alice, vault_id, data)
    marks = {what: (state, pq) for _, who, what, state, pq in rows}
    assert marks["added “Router”"] == (changelog.OK, sharing_ui.PQ_SEALED)
    assert marks["added “Fresh”"] == (changelog.OK, sharing_ui.PQ_NOT_SEALED)
    # An author whose PQ keys this PC does not know: classic.
    info = accounts._read_info("alice", alice.keyset)
    info["fingerprints_seen"]["bob"].pop("mlkem_public")
    info["fingerprints_seen"]["bob"].pop("mldsa_public")
    accounts._write_info("alice", info, alice.keyset)
    device("b")
    add_entry(bob, vault_id, "ByBob")
    sync_all(bob)
    device("a")
    fresh = accounts.unlock("alice", PW)
    data = sync_vault(fresh, vault_id)
    rows = sharing_ui.activity_rows(fresh, vault_id, data)
    marks = {what: (state, pq) for _, who, what, state, pq in rows}
    assert marks["added “ByBob”"] == (changelog.OK, sharing_ui.PQ_CLASSIC)
    # "Not sealed yet" is never BAD: Ed25519 alone decides that.
    assert all(state == changelog.OK for _, _, _, state, _ in rows)


# ===========================================================================
# 5. Automatic upgrade (owner decision U)
# ===========================================================================
def due(account, vault_id):
    return with_server(account, lambda s: account_sync.pq_upgrade_due(
        account, s, vault_id))


def upgrade(account):
    local = {v: account.vault_file(v).load() for v in account.vault_ids()
             if v != account.personal_id}
    return with_server(account, lambda s: account_sync.upgrade_vaults(
        account, s, local))


def test_a_classic_vault_is_upgraded_once_every_member_has_pq_keys(
        old_team, server, device):
    alice, bob, vault_id = old_team
    sync_all(alice)                         # publishes alice's keys
    assert not due(alice, vault_id)         # bob has no PQ keys yet
    assert upgrade(alice) == {}
    assert set(server_wraps(server, vault_id).values()) == {"classic"}
    device("b")
    sync_all(bob)                           # bob's first 5.0 sync
    device("a")
    # Shared before 5.4: whom alice let in is not on her PC yet. She is asked
    # once; nothing changes until then.
    assert not due(alice, vault_id) and upgrade(alice) == {}
    assert alice.vault_record(vault_id)["check_members"] is True
    assert set(server_wraps(server, vault_id).values()) == {"classic"}
    confirm(alice, vault_id, "bob")
    assert due(alice, vault_id)
    done = upgrade(alice)
    assert list(done) == [vault_id]
    assert not due(alice, vault_id)
    assert server_wraps(server, vault_id) == {"alice": "pq", "bob": "pq"}
    assert read_members(server, vault_id)["key_generation"] == 1
    assert upgrade(alice) == {}             # once: nothing left to do
    device("b")
    changes = sync_all(bob)
    assert changes.rekeyed == ["Team"]
    assert {e["site"] for e in bob.vault_file(vault_id).load()["accounts"]} \
        == {"Router", "Printer"}


def test_only_an_owner_upgrades(old_team, server, device):
    alice, bob, vault_id = old_team
    sync_all(alice)
    device("b")
    sync_all(bob)
    assert not due(bob, vault_id)           # an editor
    assert upgrade(bob) == {}
    assert set(server_wraps(server, vault_id).values()) == {"classic"}


def test_the_members_upgrade_card_is_gone():
    import inspect
    import sharing_ui
    assert not hasattr(account_sync, "pq_upgrade_offered")
    source = inspect.getsource(sharing_ui)
    assert "_upgrade_row" not in source and "pq_upgrade_offered" not in source
    assert 'small_button(row, "Upgrade' not in source


def test_the_sync_summary_names_upgraded_vaults():
    import inspect
    import account_sync_ui
    source = inspect.getsource(account_sync_ui)
    assert "account_sync.upgrade_vaults" in source
    assert "new post-quantum key for: " in source


# ===========================================================================
# 6. Fingerprint v2
# ===========================================================================
def v2(ks):
    digest = hashlib.sha256(
        b"SecretSpace4 fingerprint v2" + ac.public_key_of(ks)
        + ac.signing_key_of(ks) + ac.mlkem_public_of(ks)
        + ac.mldsa_public_of(ks)).digest()
    digits = str(int.from_bytes(digest[:12], "big") % 10 ** 24).zfill(24)
    return " ".join(digits[i:i + 4] for i in range(0, 24, 4))


def test_the_own_fingerprint_is_v2_as_designed(device):
    new = new_account()
    account = new.save()
    assert account.fingerprint == v2(account.keyset) == new.fingerprint
    v1 = ac.fingerprint(ac.public_key_of(account.keyset)
                        + ac.signing_key_of(account.keyset))
    assert account.fingerprint != v1


def test_a_contacts_fingerprint_is_v2_with_pq_keys_and_v1_without(team, server):
    alice, bob, _ = team
    keys = with_server(alice, lambda s: account_sync.lookup_contact(alice, s, "bob"))
    assert keys["fingerprint"] == v2(bob.keyset) and keys["fingerprint_v2"]
    record, path = server_record(server, "bob")
    for field in PQ_FIELDS:
        record.pop(field)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f)
    info = accounts._read_info("alice", alice.keyset)
    info["fingerprints_seen"]["bob"].pop("mlkem_public")
    info["fingerprints_seen"]["bob"].pop("mldsa_public")
    accounts._write_info("alice", info, alice.keyset)
    fresh = accounts.unlock("alice", PW)
    keys = with_server(fresh, lambda s: account_sync.lookup_contact(fresh, s, "bob"))
    assert not keys["fingerprint_v2"]
    assert keys["fingerprint"] == ac.fingerprint(
        ac.public_key_of(bob.keyset) + ac.signing_key_of(bob.keyset))


def test_a_contact_verified_before_5_0_stays_verified(old_team, server, device):
    alice, bob, vault_id = old_team
    keys = with_server(alice, lambda s: account_sync.lookup_contact(alice, s, "bob"))
    account_sync.trust_contact(alice, keys, True)          # compared in 4.x
    device("b")
    sync_all(bob)                                          # publishes
    device("a")
    keys = with_server(alice, lambda s: account_sync.lookup_contact(alice, s, "bob"))
    assert keys["status"] == "known" and keys["verified"]
    assert keys["fingerprint_v2"]
    account_sync.note_pq_keys(alice, keys)
    assert alice.contact("bob")["verified"]
    assert alice.contact("bob")["mldsa_public"] == ac.mldsa_public_of(bob.keyset)


def test_the_fingerprint_dialog_says_the_number_changed():
    import sharing_ui
    text = sharing_ui.fingerprint_note({"username": "bob", "fingerprint_v2": True})
    assert "changed in SecretSpace 5.0" in text and "compare once more" in text
    assert "no post-quantum keys" in sharing_ui.fingerprint_note(
        {"username": "bob", "fingerprint_v2": False})


def test_the_fingerprint_v2_vectors():
    with open(VECTORS, encoding="utf-8") as f:
        cases = json.load(f)["fingerprint_v2"]
    assert len(cases) == 3
    for case in cases:
        ks = case["keyset"]
        assert case["fingerprint_v2"] == v2(ks) == ac.own_fingerprint(ks)
        assert unb64(case["hashed"]) == (
            b"SecretSpace4 fingerprint v2" + unb64(case["public_key"])
            + unb64(case["signing_key"]) + unb64(case["mlkem_public"])
            + unb64(case["mldsa_public"]))
        assert hashlib.sha256(unb64(case["hashed"])).hexdigest() == case["sha256"]
        assert case["fingerprint_v1"] == ac.fingerprint(
            unb64(case["public_key"]) + unb64(case["signing_key"]))


# ===========================================================================
# 7. Sharing needs PQ keys
# ===========================================================================
def test_sharing_with_an_account_without_pq_keys_is_refused(
        server, device, alice, bob):                       # noqa: F811
    record, path = server_record(server, "bob")
    for field in PQ_FIELDS:
        record.pop(field)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f)
    vault_id = alice.create_vault("Box").hex
    sync_all(alice)
    with pytest.raises(SyncError, match="has no post-quantum keys yet"):
        share(alice, vault_id, "bob")
    assert list(read_members(server, vault_id)["members"]) == ["alice"]


def test_the_server_also_refuses_a_member_without_pq_keys(server, device, alice, bob):
    record, path = server_record(server, "bob")
    for field in PQ_FIELDS:
        record.pop(field)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f)
    vault_id = alice.create_vault("Box").hex
    sync_all(alice)
    file = alice.vault_file(vault_id)
    wrapped = ac.wrap_key_pq(ac.public_key_of(bob.keyset),
                             ac.mlkem_public_of(bob.keyset), file._key, file.id,
                             "bob")
    message = account_sync.key_message(vault_id, 0, "bob", wrapped, "alice")
    with pytest.raises(SyncError, match="update SecretSpace to 5.0"):
        with_server(alice, lambda s: s.put_member(
            vault_id, "bob", "editor", wrapped, ac.sign(alice.keyset, message),
            ac.sign_pq(alice.keyset, message)))


# ===========================================================================
# 8. A direct jump from 4.14
# ===========================================================================
def test_a_direct_jump_from_4_14_works_end_to_end(old_team, server, device,
                                                  monkeypatch):
    alice, bob, vault_id = old_team
    # Classic wraps still open: both read the vault before anything else.
    assert alice.vault_file(vault_id).load()["accounts"]
    assert ac.wrap_kind(alice.vault_record(vault_id)["wrapped_key"]) == "classic"

    # alice's first 5.0 sync: publishes, back-fills what she signed (her copy
    # and bob's), seals her lines.
    sync_all(alice)
    assert server_record(server, "alice")[0]["mlkem_public"]
    assert alice.pq_published
    assert pq_signed(server, vault_id, "alice", alice.keyset)
    assert pq_signed(server, vault_id, "bob", alice.keyset)
    seals = changelog.seals_of(alice.vault_file(vault_id).load())
    assert [s["by"] for s in seals] == ["alice"]

    # bob's first 5.0 sync: publishes and seals his own lines too.
    device("b")
    sync_all(bob)
    assert server_record(server, "bob")[0]["mlkem_public"]
    data = bob.vault_file(vault_id).load()
    assert sorted(s["by"] for s in changelog.seals_of(data)) == ["alice", "bob"]

    # alice's next sync upgrades the vault by itself (U), once she has said
    # that bob belongs in it ...
    device("a")
    sync_all(alice)
    confirm(alice, vault_id, "bob")
    assert list(upgrade(alice)) == [vault_id]
    assert server_wraps(server, vault_id) == {"alice": "pq", "bob": "pq"}
    # ... and bob takes the new key, which is dual-signed and required so.
    device("b")
    assert sync_all(bob).rekeyed == ["Team"]
    assert ac.wrap_kind(bob.vault_record(vault_id)["wrapped_key"]) == "pq"
    assert bob.contact("alice")["mldsa_public"] == ac.mldsa_public_of(alice.keyset)

    # Every line of both is post-quantum sealed and checked on both sides.
    import sharing_ui
    for where, account in (("a", alice), ("b", bob)):
        device(where)
        data = sync_vault(account, vault_id)
        rows = sharing_ui.activity_rows(account, vault_id, data)
        assert rows and all(state == changelog.OK and pq == sharing_ui.PQ_SEALED
                            for _, _, _, state, pq in rows), rows


def test_a_new_device_of_a_4_14_account_signs_in_straight_into_5_0(
        old_team, server, device):
    alice, bob, vault_id = old_team
    device("c")
    account, _ = account_sync.sign_in(server.url, "", "alice", PW,
                                      alice.secret_key_text)
    # Its own keys were never published: Ed25519 alone takes the old key,
    # then this device publishes and back-fills it.
    assert vault_id in account.vault_ids()
    assert account.pq_published
    assert pq_signed(server, vault_id, "alice", alice.keyset)
    assert {e["site"] for e in account.vault_file(vault_id).load()["accounts"]} \
        >= {"Router"}
