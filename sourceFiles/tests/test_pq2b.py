"""
Post-quantum protection, step 2b (DESIGN-PQC.md §13): seals on the change
log. Each author's new lines get ONE ML-DSA-65 seal per sync -- a list of
(line id, SHA-256 of the line's signed message) with one signature -- in
the vault's top-level ``change_seals``. Per-line Ed25519 stays and alone
decides OK / BAD; a seal only adds the "post-quantum" mark in Activity.

- made at sync (account_sync.AccountSync), when this account's PQ is ready;
- merged by id, kept while they cover a line still in the log, at most 200;
- a line is post-quantum checked only by a seal of its OWN author that
  lists its current hash and verifies with the author's checked ML-DSA key;
- an app from before 4.17 keeps the key as one it does not know.

Also: the step 2a back-fill skips a listed copy whose wrapped key is junk.
"""

import base64
import copy
import hashlib
import json

import pytest

import account_crypto as ac
import account_sync
import accounts
import changelog
import sync
import vault

from test_account_sync import (PW, alice, cheap_argon2, device,  # noqa: F401
                               server)
from test_account_vaults import sync_all, sync_vault
from test_account_sharing import add_entry, bob, team  # noqa: F401
from test_pq import VECTORS
from test_pq2 import (posted_for, shared_before_pq, spy_requests,  # noqa: F401
                      tampered_members)

VAULT = "ab" * 16


def unb64(text):
    return base64.b64decode(text)


def line_by(keyset, who, n, vault_hex=VAULT, **more):
    """A signed log line by ``who``, as changelog.record writes one."""
    line = dict({"id": f"{n:016x}", "at": f"2026-12-05T10:{n // 60 % 60:02d}:"
                 f"{n % 60:02d}.{n:06d}+00:00", "by": who, "action": "edited",
                 "entry": f"e{n}", "title": f"Site {n}", "fields": ["password"],
                 "count": 0, "sig": "", "v": ac.NOW.number}, **more)
    line["sig"] = ac.sign(keyset, changelog.message(vault_hex, line))
    return line


@pytest.fixture(scope="module")
def people():
    return {"alice": ac.new_keyset(), "bob": ac.new_keyset()}


def key(people, who):
    return ac.mldsa_public_of(people[who])


# ===========================================================================
# A. Making and checking a seal
# ===========================================================================
def test_a_seal_round_trip_covers_the_authors_new_lines_once(people):
    ks = people["alice"]
    lines = [line_by(ks, "alice", n) for n in range(3)]
    seal = changelog.make_seal(ks, VAULT, "alice", lines)
    assert [c[0] for c in seal["covers"]] == [l["id"] for l in lines]
    assert len(unb64(seal["sig_pq"])) == 3309
    assert changelog.seal_valid(seal, VAULT, key(people, "alice"))
    assert not changelog.seal_valid(seal, "cd" * 16, key(people, "alice"))
    assert all(changelog.pq_checked(l, [seal], VAULT, key(people, "alice"))
               for l in lines)
    assert not changelog.pq_checked(lines[0], [seal], VAULT, None)
    # nothing new: no seal; one new line: a seal of that line alone
    assert changelog.make_seal(ks, VAULT, "alice", lines, [seal]) is None
    assert seal["id"] == changelog.seal_id_of(seal["sig_pq"]) \
        == hashlib.sha256(unb64(seal["sig_pq"])).hexdigest()[:16]
    more = lines + [line_by(ks, "alice", 3)]
    second = changelog.make_seal(ks, VAULT, "alice", more, [seal])
    assert [c[0] for c in second["covers"]] == [more[3]["id"]]
    assert changelog.seal_message(VAULT, seal) == json.dumps(
        ["SecretSpace4 change seal", VAULT, "alice", seal["at"],
         seal["covers"]], separators=(",", ":")).encode()


def test_a_seal_lists_only_the_authors_own_genuine_lines(people):
    ks = people["alice"]
    mine = line_by(ks, "alice", 1)
    theirs = line_by(people["bob"], "bob", 2)
    # bob, who holds the vault key too, writes a line under alice's name
    forged = line_by(people["bob"], "alice", 3)
    seal = changelog.make_seal(ks, VAULT, "alice", [mine, theirs, forged])
    assert [c[0] for c in seal["covers"]] == [mine["id"]]
    assert changelog.make_seal(ks, VAULT, "alice", [theirs, forged]) is None


def test_a_seal_forged_under_this_name_does_not_stop_the_real_one(people):
    ks = people["alice"]
    lines = [line_by(ks, "alice", n) for n in range(2)]
    fake = changelog.make_seal(people["bob"], VAULT, "bob", [
        line_by(people["bob"], "bob", 9)])
    fake = dict(fake, by="alice", covers=[[l["id"], changelog.line_hash(VAULT, l)]
                                          for l in lines])
    assert changelog.unsealed(ks, VAULT, "alice", lines, [fake]) == lines
    assert changelog.make_seal(ks, VAULT, "alice", lines, [fake]) is not None


def test_a_line_changed_after_sealing_is_not_pq_checked(people):
    ks = people["alice"]
    line = line_by(ks, "alice", 1)
    seal = changelog.make_seal(ks, VAULT, "alice", [line])
    changed = line_by(ks, "alice", 1, title="Another title")   # re-signed even
    assert changed["id"] == line["id"]
    assert changelog.check(changed, VAULT, ac.signing_key_of(ks)) == changelog.OK
    assert not changelog.pq_checked(changed, [seal], VAULT, key(people, "alice"))
    assert changelog.seal_problems([changed], [seal], VAULT,
                                   lambda who: key(people, who)) \
        == [(seal["id"], "alice", "line changed")]
    assert changelog.seal_problems([line], [seal], VAULT,
                                   lambda who: key(people, who)) == []


def test_a_seal_by_another_author_never_checks_a_line(people):
    line = line_by(people["alice"], "alice", 1)
    # bob seals alice's line (a valid seal of his, over the right hash)
    seal = signed_seal(people["bob"], "bob", [line])
    assert changelog.seal_valid(seal, VAULT, key(people, "bob"))
    for who in ("alice", "bob"):
        assert not changelog.pq_checked(line, [seal], VAULT, key(people, who))
    # ... nor does one that says "alice" but is signed by bob
    seal = signed_seal(people["bob"], "alice", [line])
    assert not changelog.pq_checked(line, [seal], VAULT, key(people, "alice"))


def signed_seal(keyset, by, lines, at="2026-12-05T11:00:00", hashes=None):
    """A seal over ``lines`` saying ``by``, signed with ``keyset``."""
    seal = {"by": by, "at": at, "covers": [
        [l["id"], (hashes or {}).get(l["id"], changelog.line_hash(VAULT, l))]
        for l in lines]}
    sig = ac.sign_pq(keyset, changelog.seal_message(VAULT, seal))
    return {"id": changelog.seal_id_of(sig), **seal, "sig_pq": sig}


def test_a_bad_seal_is_ignored_and_noted_and_never_makes_a_line_bad(people):
    ks = people["alice"]
    line = line_by(ks, "alice", 1)
    seal = changelog.make_seal(ks, VAULT, "alice", [line])
    raw = bytearray(unb64(seal["sig_pq"]))
    raw[50] ^= 1
    sig = base64.b64encode(bytes(raw)).decode()
    broken = dict(seal, id=changelog.seal_id_of(sig), sig_pq=sig)
    assert not changelog.pq_checked(line, [broken], VAULT, key(people, "alice"))
    assert changelog.check(line, VAULT, ac.signing_key_of(ks)) == changelog.OK
    assert changelog.seal_problems([line], [broken], VAULT,
                                   lambda who: key(people, who)) \
        == [(broken["id"], "alice", "signature")]
    # no key for the author: not judged, not noted
    assert changelog.seal_problems([line], [broken], VAULT, lambda who: None) == []
    # a good seal beside the broken one still checks the line
    assert changelog.pq_checked(line, [broken, seal], VAULT, key(people, "alice"))


# ===========================================================================
# B. Merging
# ===========================================================================
def fake_seal(n, covers, by="alice", at=None):
    sig = base64.b64encode(n.to_bytes(4, "big")).decode()
    return {"id": changelog.seal_id_of(sig), "by": by,
            "at": at or f"2026-12-05T{n:08d}",
            "covers": [[c, "0" * 64] for c in covers], "sig_pq": sig}


def test_merge_unites_by_id_and_is_the_same_either_way():
    log = [{"id": i, "at": "t", "by": "alice", "action": "added"}
           for i in ("a", "b", "c")]
    one, two, three = fake_seal(1, ["a"]), fake_seal(2, ["b"]), fake_seal(3, ["c"])
    merged = changelog.merge_seals([one, two], [two, three], log=log)
    assert [s["id"] for s in merged] == [one["id"], two["id"], three["id"]]
    assert merged == changelog.merge_seals([two, three], [one, two], log=log)
    # junk is dropped; an exact duplicate is one seal
    junk = [None, "x", {"id": "zz"}, dict(one, covers=[["a", "short"]]),
            dict(one, sig_pq=""), dict(one, covers=[]),
            dict(one, id="0" * 16), dict(one, sig_pq=two["sig_pq"])]
    assert changelog.merge_seals([one] + junk, [dict(one)], log=log) == [one]
    assert changelog.seals_of({"change_seals": junk + [one]}) == [one]


def test_a_seal_whose_id_is_not_the_hash_of_its_signature_is_dropped():
    log = [{"id": "a", "at": "t", "by": "alice", "action": "added"}]
    one = fake_seal(1, ["a"])
    assert changelog.merge_seals([one], log=log) == [one]
    for bad in (dict(one, id=one["id"][::-1]), dict(one, id="0" * 16),
                dict(one, sig_pq=fake_seal(2, ["a"])["sig_pq"])):
        assert changelog.merge_seals([bad], log=log) == []
        assert changelog.seals_of({"change_seals": [bad]}) == []


def test_a_junk_seal_with_a_genuine_seals_id_never_displaces_it(people):
    ks = people["alice"]
    lines = [line_by(ks, "alice", n) for n in range(2)]
    genuine = changelog.make_seal(ks, VAULT, "alice", lines)
    mldsa = key(people, "alice")
    # another signature under the genuine id: not its hash, dropped
    other = signed_seal(people["bob"], "alice", lines)
    forged_id = dict(other, id=genuine["id"])
    # the genuine signature (so the genuine id) copied onto changed content
    # -- sorting first in every order a tie-break could use -- kept beside
    # it, never instead of it, and checking nothing
    copied = dict(genuine, at="0000", covers=[[lines[0]["id"], "0" * 64]])
    assert copied["id"] == genuine["id"]
    for junk in (forged_id, copied):
        for merged in (changelog.merge_seals([junk], [genuine], log=lines),
                       changelog.merge_seals([genuine], [junk], log=lines),
                       changelog.merge_seals([genuine, junk], log=lines),
                       changelog.merge_seals([junk, genuine], log=lines)):
            assert genuine in merged
            assert all(changelog.pq_checked(l, merged, VAULT, mldsa)
                       for l in lines)
    assert changelog.merge_seals([forged_id], [genuine], log=lines) == [genuine]
    assert changelog.merge_seals([copied], [genuine], log=lines) \
        == changelog.merge_seals([genuine], [copied], log=lines) \
        == [copied, genuine]
    assert not changelog.seal_valid(copied, VAULT, mldsa)


def test_merge_keeps_a_seal_while_one_of_its_lines_is_in_the_log():
    log = [{"id": i, "at": "t", "by": "alice", "action": "added"}
           for i in ("b", "c")]
    gone, half, live = fake_seal(1, ["a"]), fake_seal(2, ["a", "b"]), \
        fake_seal(3, ["c"])
    assert [s["id"] for s in changelog.merge_seals([gone, half, live], log=log)] \
        == [half["id"], live["id"]]
    assert changelog.merge_seals([gone, half, live], log=[]) == []


def test_merge_keeps_at_most_200_newest():
    log = [{"id": f"l{n}", "at": "t", "by": "alice", "action": "added"}
           for n in range(250)]
    seals = [fake_seal(n, [f"l{n}"]) for n in range(250)]
    merged = changelog.merge_seals(seals[::-1], log=log)
    assert len(merged) == changelog.SEALS_LIMIT == 200
    assert [s["id"] for s in merged] == [s["id"] for s in seals[50:]]


def test_a_1000_line_log_with_seals_stays_bounded(people):
    ks = people["alice"]
    lines, seals = [], []
    for batch in range(150):                    # 1500 lines, 10 per sync
        new = [line_by(ks, "alice", batch * 10 + n) for n in range(10)]
        seals.append(changelog.make_seal(ks, VAULT, "alice", new))
        lines = changelog.merge(lines, new)
        seals = changelog.merge_seals(seals, log=lines)
    assert len(lines) == changelog.CHANGES_LIMIT
    assert len(seals) == 100                    # only those of live lines
    size = len(json.dumps({"changes": lines, "change_seals": seals}))
    assert len(json.dumps(seals)) < 600_000 and size < 1_000_000
    assert changelog.pq_checked(lines[0], seals, VAULT, key(people, "alice"))
    # the worst case, a seal per line: the cap holds it under 1 MB
    one_each = [changelog.make_seal(ks, VAULT, "alice", [l]) for l in lines[-300:]]
    capped = changelog.merge_seals(seals, one_each, log=lines)
    assert len(capped) == 200 and len(json.dumps(capped)) < 1_000_000


# ===========================================================================
# C. An older app keeps the seals
# ===========================================================================
def test_an_app_from_before_4_17_passes_the_seals_on(people, monkeypatch):
    ks = people["alice"]
    lines = [line_by(ks, "alice", n) for n in range(2)]
    seal = changelog.make_seal(ks, VAULT, "alice", lines)
    entry = {"id": "e1", "site": "Router", "username": "", "password": "p",
             "updated_at": "2026-12-01T00:00:00+00:00"}
    sealed = {"accounts": [entry], "changes": lines, "change_seals": [seal]}
    plain = {"accounts": [entry], "changes": lines}
    # the old app's view: change_seals is a key it does not know
    monkeypatch.setattr(sync, "KNOWN_VAULT_KEYS",
                        sync.KNOWN_VAULT_KEYS - {changelog.SEALS_KEY})
    for base, local, remote in ((plain, plain, sealed), (sealed, sealed, plain),
                                (None, plain, sealed)):
        result = sync.merge_vaults(copy.deepcopy(base), copy.deepcopy(local),
                                   copy.deepcopy(remote))
        out = vault.validate_vault(sync.merged_vault(
            copy.deepcopy(local), sync.resolve(result), result.extra))
        assert out[changelog.SEALS_KEY] == [seal]
    monkeypatch.setattr(sync, "KNOWN_VAULT_KEYS",
                        sync.KNOWN_VAULT_KEYS | {changelog.SEALS_KEY})
    # ... and this version still checks the lines by it
    assert all(changelog.pq_checked(l, changelog.seals_of(out), VAULT,
                                    key(people, "alice")) for l in lines)


# ===========================================================================
# D. Sync
# ===========================================================================
def seals_in(account, vault_id=None):
    return changelog.seals_of(account.vault_file(vault_id).load())


def server_seals(account, vault_id):
    def work(session):
        stored = session.get_vault(vault_id)
        return changelog.seals_of(account.vault_file(vault_id).decrypt(
            stored["blob"]))
    session = account_sync.logged_in(account)
    try:
        return work(session)
    finally:
        session.logout()


def pq_marks(account, vault_id):
    import sharing_ui
    data = account.vault_file(vault_id).load()
    return [(who, what, state, pq) for _, who, what, state, pq
            in sharing_ui.activity_rows(account, vault_id, data)]


def test_one_seal_per_sync_however_many_saves(server, alice):
    vault_id = alice.create_vault("Team").hex
    for site in ("Router", "Mail", "Bank"):
        add_entry(alice, vault_id, site)
    sync_all(alice)
    [seal] = seals_in(alice, vault_id)
    assert seal["by"] == "alice" and len(seal["covers"]) == 3
    assert server_seals(alice, vault_id) == [seal]
    assert all(pq == "sealed" for _, _, _, pq in pq_marks(alice, vault_id))
    sync_all(alice)                                     # nothing new: none
    assert seals_in(alice, vault_id) == [seal]
    add_entry(alice, vault_id, "VPN")
    sync_all(alice)
    first, second = seals_in(alice, vault_id)
    assert first == seal and len(second["covers"]) == 1
    assert server_seals(alice, vault_id) == [first, second]


def test_lines_from_before_5_0_are_sealed_at_the_next_sync(server, alice,
                                                          monkeypatch):
    vault_id = alice.create_vault("Team").hex
    add_entry(alice, vault_id, "Router")
    with monkeypatch.context() as m:            # as an app before 4.17 left it
        m.setattr(changelog, "make_seal", lambda *a, **k: None)
        sync_all(alice)
    data = alice.vault_file(vault_id).load()
    assert changelog.SEALS_KEY not in data
    assert [pq for _, _, _, pq in pq_marks(alice, vault_id)] == ["not sealed yet"]
    # the lines written before get their seal at the next sync, even with
    # nothing else to sync
    sync_all(alice)
    [seal] = seals_in(alice, vault_id)
    assert len(seal["covers"]) == 1
    assert server_seals(alice, vault_id) == [seal]
    assert [pq for _, _, _, pq in pq_marks(alice, vault_id)] == ["sealed"]


def test_a_reader_never_seals(server, device, alice, monkeypatch):
    vault_id = alice.create_vault("Team").hex
    add_entry(alice, vault_id, "Router")
    with monkeypatch.context() as m:            # lines from before the seals
        m.setattr(changelog, "make_seal", lambda *a, **k: None)
        sync_all(alice)
        # something to take from the server, so the reader's sync does commit
        device("c")
        other, _ = account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
        add_entry(other, vault_id, "Mail")
        sync_all(other)
        device("a")
    cls = type(alice.vault_file(vault_id))
    real = cls.can_write
    monkeypatch.setattr(cls, "can_write", property(lambda self: False))
    sync_vault(alice, vault_id)
    assert len(changelog.lines_of(alice.vault_file(vault_id).load())) == 2
    assert seals_in(alice, vault_id) == []
    monkeypatch.setattr(cls, "can_write", real)
    sync_vault(alice, vault_id)
    assert len(seals_in(alice, vault_id)) == 1


def test_two_devices_and_a_member_all_see_the_marks(server, device, team):
    alice, bob, vault_id = team
    add_entry(alice, vault_id, "Mail")
    sync_all(alice)
    assert len(seals_in(alice, vault_id)) == 2      # one per sync
    assert [pq for _, _, _, pq in pq_marks(alice, vault_id)] == ["sealed"] * 2
    # alice's second device: her own key, nothing to look up
    device("c")
    again, _ = account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    sync_all(again)
    assert [pq for _, _, _, pq in pq_marks(again, vault_id)] == ["sealed"] * 2
    # bob holds alice's checked PQ keys (taken with the vault): marked
    device("b")
    sync_all(bob)
    assert [(s, pq) for _, _, s, pq in pq_marks(bob, vault_id)] \
        == [(changelog.OK, "sealed")] * 2
    # A PC without her PQ keys shows "classic" until Check signatures
    # fetches them
    info = accounts._read_info("bob", bob.keyset)
    info["fingerprints_seen"]["alice"].pop("mlkem_public")
    info["fingerprints_seen"]["alice"].pop("mldsa_public")
    accounts._write_info("bob", info, bob.keyset)
    bob = accounts.unlock("bob", PW)
    assert [(s, pq) for _, _, s, pq in pq_marks(bob, vault_id)] \
        == [(changelog.OK, "classic")] * 2
    import sharing_ui
    assert sharing_ui._sealed_without_keys(bob, bob.vault_file(vault_id).load()) \
        == {"alice"}
    session = account_sync.logged_in(bob)
    try:
        account_sync.note_pq_keys(bob, account_sync.lookup_contact(
            bob, session, "alice"))
    finally:
        session.logout()
    assert [(s, pq) for _, _, s, pq in pq_marks(bob, vault_id)] \
        == [(changelog.OK, "sealed")] * 2
    # bob writes a line: 5.0 seals his batch too
    add_entry(bob, vault_id, "Bank")
    sync_all(bob)
    assert [s["by"] for s in seals_in(bob, vault_id)] == ["alice", "alice", "bob"]
    assert [(who, pq) for who, _, _, pq in pq_marks(bob, vault_id)] \
        == [("bob", "sealed"), ("alice", "sealed"), ("alice", "sealed")]
    device("a")
    sync_all(alice)
    assert [(who, pq) for who, _, _, pq in pq_marks(alice, vault_id)] \
        == [("bob", "sealed"), ("alice", "sealed"), ("alice", "sealed")]


def test_a_tampered_seal_from_the_server_is_ignored_and_noted(server, device,
                                                             team):
    alice, bob, vault_id = team
    sync_all(alice)
    # bob (holding the vault key) changes alice's seal and syncs it
    device("b")
    sync_all(bob)
    file = bob.vault_file(vault_id)
    data = file.load()
    [seal] = data["change_seals"]
    # under alice's name, but signed by bob, over her line
    forged = {"by": "alice", "at": seal["at"], "covers": seal["covers"]}
    sig = ac.sign_pq(bob.keyset, changelog.seal_message(vault_id, forged))
    data["change_seals"] = [seal, {"id": changelog.seal_id_of(sig), **forged,
                                   "sig_pq": sig}]
    file.save(data)
    session = account_sync.logged_in(bob)
    try:
        stored = session.get_vault(vault_id)
        session.put_vault(vault_id, file.encrypt_for_server(data),
                          stored["revision"])
    finally:
        session.logout()
    device("a")
    sync_all(alice)
    import sharing_ui
    data = alice.vault_file(vault_id).load()
    assert [(s, pq) for _, _, _, s, pq in sharing_ui.activity_rows(
        alice, vault_id, data)] == [(changelog.OK, "sealed")]   # her own seal too
    assert [(by, why) for _, by, why in sharing_ui.ignored_seals(
        alice, vault_id, data)] == [("alice", "signature")]


# ===========================================================================
# E. The step 2a back-fill skips a junk copy
# ===========================================================================
def test_back_fill_skips_a_listed_copy_with_a_junk_wrapped_key(
        server, device, shared_before_pq, monkeypatch):
    alice, dave, erin, vault_id = shared_before_pq

    def change(listing):
        for m in listing["members"]:
            if m["username"] == "dave":
                m["signed"]["wrapped_key"] = "not base64 !"
    tampered_members(monkeypatch, change)
    sent = spy_requests(monkeypatch)
    sync_all(alice)                                     # does not stop
    assert posted_for(sent) == ["alice", "erin"]


# ===========================================================================
# F. The vectors every port is held to
# ===========================================================================
def test_the_change_seal_vectors():
    with open(VECTORS, encoding="utf-8") as f:
        group = json.load(f)["pq_change_seals"]
    vault_hex = group["vault_hex"]
    authors = {who: {k: unb64(v) for k, v in keys.items()}
               for who, keys in group["authors"].items()}
    lines = group["lines"]
    for line in lines:
        assert changelog.check(line, vault_hex, authors[line["by"]][
            "signing_key"]) == changelog.OK
        assert changelog.line_hash(vault_hex, line) == line["hash"]
    cases = group["seals"]
    assert sum(c["sig_valid"] for c in cases) >= 3
    assert sum(not c["sig_valid"] for c in cases) >= 3
    assert sum(not c["id_valid"] for c in cases) >= 2
    for c in cases:
        seal = c["seal"]
        assert (seal["id"] == hashlib.sha256(unb64(seal["sig_pq"]))
                .hexdigest()[:16]) is c["id_valid"], c["why"]
        assert (changelog.seals_of({"change_seals": [seal]}) != [])             is c["id_valid"], c["why"]
        assert base64.b64encode(changelog.seal_message(vault_hex, seal)) \
            .decode() == c["message"], c["why"]
        assert changelog.seal_valid(seal, vault_hex, authors[seal["by"]][
            "mldsa_public"]) is c["sig_valid"], c["why"]
        assert [l["id"] for l in lines if changelog.pq_checked(
            l, [seal], vault_hex, authors[l["by"]]["mldsa_public"])] \
            == c["checks"], c["why"]
