"""
Post-quantum test vectors (DESIGN-PQC.md §3, §4, §7) from the PC client's own
code, for the ports (Linux, Android, iOS) to be held to byte for byte.

    py -3 make_pq_vectors.py            (from this folder)

writes ``pq-vectors.json`` beside this file. The ports' ``tools/make_vectors.py``
can take the same groups into their own vectors.json with

    sys.path.insert(0, "<SecretSpace-Client-Windows>/sourceFiles/tests/fixtures")
    import make_pq_vectors
    v.update(make_pq_vectors.groups())

so the existing groups stay exactly as they are.

What is in it:

- ``pq_keys``: a fixed keyset -> both seeds and both public keys
  (deterministic: every port must give the same bytes), the signed message,
  the Ed25519 ``pq_sig`` (deterministic) and an ML-DSA-65 ``pq_sig_mldsa``
  (ML-DSA signing is randomised: verify only), i.e. the PUT /v2/me/pq-keys body.
- ``pq_keys_bad``: published fields that must be REFUSED (forged or swapped
  signatures, wrong name, wrong lengths).
- ``pq_wraps``: hybrid wraps (version 3) made here for fixed keysets. ML-KEM
  encapsulation is random, so these are open-only: every port must unwrap
  each one to ``vault_key``.
- ``pq_wrap_errors``: wraps that must NOT open (tampered, wrong member,
  wrong vault).
- ``pq_key_messages``: what the signature on a hybrid wrapped key covers
  (account_sync.key_message) and its Ed25519 signature.
- ``pq_key_sigs`` (step 2a): ``key_sig_pq``, the ML-DSA-65 signature over
  the same key_message, with the signer's ML-DSA public key. Verify only
  (ML-DSA signing is randomised). Each case says ``valid``: the good ones
  (with what key_message is made of, and the Ed25519 ``key_sig`` beside it)
  must verify; the bad ones (tampered, another message, another key, wrong
  length, empty, junk) must NOT -- and must not crash the verifier.
- ``fingerprint_v2`` (5.0, DESIGN-PQC.md §14 item 6): fixed keysets -> the
  fingerprint v2 over X25519 + Ed25519 + ML-KEM-768 + ML-DSA-65 public keys
  (and ``fingerprint_v1``, the 4.x one), with the exact bytes hashed.
  Deterministic.
- ``pq_change_seals`` (step 2b, DESIGN-PQC.md §13): fixed change-log lines
  (Ed25519-signed, deterministic) with each line's ``hash`` (SHA-256 of
  changelog.message), the authors' keys, and seals made here. Verify only
  (ML-DSA signing is randomised). A seal's ``id`` is content-addressed:
  the first 16 hex of SHA-256 over the raw ``sig_pq`` bytes; the signature
  does not cover the id. Each seal case gives the seal, ``id_valid`` (is
  the id that hash; a seal whose id is not is junk and dropped), its
  ``message`` (changelog.seal_message, deterministic from the seal),
  ``sig_valid`` (the id is valid AND ``sig_pq`` verifies with the ML-DSA
  key of the seal's ``by``) and ``checks``: the ids of the lines that seal
  alone makes post-quantum checked (changelog.pq_checked with each line
  author's key). Bad cases: a seal by another author than the lines, a
  name changed after signing, a line hash changed (re-signed and not), a
  signature byte changed (id left, and id made anew), an id that is not
  its signature's hash, a seal signed with another account's key.

Running this script keeps the groups already in ``pq-vectors.json`` as they
are (their random parts would otherwise change on every run) and adds the
missing ones. Delete the file to make every group anew.
"""

import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.normpath(os.path.join(HERE, "..", ".."))
if SOURCE not in sys.path:
    sys.path.insert(0, SOURCE)

import account_crypto as ac                                     # noqa: E402

OUT = os.path.join(HERE, "pq-vectors.json")


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def seeded(n):
    """Fixed bytes (the same scheme as the ports' make_vectors.py)."""
    return hashlib.sha256(b"secretspace vectors|" + str(n).encode()).digest()


def keyset(n):
    return {"x25519_private": b64(seeded(n)),
            "personal_vault_key": b64(seeded(n + 1)),
            "ed25519_seed": b64(seeded(n + 2)),
            "recovery_proof": b64(seeded(n + 3))}


def _flip(text, index):
    raw = bytearray(base64.b64decode(text))
    raw[index] ^= 0x01
    return b64(bytes(raw))


def groups() -> dict:
    import account_sync                     # late: only for key_message
    v = {}
    people = [("alex", keyset(300)), ("Mária", keyset(310)),
              ("ﬁancé", keyset(320))]                     # NFKC changes it
    v["pq_keys"] = []
    for user, ks in people:
        mlkem_seed, mldsa_seed = ac.pq_seeds(ks)
        fields = ac.sign_pq_keys(ks, user)
        message = ac.pq_keys_message(user, ac.mlkem_public_of(ks),
                                     ac.mldsa_public_of(ks))
        v["pq_keys"].append({
            "username": user, "keyset": ks,
            "public_key": b64(ac.public_key_of(ks)),
            "signing_key": b64(ac.signing_key_of(ks)),
            "mlkem_seed": b64(mlkem_seed), "mldsa_seed": b64(mldsa_seed),
            "mlkem_public": fields["mlkem_public"],
            "mldsa_public": fields["mldsa_public"],
            "message": b64(message),
            "pq_sig": fields["pq_sig"],                 # deterministic
            "pq_sig_mldsa": fields["pq_sig_mldsa"]})    # verify only

    good = v["pq_keys"][0]
    other = v["pq_keys"][1]
    fields = {k: good[k] for k in ("mlkem_public", "mldsa_public", "pq_sig",
                                   "pq_sig_mldsa")}
    bad = [
        ("Ed25519 signature forged", dict(fields, pq_sig=_flip(fields["pq_sig"], 5)),
         good["username"], good["signing_key"]),
        ("ML-DSA signature forged",
         dict(fields, pq_sig_mldsa=_flip(fields["pq_sig_mldsa"], 100)),
         good["username"], good["signing_key"]),
        ("another account's ML-KEM key",
         dict(fields, mlkem_public=other["mlkem_public"]),
         good["username"], good["signing_key"]),
        ("signed for another name", fields, "alexa", good["signing_key"]),
        ("checked against another signing key", fields, good["username"],
         other["signing_key"]),
        ("ML-KEM key too short",
         dict(fields, mlkem_public=b64(base64.b64decode(fields["mlkem_public"])[:-1])),
         good["username"], good["signing_key"]),
        ("no ML-DSA signature", dict(fields, pq_sig_mldsa=""),
         good["username"], good["signing_key"]),
    ]
    v["pq_keys_bad"] = []
    for why, f, user, signing in bad:
        try:
            ac.verify_pq_keys(base64.b64decode(signing), user, f)
        except ac.CryptoError:
            v["pq_keys_bad"].append({"why": why, "username": user,
                                     "signing_key": signing, "fields": f})
            continue
        raise SystemExit("expected a refusal: " + why)

    v["pq_wraps"] = []
    for n, (member, ks) in enumerate(people):
        for m in range(2):
            vault_id, vault_key = seeded(400 + 10 * n + m)[:16], seeded(450 + 10 * n + m)
            wrapped = ac.wrap_key_pq(ac.public_key_of(ks), ac.mlkem_public_of(ks),
                                     vault_key, vault_id, member)
            assert ac.unwrap_key(ks, wrapped, vault_id, member) == vault_key
            v["pq_wraps"].append({"keyset": ks, "member": member,
                                  "vault_id": b64(vault_id),
                                  "vault_key": b64(vault_key),
                                  "wrapped": wrapped})

    first = v["pq_wraps"][0]
    cases = [
        ("first byte (version) changed", _flip(first["wrapped"], 0)),
        ("X25519 key changed", _flip(first["wrapped"], 5)),
        ("ML-KEM ciphertext changed", _flip(first["wrapped"], 33 + 500)),
        ("nonce changed", _flip(first["wrapped"], 33 + 1088 + 3)),
        ("sealed key changed", _flip(first["wrapped"], 1180)),
        ("one byte short", b64(base64.b64decode(first["wrapped"])[:-1])),
    ]
    v["pq_wrap_errors"] = [
        {"why": why, "keyset": first["keyset"], "member": first["member"],
         "vault_id": first["vault_id"], "wrapped": w} for why, w in cases]
    v["pq_wrap_errors"] += [
        {"why": "another member", "keyset": first["keyset"], "member": "alexa",
         "vault_id": first["vault_id"], "wrapped": first["wrapped"]},
        {"why": "another vault", "keyset": first["keyset"], "member": first["member"],
         "vault_id": b64(seeded(499)[:16]), "wrapped": first["wrapped"]},
        {"why": "another account's keys", "keyset": people[1][1],
         "member": first["member"], "vault_id": first["vault_id"],
         "wrapped": first["wrapped"]},
    ]
    for case in v["pq_wrap_errors"]:
        try:
            ac.unwrap_key(case["keyset"], case["wrapped"],
                          base64.b64decode(case["vault_id"]), case["member"])
        except ac.CryptoError:
            continue
        raise SystemExit("expected a refusal: " + case["why"])

    v["pq_key_messages"] = []
    owner = people[0][1]
    for wrap in v["pq_wraps"][:3]:
        vault_hex = base64.b64decode(wrap["vault_id"]).hex()
        message = account_sync.key_message(vault_hex, 3, wrap["member"],
                                           wrap["wrapped"], "alex")
        v["pq_key_messages"].append({
            "vault_hex": vault_hex, "generation": 3, "member": wrap["member"],
            "wrapped": wrap["wrapped"], "signer": "alex",
            "message": b64(message), "signature": ac.sign(owner, message)})

    v["pq_key_sigs"] = []
    signer_public = ac.mldsa_public_of(owner)
    for n, wrap in enumerate(v["pq_wraps"][:3]):
        vault_hex = base64.b64decode(wrap["vault_id"]).hex()
        message = account_sync.key_message(vault_hex, n, wrap["member"],
                                           wrap["wrapped"], "alex")
        sig = ac.sign_pq(owner, message)
        assert ac.verify_pq(signer_public, message, sig)
        v["pq_key_sigs"].append({
            "why": "good", "valid": True,
            "vault_hex": vault_hex, "generation": n, "member": wrap["member"],
            "wrapped": wrap["wrapped"], "signer": "alex",
            "signing_key": b64(ac.signing_key_of(owner)),
            "key_sig": ac.sign(owner, message),
            "mldsa_public": b64(signer_public), "message": b64(message),
            "key_sig_pq": sig})
    first = v["pq_key_sigs"][0]
    other_message = base64.b64decode(v["pq_key_sigs"][1]["message"])
    bad = [
        ("signature byte changed", first["mldsa_public"], first["message"],
         _flip(first["key_sig_pq"], 100)),
        ("message changed", first["mldsa_public"],
         _flip(first["message"], 3), first["key_sig_pq"]),
        ("signature over another key message", first["mldsa_public"],
         first["message"], ac.sign_pq(owner, other_message)),
        ("another account's ML-DSA key", b64(ac.mldsa_public_of(people[1][1])),
         first["message"], first["key_sig_pq"]),
        ("signed by another account", first["mldsa_public"], first["message"],
         ac.sign_pq(people[1][1], base64.b64decode(first["message"]))),
        ("one byte short", first["mldsa_public"], first["message"],
         b64(base64.b64decode(first["key_sig_pq"])[:-1])),
        ("empty", first["mldsa_public"], first["message"], ""),
        ("not base64", first["mldsa_public"], first["message"], "not base64 !"),
    ]
    for why, public, message, sig in bad:
        if ac.verify_pq(base64.b64decode(public), base64.b64decode(message), sig):
            raise SystemExit("expected a refusal: " + why)
        v["pq_key_sigs"].append({"why": why, "valid": False,
                                 "mldsa_public": public, "message": message,
                                 "key_sig_pq": sig})

    v["pq_change_seals"] = change_seals(people)

    # SecretSpace 5.0 (DESIGN-PQC.md §14 item 6): fingerprint v2 =
    # SHA-256(label("fingerprint v2") + x25519 + ed25519 + mlkem + mldsa),
    # shown as 6 x 4 digits (the first 12 bytes of the digest as a big-endian
    # number mod 10^24, zero-padded). Deterministic. ``fingerprint_v1`` is
    # the 4.x one over x25519 + ed25519, still shown for an account without
    # PQ keys; ``hashed`` is everything the v2 digest covers, in order.
    v["fingerprint_v2"] = []
    for user, ks in people:
        x, ed = ac.public_key_of(ks), ac.signing_key_of(ks)
        kem, dsa = ac.mlkem_public_of(ks), ac.mldsa_public_of(ks)
        hashed = ac.NOW.label("fingerprint v2") + x + ed + kem + dsa
        v["fingerprint_v2"].append({
            "username": user, "keyset": ks,
            "public_key": b64(x), "signing_key": b64(ed),
            "mlkem_public": b64(kem), "mldsa_public": b64(dsa),
            "label": ac.NOW.label("fingerprint v2").decode("ascii"),
            "hashed": b64(hashed),
            "sha256": hashlib.sha256(hashed).hexdigest(),
            "fingerprint_v2": ac.fingerprint_v2(x, ed, kem, dsa),
            "fingerprint_v1": ac.fingerprint(x + ed)})
    return v


def change_seals(people) -> dict:
    import changelog
    (alex, alex_ks), (maria, maria_ks) = people[0], people[1]
    vault_hex = seeded(400)[:16].hex()
    lines = []
    for n, (who, ks, action, title, fields) in enumerate((
            (alex, alex_ks, "added", "Router", []),
            (alex, alex_ks, "edited", "Router", ["password"]),
            (maria, maria_ks, "edited", "Mail", ["username", "notes"]),
            (alex, alex_ks, "archived", "Old VPN", []))):
        line = {"id": seeded(410 + n)[:8].hex(),
                "at": f"2026-12-05T10:0{n}:00+00:00", "by": who,
                "action": action, "entry": seeded(420 + n)[:8].hex(),
                "title": title, "fields": fields, "count": 0, "sig": "",
                "v": ac.NOW.number}
        line["sig"] = ac.sign(ks, changelog.message(vault_hex, line))
        lines.append(line)
    keys = {alex: ac.mldsa_public_of(alex_ks), maria: ac.mldsa_public_of(maria_ks)}

    def seal(n, by, covered, signer, hashes=None):
        found = {"by": by, "at": f"2026-12-05T11:0{n}:00+00:00",
                 "covers": [[l["id"], (hashes or {}).get(
                     l["id"], changelog.line_hash(vault_hex, l))]
                     for l in covered]}
        sig = ac.sign_pq(signer, changelog.seal_message(vault_hex, found))
        return {"id": changelog.seal_id_of(sig), **found, "sig_pq": sig}

    def resigned(found):
        return dict(found, id=changelog.seal_id_of(found["sig_pq"]))

    alex_lines = [l for l in lines if l["by"] == alex]
    good = seal(0, alex, alex_lines, alex_ks)
    cases = [("good: alex seals his three lines", good),
             ("good: Mária seals her line", seal(1, maria, [lines[2]], maria_ks)),
             ("seal by another author than the line (alex lists Mária's line)",
              seal(2, alex, [lines[2]], alex_ks)),
             ("name changed after signing", dict(good, by=maria)),
             ("line hash changed after signing",
              dict(good, covers=[[good["covers"][0][0], "0" * 64]]
                   + good["covers"][1:])),
             ("line hash changed and re-signed (the line itself is not that)",
              seal(3, alex, alex_lines, alex_ks,
                   {alex_lines[0]["id"]: "0" * 64})),
             ("signature byte changed (the id left as it was)",
              dict(good, sig_pq=_flip(good["sig_pq"], 100))),
             ("signature byte changed (the id made anew from it)",
              resigned(dict(good, sig_pq=_flip(good["sig_pq"], 100)))),
             ("id not the hash of its signature", dict(good, id="0" * 16)),
             ("signed with another account's key (Mária's, by says alex)",
              seal(4, alex, alex_lines, maria_ks))]
    out = []
    for why, found in cases:
        valid = changelog.seal_valid(found, vault_hex, keys[found["by"]])
        checks = [l["id"] for l in lines
                  if changelog.pq_checked(l, [found], vault_hex, keys[l["by"]])]
        out.append({"why": why, "seal": found,
                    "id_valid": found["id"] == changelog.seal_id_of(
                        found["sig_pq"]),
                    "sig_valid": valid,
                    "message": b64(changelog.seal_message(vault_hex, found)),
                    "checks": checks})
    expect = [(True, True, 3), (True, True, 1), (True, True, 0),
              (True, False, 0), (True, False, 0), (True, True, 2),
              (False, False, 0), (True, False, 0), (False, False, 0),
              (True, False, 0)]
    if [(c["id_valid"], c["sig_valid"], len(c["checks"])) for c in out] \
            != expect:
        raise SystemExit("unexpected seal results: "
                         + repr([(c["why"], c["sig_valid"], c["checks"])
                                 for c in out]))
    return {"vault_hex": vault_hex,
            "authors": {who: {"signing_key": b64(ac.signing_key_of(ks)),
                              "mldsa_public": b64(keys[who])}
                        for who, ks in ((alex, alex_ks), (maria, maria_ks))},
            "lines": [dict(l, hash=changelog.line_hash(vault_hex, l))
                      for l in lines],
            "seals": out}


if __name__ == "__main__":
    data = {"source": "SecretSpace-Client-Windows sourceFiles/account_crypto.py "
                      "(tests/fixtures/make_pq_vectors.py)", **groups()}
    if os.path.exists(OUT):
        # The groups the ports already hold stay byte for byte as they are.
        with open(OUT, encoding="utf-8") as f:
            data.update(json.load(f))
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print("wrote", os.path.normpath(OUT))
