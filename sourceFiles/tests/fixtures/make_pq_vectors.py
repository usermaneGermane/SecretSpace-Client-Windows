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
    return v


if __name__ == "__main__":
    data = {"source": "SecretSpace-Client-Windows sourceFiles/account_crypto.py "
                      "(tests/fixtures/make_pq_vectors.py)", **groups()}
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print("wrote", os.path.normpath(OUT))
