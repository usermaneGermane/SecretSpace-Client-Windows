"""
The change log inside a vault (phase 4): who changed what, and when.

Before 3.0 everyone who could open a vault was the same person to the app,
so a change carried no name. Now every save by an account adds lines to the
vault's own log -- "nikola added Router", "user1 changed the password of
Mail" -- which travel with the vault (encrypted under its key, merged by
sync) and can be read by every member.

What a line holds: who, when, what kind of change, which entry (its id and
its title at that time) and which *fields* changed. Never a value: no
password, no username, no note.

What is not recorded, on purpose: who looked at an entry or copied a
password. This is accounting of changes, not surveillance.

Every line is signed with its author's account key (Ed25519). All editors
of a vault hold the vault's key, so without a signature any of them could
write a line under someone else's name; with it, a line whose signature
does not match its author's key is shown as such. Each author's new lines
are also covered by an ML-DSA-65 signature, one for a batch: a seal (see
"Post-quantum seals" below).

A line says which format it was signed in (``v``; none means 1, from
SecretSpace 3). Lines are never signed again -- only their author could --
so an old line keeps being checked the way it was signed, and a vault that
a member with an older app still opens gets its new lines the old way too.

Pure: dicts in, dicts out. Nothing here touches a file, a server or a widget.
"""

import base64
import hashlib
import json
import os
import re

import account_crypto
import moves
import vault

#: The vault's top-level key holding the log. Top-level keys other than
#: "accounts" pass through vault.validate_vault untouched.
CHANGES_KEY = "changes"

#: Lines kept per vault, newest first out. At a dozen changes a day that is
#: most of a year; an entry's own History keeps its earlier versions anyway.
CHANGES_LIMIT = 1000

#: More added (or deleted) entries than this in one save become one line:
#: an import of 400 entries is one event, not 400.
BULK = 20

ADDED, EDITED, ARCHIVED, RESTORED, DELETED, REVERTED = (
    "added", "edited", "archived", "restored", "deleted", "reverted")
IMPORTED, DELETED_MANY, HISTORY_CLEARED, MOVED = (
    "imported", "deleted_many", "history_cleared", "moved")
ACTIONS = (ADDED, EDITED, ARCHIVED, RESTORED, DELETED, REVERTED, IMPORTED,
           DELETED_MANY, HISTORY_CLEARED, MOVED)

#: What check() says about a line.
OK, BAD, UNKNOWN = "ok", "bad", "unknown"

_TITLE_CHARS = 120

#: A newer version's action or field name. Kept as written: both are covered
#: by the line's signature, so dropping one would make it look forged.
_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_MAX_FIELDS = 64


def _clean(line):
    """A stored line in its one form, or None for junk."""
    if not isinstance(line, dict):
        return None
    action = line.get("action")
    if not isinstance(action, str) or not _NAME.fullmatch(action):
        return None
    fields = line.get("fields")
    try:
        count = max(0, int(line.get("count", 0) or 0))
    except (TypeError, ValueError):
        count = 0
    clean = {
        "id": str(line.get("id", "") or "")[:32],
        "at": str(line.get("at", "") or "")[:40],
        "by": str(line.get("by", "") or "")[:64],
        "action": action,
        "entry": str(line.get("entry", "") or "")[:64],
        "title": str(line.get("title", "") or "")[:_TITLE_CHARS],
        "fields": ([f for f in fields if isinstance(f, str)
                    and _NAME.fullmatch(f)][:_MAX_FIELDS]
                   if isinstance(fields, list) else []),
        "count": count,
        "sig": str(line.get("sig", "") or "")[:200],
    }
    if account_crypto.format_of(line.get("v")) is account_crypto.NOW:
        clean["v"] = account_crypto.NOW.number
    if not clean["id"] or not clean["at"] or not clean["by"]:
        return None
    return clean


def lines_of(data) -> list:
    """A vault's log, cleaned, oldest first."""
    raw = data.get(CHANGES_KEY) if isinstance(data, dict) else None
    return merge(raw if isinstance(raw, list) else [])


def merge(*logs) -> list:
    """
    The union of several copies of a log: each line once (by id), oldest
    first, the newest CHANGES_LIMIT kept. Deterministic, so two devices that
    hold the same lines end up with the same list.
    """
    found = {}
    for log in logs:
        for raw in log or []:
            line = _clean(raw)
            if line is not None and line["id"] not in found:
                found[line["id"]] = line
    ordered = sorted(found.values(), key=lambda l: (l["at"], l["id"]))
    return ordered[-CHANGES_LIMIT:]


def moved_away(entry_id: str, here: dict, there: dict) -> bool:
    """Does the log of both copies end with this entry's move to another
    vault -- and does the other copy itself know of it?"""
    def last(lines):
        return next((l["action"] for l in reversed(lines)
                     if l["entry"] == entry_id), None)
    remote = lines_of(there)
    return last(remote) == MOVED and \
        last(merge(lines_of(here), remote)) == MOVED


# ---------------------------------------------------------------------------
# What changed between two states of a vault
# ---------------------------------------------------------------------------
def _by_id(data) -> dict:
    return {a.get("id"): a for a in (data or {}).get("accounts", [])
            if isinstance(a, dict) and a.get("id")}


def _was_a_version(before: dict, after: dict) -> bool:
    """Is ``after``'s content one of ``before``'s earlier versions?"""
    now = vault._content_key(vault.snapshot(after))
    return any(vault._content_key(rev) == now
               for rev in before.get("history") or [])


def diff(before: dict, after: dict) -> list:
    """
    The changes from ``before`` to ``after`` as unsigned records
    ({"action", "entry", "title", "fields", "count"}), in the order of
    ``after``'s entries, deletions last.
    """
    old, new = _by_id(before), _by_id(after)
    added, deleted, rest = [], [], []
    for entry_id, entry in new.items():
        was = old.get(entry_id)
        title = str(entry.get("site", "") or "")[:_TITLE_CHARS]
        if was is None:
            added.append({"action": ADDED, "entry": entry_id, "title": title,
                          "fields": [], "count": 0})
            continue
        fields = vault.changed_fields(was, entry)
        if vault.is_archived(was) != vault.is_archived(entry):
            action = RESTORED if not vault.is_archived(entry) else \
                MOVED if moves.marker(entry) else ARCHIVED
        elif fields or vault.extra_key(was) != vault.extra_key(entry):
            action = REVERTED if _was_a_version(was, entry) else EDITED
        elif str(was.get("history_cleared_at", "") or "") != \
                str(entry.get("history_cleared_at", "") or ""):
            action = HISTORY_CLEARED
        else:
            continue
        rest.append({"action": action, "entry": entry_id, "title": title,
                     "fields": fields, "count": 0})
    for entry_id, was in old.items():
        # The end of a move is not a second change: its line is there already.
        if entry_id not in new and not moves.marker(was):
            deleted.append({"action": DELETED, "entry": entry_id,
                            "title": str(was.get("site", "") or "")[:_TITLE_CHARS],
                            "fields": [], "count": 0})
    if len(added) > BULK:
        added = [{"action": IMPORTED, "entry": "", "title": "", "fields": [],
                  "count": len(added)}]
    if len(deleted) > BULK:
        deleted = [{"action": DELETED_MANY, "entry": "", "title": "",
                    "fields": [], "count": len(deleted)}]
    return added + rest + deleted


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------
def message(vault_hex: str, line: dict) -> bytes:
    """
    What a line's signature covers: everything in it, and the vault it is
    in -- so a line cannot be copied into another vault, or its author, time
    or entry changed, without the signature failing.
    """
    label = account_crypto.format_of(line.get("v")).label("change")
    return json.dumps([label.decode("ascii"), vault_hex, line["id"], line["at"],
                       line["by"], line["action"], line["entry"], line["title"],
                       list(line["fields"]), int(line["count"])],
                      separators=(",", ":"), ensure_ascii=True).encode("ascii")


def check(line: dict, vault_hex: str, signing_key) -> str:
    """
    OK when ``signing_key`` (the author's public signing key, 32 bytes)
    signed this line, BAD when it did not, UNKNOWN when there is no key to
    check against.
    """
    if not signing_key:
        return UNKNOWN
    line = _clean(line)
    if line is None:
        return BAD
    return OK if account_crypto.verify(signing_key, message(vault_hex, line),
                                       line["sig"]) else BAD


def record(data: dict, before: dict, username: str, keyset: dict,
           vault_hex: str, fmt=account_crypto.NOW) -> int:
    """
    Note in ``data`` what ``username`` changed since ``before`` (the vault as
    it was last saved): signed lines in the log, ``updated_by`` on each entry
    they touched, and ``by`` on each earlier version that became history.
    Returns how many lines were added. ``data`` is changed in place.
    ``fmt`` is the vault's format (see the module docstring).
    """
    found = diff(before, data)
    if not found:
        return 0
    old, new = _by_id(before), _by_id(data)
    lines = []
    for item in found:
        line = dict(item)
        line.update({"id": os.urandom(8).hex(), "at": vault.history_now(),
                     "by": username, "sig": ""})
        if fmt is account_crypto.NOW:
            line["v"] = fmt.number
        line["sig"] = account_crypto.sign(keyset, message(vault_hex, line))
        lines.append(line)
        entry = new.get(item["entry"])
        if entry is None:
            continue
        entry["updated_by"] = username
        seen = {rev.get("rid") for rev in
                (old.get(item["entry"]) or {}).get("history") or []}
        for rev in entry.get("history") or []:
            if rev.get("rid") not in seen and not rev.get("by"):
                rev["by"] = username
    if any(item["action"] == IMPORTED for item in found):
        # One line for the lot, but each entry still says who brought it in.
        for entry_id, entry in new.items():
            if entry_id not in old:
                entry["updated_by"] = username
    data[CHANGES_KEY] = merge(lines_of(data), lines)
    return len(lines)


# ---------------------------------------------------------------------------
# Post-quantum seals (DESIGN-PQC.md §13, step 2b)
# ---------------------------------------------------------------------------
# One ML-DSA-65 signature per line would add up to 4.4 MB to a vault of
# 1000 lines. Instead an author SEALS a batch of their own lines: a seal
# lists each line's id with the hash of what its Ed25519 signature covers,
# and carries one ML-DSA-65 signature over that list. Per-line Ed25519
# stays exactly as it is, and still alone decides OK / BAD in step 2b.

#: The vault's top-level key holding the seals. An app from before 4.17
#: keeps it as a key it does not know (sync.merge_extra).
SEALS_KEY = "change_seals"

#: Seals kept per vault, oldest dropped first.
SEALS_LIMIT = 200

_SEAL_ID = re.compile(r"[0-9a-f]{16}")
_HASH = re.compile(r"[0-9a-f]{64}")
#: base64 of a 3309-byte ML-DSA-65 signature is 4412 characters.
_SIG_PQ_CHARS = 4500

#: Results of ML-DSA checks already made, by what was checked. A check
#: always gives the same answer, and there may be 200 seals to look at
#: every time the Activity window or a sync looks.
_CHECKED = {}
_CHECKED_LIMIT = 4096


def _clean_seal(seal):
    """A stored seal in its one form, or None for junk. A seal is signed as
    a whole, so one bad part makes all of it junk."""
    if not isinstance(seal, dict):
        return None
    seal_id, by, at = seal.get("id"), seal.get("by"), seal.get("at")
    covers, sig = seal.get("covers"), seal.get("sig_pq")
    if not (isinstance(seal_id, str) and _SEAL_ID.fullmatch(seal_id)
            and isinstance(by, str) and 0 < len(by) <= 64
            and isinstance(at, str) and 0 < len(at) <= 40
            and isinstance(sig, str) and 0 < len(sig) <= _SIG_PQ_CHARS
            and isinstance(covers, list) and 0 < len(covers) <= CHANGES_LIMIT):
        return None
    clean = []
    for pair in covers:
        if not (isinstance(pair, list) and len(pair) == 2
                and isinstance(pair[0], str) and 0 < len(pair[0]) <= 32
                and isinstance(pair[1], str) and _HASH.fullmatch(pair[1])):
            return None
        clean.append([pair[0], pair[1]])
    # Content-addressed: the id is the hash of the seal's own signature, so
    # a seal cannot take another's id with a signature of its own.
    if seal_id != seal_id_of(sig):
        return None
    return {"id": seal_id, "by": by, "at": at, "covers": clean, "sig_pq": sig}


def seal_id_of(sig_pq: str):
    """A seal's id: the first 16 hex of SHA-256 over the raw bytes of its
    ``sig_pq``, or None when that is not base64."""
    try:
        raw = base64.b64decode(sig_pq, validate=True)
    except (ValueError, TypeError):
        return None
    return hashlib.sha256(raw).hexdigest()[:16]


def seal_key(seal: dict) -> str:
    """A cleaned seal as one string: two copies are the same seal when
    these are equal."""
    return _plain(seal)


def seals_of(data) -> list:
    """A vault's seals as stored, cleaned (junk dropped), oldest first.
    Not trimmed against the log: :func:`merge_seals` does that."""
    raw = data.get(SEALS_KEY) if isinstance(data, dict) else None
    found = (_clean_seal(s) for s in (raw if isinstance(raw, list) else []))
    return sorted((s for s in found if s is not None),
                  key=lambda s: (s["at"], s["id"]))


def line_hash(vault_hex: str, line: dict) -> str:
    """What a seal lists for a line: SHA-256 of the line's signed message."""
    return hashlib.sha256(message(vault_hex, line)).hexdigest()


def seal_message(vault_hex: str, seal: dict) -> bytes:
    """What a seal's ML-DSA-65 signature covers: the vault, the seal's
    author and time, and every (line id, line hash) it lists. Not its id,
    which is made from the signature (:func:`seal_id_of`)."""
    label = account_crypto.NOW.label("change seal")
    return json.dumps([label.decode("ascii"), vault_hex, seal["by"],
                       seal["at"], [list(p) for p in seal["covers"]]],
                      separators=(",", ":"), ensure_ascii=True).encode("ascii")


def seal_valid(seal: dict, vault_hex: str, mldsa_key) -> bool:
    """Does ``seal`` carry a good ML-DSA-65 signature by ``mldsa_key`` (the
    author's checked public key) for this vault? Never raises."""
    seal = _clean_seal(seal)
    if seal is None or not mldsa_key:
        return False
    text = seal_message(vault_hex, seal)
    what = hashlib.sha256(bytes(mldsa_key) + b"|" + text + b"|"
                          + seal["sig_pq"].encode("ascii", "replace")).digest()
    found = _CHECKED.get(what)
    if found is None:
        found = account_crypto.verify_pq(bytes(mldsa_key), text, seal["sig_pq"])
        if len(_CHECKED) >= _CHECKED_LIMIT:
            _CHECKED.clear()
        _CHECKED[what] = found
    return found


def merge_seals(*lists, log) -> list:
    """
    The seals of several copies of a vault, each once, oldest first. Ids
    are content-addressed (a seal whose id is not the hash of its own
    signature is junk, dropped by :func:`_clean_seal`); copies are united
    on the WHOLE seal, so a doctored copy that reuses a genuine seal's
    signature, and so its id, is kept beside it and can never displace it. A seal is kept while it lists at least one line still in ``log``
    (the merged log); of those the newest SEALS_LIMIT stay. Deterministic,
    like :func:`merge`: two devices with the same seals and log agree.
    """
    live = {l["id"] for l in (_clean(l) for l in log or []) if l is not None}
    found = {}
    for seals in lists:
        for raw in seals or []:
            seal = _clean_seal(raw)
            if seal is None:
                continue
            found.setdefault(seal_key(seal), seal)   # exact duplicates: once
    kept = [s for s in found.values()
            if any(pair[0] in live for pair in s["covers"])]
    kept.sort(key=lambda s: (s["at"], s["id"], seal_key(s)))
    return kept[-SEALS_LIMIT:]


def _plain(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def unsealed(keyset: dict, vault_hex: str, username: str, lines,
             seals=()) -> list:
    """
    ``username``'s lines (cleaned) that no seal of theirs covers yet: what
    their next seal lists. Only lines whose Ed25519 signature is this
    keyset's own count -- a line someone else wrote under this name is
    never vouched for -- and only seals whose ML-DSA signature is this
    keyset's own count as covering (one forged under this name would
    otherwise keep lines from ever being sealed).
    """
    signing = account_crypto.signing_key_of(keyset)
    mldsa = account_crypto.mldsa_public_of(keyset)
    covered = set()
    for seal in seals or []:
        seal = _clean_seal(seal)
        if seal is not None and seal["by"] == username \
                and seal_valid(seal, vault_hex, mldsa):
            covered.update(pair[0] for pair in seal["covers"])
    pending = []
    for raw in lines or []:
        line = _clean(raw)
        if line is None or line["by"] != username or line["id"] in covered:
            continue
        if check(line, vault_hex, signing) == OK:
            pending.append(line)
    return pending[-CHANGES_LIMIT:]


def make_seal(keyset: dict, vault_hex: str, username: str, lines,
              seals=()):
    """
    One new seal by ``username`` over their lines in ``lines`` that none of
    their ``seals`` covers yet (:func:`unsealed`), or None when there are
    none. The caller decides whether the account seals at all (its
    post-quantum protection is ready).
    """
    pending = unsealed(keyset, vault_hex, username, lines, seals)
    if not pending:
        return None
    seal = {"by": username, "at": vault.history_now(),
            "covers": [[l["id"], line_hash(vault_hex, l)] for l in pending]}
    sig = account_crypto.sign_pq(keyset, seal_message(vault_hex, seal))
    return {"id": seal_id_of(sig), **seal, "sig_pq": sig}


def pq_checked(line: dict, seals, vault_hex: str, mldsa_key) -> bool:
    """
    Is ``line`` post-quantum checked: does a seal by the SAME author list
    its id with the hash of its current message, and does that seal's
    signature verify with ``mldsa_key`` (the author's checked ML-DSA-65
    key)? A seal that does not verify, or lists another hash, is simply
    not counted (see :func:`seal_problems`); it never makes a line bad.
    """
    if not mldsa_key:
        return False
    line = _clean(line)
    if line is None:
        return False
    want = [line["id"], line_hash(vault_hex, line)]
    for seal in seals or []:
        seal = _clean_seal(seal)
        if seal is not None and seal["by"] == line["by"] \
                and want in seal["covers"] \
                and seal_valid(seal, vault_hex, mldsa_key):
            return True
    return False


def seal_problems(lines, seals, vault_hex: str, key_for) -> list:
    """
    The seals that were ignored, for a note on the screen: (seal id, author,
    why) for each seal whose author's ML-DSA key is known here (``key_for``
    gives it, or None) but whose signature does not verify, or which lists
    a line of this log with a hash that is not the line's.
    """
    by_id = {l["id"]: l for l in (_clean(l) for l in lines or []) if l}
    problems = []
    for seal in seals or []:
        seal = _clean_seal(seal)
        key = key_for(seal["by"]) if seal is not None else None
        if not key:
            continue
        if not seal_valid(seal, vault_hex, key):
            problems.append((seal["id"], seal["by"], "signature"))
            continue
        for line_id, digest in seal["covers"]:
            line = by_id.get(line_id)
            if line is not None and (line["by"] != seal["by"]
                                     or line_hash(vault_hex, line) != digest):
                problems.append((seal["id"], seal["by"], "line changed"))
                break
    return problems


# ---------------------------------------------------------------------------
# For the screen
# ---------------------------------------------------------------------------
_FIELD_LABELS = {"site": "name", "username": "username", "password": "password",
                 "notes": "notes", "totp": "2FA", "url": "address"}


def describe(line: dict) -> str:
    """A line as a sentence without its author: “changed the password of
    “Mail””."""
    title = f"“{line.get('title') or 'an entry'}”"
    action = line.get("action")
    fields = [_FIELD_LABELS[f] for f in line.get("fields") or []
              if f in _FIELD_LABELS]
    what = " and ".join([", ".join(fields[:-1]), fields[-1]]
                        if len(fields) > 1 else fields)
    count = line.get("count", 0)
    if action == ADDED:
        return f"added {title}"
    if action == EDITED:
        return f"changed the {what or 'details'} of {title}"
    if action == REVERTED:
        return f"put back an earlier version of {title}" + (
            f" ({what})" if what else "")
    if action == ARCHIVED:
        return f"archived {title}"
    if action == MOVED:
        return f"moved {title} to another vault"
    if action == RESTORED:
        return f"restored {title} from the archive"
    if action == DELETED:
        return f"deleted {title} for good"
    if action == IMPORTED:
        return f"added {count} entries at once (an import)"
    if action == DELETED_MANY:
        return f"deleted {count} entries for good"
    if action == HISTORY_CLEARED:
        return f"cleared the earlier versions of {title}"
    return "changed something"
