"""
AI agents and the open account: what the app lets them ask, and the log.

The unlocked app is the only one that answers. The MCP server
(mcp_server.py, a program the AI tool starts) asks it over a local pipe;
nothing is stored that could open a vault without the app. Two questions:

``list``  the entries of the vaults marked for AI on this device, without
          their secrets: names, usernames and web addresses, or the names
          only. The user sees which of these, for how many entries, and
          allows it in a window of the app -- every time (5.3.7);
``use``   some fields of them, for one command the user sees and allows in a
          window of the app -- every time. They go to the MCP server, which
          gives them to that command as environment variables and takes them
          out of its output. The AI model never gets them from here.

Like the memory of the app itself, this is no wall against programs that
already run as the same user, and an allowed command can do anything with
what it is given: the window shows what will run, the user decides.
"""

import base64
import json
import os
import re
import urllib.parse
from multiprocessing.connection import Client                  # noqa: F401

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import account_crypto
import accounts
import local_door
import vault

#: Fields a command can be given, and those of them that are secret.
FIELDS = ("password", "username", "url", "notes", "otp")
SECRET_FIELDS = ("password", "notes", "otp")
#: How long the window waits for the user.
DECIDE_SECONDS = 60
#: How long a program may take to say what it wants.
ASK_SECONDS = local_door.ASK_SECONDS
MESSAGE_BYTES = local_door.MESSAGE_BYTES
COMMAND_CHARS = 4000
PROGRAM_CHARS = 1000
MAX_VARIABLES = 20
#: How long the text an AI looks for may be: it is shown whole.
SEARCH_CHARS = 200
LOG_LINES = 200
_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
#: Variables that change what is run rather than tell it something.
_NOT_FOR_SECRETS = re.compile(
    r"PATH|PATHEXT|COMSPEC|SHELL|IFS|HOME|USERPROFILE|BASH_ENV|ENV|LD_.*|"
    r"DYLD_.*|PYTHON.*|NODE_.*|PERL.*|RUBY.*|JAVA_.*|GIT_.*|SECRETSPACE_.*",
    re.IGNORECASE)


#: Told to the AI as it is.
Refused = local_door.Refused


def session_path(username: str) -> str:
    return os.path.join(accounts.accounts_dir(),
                        "." + vault.validate_username(username) + ".ai")


# ---------------------------------------------------------------------------
# Which vaults
# ---------------------------------------------------------------------------
def is_enabled(account) -> bool:
    """Settings -> AI agents (MCP), off until the user turns it on."""
    return account.info.get("ai_enabled") is True


def set_enabled(account, on: bool) -> None:
    info = dict(account.info, ai_enabled=bool(on))
    account.save_info(info)


def names_only(account) -> bool:
    """Do AI agents get no usernames and web addresses? The box in the
    window that asks about a list, and Settings; off until it is ticked."""
    return account.info.get("ai_names_only") is True


def set_names_only(account, on: bool) -> None:
    account.save_info(dict(account.info, ai_names_only=bool(on)))


def allowed_vaults(account) -> list:
    """The vaults AI agents may use now: none when it is off."""
    return marked_vaults(account) if is_enabled(account) else []


def marked_vaults(account) -> list:
    """The vaults marked for AI on this device."""
    found = account.info.get("ai_vaults")
    if not isinstance(found, list):
        return []
    return [v for v in account.vault_ids() if v in found]


def allow_vault(account, vault_id: str, on: bool) -> None:
    info = dict(account.info)
    keep = [v for v in marked_vaults(account) if v != vault_id]
    info["ai_vaults"] = keep + [vault_id] if on else keep
    account.save_info(info)


# ---------------------------------------------------------------------------
# The log, on this device only
# ---------------------------------------------------------------------------
def _log_path(username):
    return os.path.join(accounts.account_dir(username), "ai-log.ssl")


def _log_cipher(account):
    return AESGCM(account_crypto._hkdf(account._vault_key, b"",
                                       b"SecretSpace AI log"))


def read_log(account) -> list:
    """Newest last: {"at", "client", "what", "result"}. No secret is in it."""
    try:
        with open(_log_path(account.username), "rb") as f:
            raw = f.read()
        lines = json.loads(_log_cipher(account).decrypt(
            raw[:12], raw[12:], account.vault_id))
        return [x for x in lines if isinstance(x, dict)]
    except Exception:
        return []                       # none yet, or damaged: start again


def add_to_log(account, client: str, what: str, result: str) -> None:
    lines = read_log(account)
    lines.append({"at": vault.utc_now(), "client": client, "what": what,
                  "result": result})
    raw = json.dumps(lines[-LOG_LINES:]).encode("utf-8")
    nonce = os.urandom(12)
    vault._write_file_atomic(
        _log_path(account.username),
        nonce + _log_cipher(account).encrypt(nonce, raw, account.vault_id))


# ---------------------------------------------------------------------------
# The two questions
# ---------------------------------------------------------------------------
def check_list(request: dict) -> dict:
    """A ``list`` question as it must be, or Refused."""
    search = request.get("search") or ""
    if not isinstance(search, str) or len(search) > SEARCH_CHARS:
        raise Refused(f"search is text of up to {SEARCH_CHARS} characters.")
    return {"search": search,
            "client": str(request.get("client") or "unknown")[:60]}


def describe(account, vaults: dict, names: bool = False,
             search: str = "") -> list:
    """
    The entries a ``list`` gives, without secrets. ``names``: only their
    names, so no usernames and no web addresses -- and ``search`` then looks
    in the names only, or an AI could find out the rest by asking.
    """
    looked_in = ("name",) if names else ("name", "username", "url")
    text = search.casefold()
    out = []
    for vault_id in allowed_vaults(account):
        for entry in vault.active_accounts(vaults.get(vault_id)
                                           or {"accounts": []}):
            found = {"id": entry["id"], "name": entry["site"],
                     "username": entry["username"],
                     "url": entry.get("url", ""),
                     "vault": account.vault_file(vault_id).name,
                     "fields": [f for f in FIELDS if entry.get(
                         "totp" if f == "otp" else f)]}
            if not any(text in found[k].casefold() for k in looked_in):
                continue
            if names:
                del found["username"], found["url"]
            out.append(found)
    return out


def check_request(request: dict) -> dict:
    """A ``use`` question as it must be, or Refused."""
    command, cwd = request.get("command"), request.get("cwd") or ""
    if not isinstance(command, list) or not command or \
            not all(isinstance(c, str) and c and "\0" not in c for c in command):
        raise Refused("command must be a list of strings: the program and its "
                      "arguments.")
    # What cannot be shown whole cannot be agreed to.
    if sum(len(c) for c in command) > COMMAND_CHARS:
        raise Refused(f"The command is longer than {COMMAND_CHARS} characters.")
    if not isinstance(cwd, str) or "\0" in cwd or len(cwd) > 1000:
        raise Refused("cwd must be a folder.")
    wanted = request.get("env")
    if not isinstance(wanted, dict) or not wanted or len(wanted) > MAX_VARIABLES:
        raise Refused(f"env must name 1 to {MAX_VARIABLES} variables.")
    clean, seen = {}, set()
    for name, what in wanted.items():
        if not _VARIABLE.fullmatch(name) or _NOT_FOR_SECRETS.fullmatch(name) \
                or name.upper() in seen:
            raise Refused(f"“{name[:80]}” cannot be a variable for a secret.")
        seen.add(name.upper())
        if not isinstance(what, dict) or not isinstance(what.get("entry"), str) \
                or what.get("field", "password") not in FIELDS:
            raise Refused(f"{name}: give an entry's id and a field, one of "
                          + ", ".join(FIELDS) + ".")
        clean[name] = {"entry": what["entry"],
                       "field": what.get("field", "password")}
    # The file it comes to (run_program): the MCP server settles it before it
    # asks. One from before 5.4 did not, and would look again after the yes.
    program = request.get("program")
    if program is None:
        raise Refused("This AI tool still runs SecretSpace's MCP server of an "
                      "earlier version. Restart the AI tool.")
    if not isinstance(program, str) or "\0" in program or \
            not os.path.isabs(program) or len(program) > PROGRAM_CHARS:
        raise Refused("program must be a full path.")
    return {"command": command, "program": program, "cwd": cwd, "env": clean,
            "client": str(request.get("client") or "unknown")[:60],
            "reason": str(request.get("reason") or "")[:300]}


def find_entries(account, vaults: dict, env: dict) -> dict:
    """variable -> (vault id, entry), only from the vaults marked for AI."""
    found = {}
    for name, what in env.items():
        for vault_id in allowed_vaults(account):
            entry = vault.find_entry(vaults.get(vault_id)
                                     or {"accounts": []}, what["entry"])
            if entry is not None and not vault.is_archived(entry):
                found[name] = (vault_id, entry)
                break
        else:
            raise Refused(f"{name}: there is no such entry in a vault marked "
                          "for AI. list_entries gives the ids.")
        field = what["field"]
        if not entry.get("totp" if field == "otp" else field):
            raise Refused(f"{name}: that entry has no {field}.")
    return found


def values_of(found: dict, env: dict) -> dict:
    import totp
    out = {}
    for name, (_, entry) in found.items():
        field = env[name]["field"]
        if field == "otp":
            try:
                value = totp.code(totp.parse(entry["totp"]))
            except ValueError:
                raise Refused(f"{name}: the 2FA secret cannot be used.") from None
        else:
            value = entry[field]
        if "\0" in value:
            raise Refused(f"{name}: its value cannot be a variable.")
        out[name] = value
    return out


# ---------------------------------------------------------------------------
# The app's end of the pipe (local_door, shared with the browsers' door)
# ---------------------------------------------------------------------------
class Door(local_door.Door):
    """Open while an account with a vault marked for AI is."""

    def __init__(self, username: str, answer):
        """``answer(request)`` runs on a worker thread; returns a dict or
        raises Refused."""
        super().__init__(session_path(username), answer, "ai")


# ---------------------------------------------------------------------------
# The other end
# ---------------------------------------------------------------------------
_CLOSED = ("SecretSpace is not open for AI. The user has to unlock the "
           "SecretSpace app, turn this on and choose a vault: Settings, "
           "AI agents (MCP).")


def ask(username: str, request: dict) -> dict:
    """Ask the open app. Refused when it says no or is not there."""
    return local_door.ask(session_path(username), request,
                          DECIDE_SECONDS + 15, _CLOSED)


def open_accounts() -> list:
    return [name for name in accounts.list_accounts()
            if os.path.isfile(session_path(name))]


#: Output that is not UTF-8 is still read as UTF-8 (mcp_server), so a value
#: written in one of these looks different: UTF-16 has a NUL beside each
#: letter, the older Windows ones lose the letters that are not ASCII.
_OTHER_ENCODINGS = ("utf-16-le", "utf-16-be", "cp1252", "cp850", "cp437")
_BASE64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                    "0123456789+/-_")
HIDDEN = "[hidden]"


def _encoded(value: str, encoding: str) -> bytes:
    try:
        return value.encode(encoding)
    except UnicodeEncodeError:
        return b""                      # it cannot be written that way


def _inside_base64(raw: bytes) -> set:
    """
    What base64 makes of ``raw`` somewhere inside a longer text, such as
    ``user:password``: three ways, by where it starts. Only the letters that
    ``raw`` alone decides; the one before and after hold a part of it too.
    """
    out = set()
    for before in range(3):
        coded = base64.b64encode(bytes(before) + raw).decode()
        first, last = -(-before * 8 // 6), (before + len(raw)) * 8 // 6
        inner = coded[first:last]
        if len(inner) >= 4:             # less fits anything
            out |= {inner, inner.replace("+", "-").replace("/", "_")}
    return out


def _hide_base64(text: str, needles) -> str:
    """``text`` without the base64 words that hold one of ``needles``, also
    one that was wrapped over several lines."""
    kept = [i for i, c in enumerate(text) if c not in "\r\n"]
    flat = "".join(text[i] for i in kept)
    spans = []
    for needle in needles:
        at = flat.find(needle)
        while at >= 0:
            start, end = kept[at], kept[at + len(needle) - 1] + 1
            # All of the word: its ends would give away the first and last
            # letters, and the rest is what it was for (the username).
            while start and text[start - 1] in _BASE64:
                start -= 1
            while end < len(text) and text[end] in _BASE64:
                end += 1
            while end < len(text) and text[end] == "=":
                end += 1
            spans.append((start, end))
            at = flat.find(needle, at + len(needle))
    out, done = [], 0
    for start, end in sorted(spans):
        if start >= done:
            out += [text[done:start], HIDDEN]
        done = max(done, end)
    return "".join(out) + text[done:]


def hide(text: str, values) -> str:
    """``text`` without the values, also as they are often encoded: for the
    web, in JSON, hex, base64 (alone or inside a longer text), UTF-16. A help
    against accidents: a program can always write one some other way."""
    forms, inside = set(), set()
    # A key of many lines may come out with something before each of them.
    values = list(values)
    values += [line.strip() for v in values for line in v.splitlines()
               if line.strip() != v and len(line.strip()) >= 8]
    for value in values:
        # A very short one would blank out half the output, hiding nothing.
        if len(value) < 3:
            continue
        raw = value.encode("utf-8")
        forms |= {value, json.dumps(value)[1:-1],
                  json.dumps(value, ensure_ascii=False)[1:-1],
                  urllib.parse.quote(value, safe=""), urllib.parse.quote(value),
                  urllib.parse.quote_plus(value)}
        for r in (raw, raw + b"\n"):
            forms |= {base64.b64encode(r).decode(),
                      base64.b64encode(r).decode().rstrip("="),
                      base64.urlsafe_b64encode(r).decode()}
        for r in (raw, *(_encoded(value, e) for e in _OTHER_ENCODINGS)):
            if not r:
                continue
            forms |= {r.hex(), r.hex().upper()}
            inside |= _inside_base64(r)
            seen = r.decode("utf-8", "replace").strip("\0")
            if len(seen.replace("\ufffd", "").replace("\0", "")) >= 3:
                forms.add(seen)
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, HIDDEN)
    return _hide_base64(text, inside)
