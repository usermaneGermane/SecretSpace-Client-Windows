"""
The account sync screens (phase 2): put an account on a server, sync it,
sign in from a server on another device.

The same rules as sync_ui.py, whose helpers this reuses: the network and the
crypto (Argon2id takes a moment) run on a worker thread, widgets are touched
only back on the main thread, and a sync whose account was locked meanwhile
does nothing when it returns.
"""

import os
import threading

import customtkinter as ctk
from tkinter import filedialog

import account_crypto
import account_sync
import accounts
import lockout
import sync_client
from sync_ui import _in_background, _still_open, conflict_dialog
from theme import T, SP, F, MUTED, GREEN, DANGER
from widgets import (MessageLabel, ghost_button, accent_button, field, note,
                     dialog_shell)


# ==========================================================================
# The Sync button
# ==========================================================================
#: How a sync ended (auto_sync.finished): everything is in step;
#: the server was not there; something is left that needs the user.
DONE, LATER, STOPPED = "done", "later", "stopped"


def run_sync(app, offline_hint="", register_again=False, quiet=False,
             then=None):
    """
    One press of Sync: log in once, make the list of vaults the same here
    and on the server (account_sync.reconcile_vaults), then sync each vault
    in turn -- its own merge, its own conflict questions.

    ``offline_hint``: started by itself at unlock, not by the user. It is
    shown instead of the error when the server cannot be reached, and a
    conflict is left for a press of Sync: nobody asked for a question.
    ``register_again``: the user said so (ask_register_again).
    ``quiet``: started by itself after a change (auto_sync). It says nothing
    when it went well or the server is not there, asks nothing, and says
    anything else once.
    ``then(outcome, message)``: called at the end instead of saying it. Not
    called when the account was locked meanwhile.

    The user goes on working meanwhile: what is saved while the sync asks
    the server is kept, here and on disk (AccountSync, gui._with_disk).

    A vault that fails does not stop the others (SEC-64): it is left alone
    for the rest of this sync, and named with the reason at the end.
    """
    if app.account is None or app.vault is None:
        return
    if not app.account.server:
        app.toast("This account is not on a server yet — Settings → Sync", "warn")
        return server_dialog(app)
    if getattr(app, "_syncing", False):
        return app.toast("A sync is already running")
    app._syncing = True
    if not quiet and then is None:
        app.toast("Syncing…")
    account = app.account
    attempt = {"session": getattr(app, "_session", 0),
               "offline_hint": offline_hint, "quiet": quiet, "then": then}

    def work():
        server = account_sync.logged_in(account, register_again=register_again)
        try:
            changes = account_sync.reconcile_vaults(account, server,
                                                    keep_going=True)
            return server, changes, account_sync.syncable_vaults(account, server)
        except BaseException:
            server.logout()
            raise

    def done(payload):
        server, changes, vault_ids = payload
        if not _still_open(app, attempt):
            return _logout_in_background(server)
        if getattr(app, "auto_sync", None) is not None:
            app.auto_sync.logged_in()
        app.load_vaults()               # vaults that just arrived, or left
        # "skip": vaults nothing more is done with in this sync. One whose key
        # is not to be trusted must not have anything sent under it.
        skip = {vault_id for vault_id, _, _ in changes.failed}
        failed = [(name, why) for _, name, why in changes.failed]
        for vault_id in vault_ids:
            # Its file here is damaged, so it is not in the open account.
            if vault_id not in app.vaults and vault_id not in skip:
                skip.add(vault_id)
                failed.append((app.vault_name(vault_id),
                               "its file on this device cannot be read"))
        queue = [v for v in vault_ids if v not in skip]
        run = {"server": server, "changes": changes, "queue": queue,
               "many": len(set(vault_ids) | skip) > 1, "updated": [],
               "summary": None, "skip": skip, "undecided": [],
               "failed": failed,
               "too_new": [], "synced": set(queue), "moves_done": False,
               "account": account}
        _next_vault(app, run, attempt)

    _in_background(app, work, done,
                   on_error=lambda e: _failed(app, attempt, e)
                   if _still_open(app, attempt) else None)


def check_membership(app):
    """
    Right after every unlock (account_sync.check_membership): the vaults
    this account was removed from go from this device at once, not at the
    next Sync. Quiet unless one went; a server that cannot be reached
    leaves everything as it was.
    """
    if app.account is None or not app.account.server \
            or getattr(app, "_syncing", False):
        return
    app._syncing = True                 # no Sync press runs alongside
    account = app.account
    attempt = {"session": getattr(app, "_session", 0)}

    def done(removed):
        if not _still_open(app, attempt):
            return
        app._syncing = False
        if removed:
            app.load_vaults()
            _refresh(app)
            app.toast("No longer shared with you, so removed from this "
                      "device: " + ", ".join(removed), "warn")

    def failed(_error):
        if _still_open(app, attempt):
            app._syncing = False

    _in_background(app, lambda: account_sync.check_membership(account),
                   done, on_error=failed)


def _refresh(app):
    """The list after a sync; the open entry only when it changed."""
    getattr(app, "refresh_after_sync", app.refresh_account_list)()


def _asks(attempt) -> bool:
    """May this sync put a question to the user? One that started by itself
    leaves it for a press of Sync."""
    return not (attempt.get("offline_hint") or attempt.get("quiet"))


def _end(app, attempt, message, kind="info", outcome=DONE):
    """The end of every sync: what it says, the "Synced 07:31" line, and
    what the automatic one does next."""
    app._syncing = False
    auto = getattr(app, "auto_sync", None)
    if attempt.get("quiet"):
        if kind != "info" and outcome != LATER and auto is not None:
            auto.say(message)
    elif attempt.get("then") is None:
        app.toast(message, kind)
    finished = getattr(app, "sync_finished", None)
    if finished is not None:
        finished(kind)
    if auto is not None:
        auto.finished(outcome, kind == "info")
    if attempt.get("then") is not None:
        attempt["then"](outcome, message)


def _failed(app, attempt, error):
    if isinstance(error, (account_sync.LoginFailed,
                          account_sync.LoginForgotten)) \
            and getattr(app, "auto_sync", None) is not None:
        app.auto_sync.refused()
    if isinstance(error, sync_client.ServerUnreachable):
        return _end(app, attempt, attempt.get("offline_hint") or str(error),
                    "warn" if attempt.get("offline_hint") else "error", LATER)
    if isinstance(error, account_sync.LoginForgotten) and _asks(attempt):
        then = attempt.get("then")
        if then is None:
            _end(app, attempt, "Not synced: the server does not know this "
                 "account's login any more", "warn", STOPPED)
        else:
            app._syncing = False
        if ask_register_again(app) and app.account is not None:
            run_sync(app, register_again=True, then=then)
        elif then is not None and app.account is not None:
            then(STOPPED, "The server does not know this account's login any "
                 "more.")
        return
    # Another device was faster twice in a row: nothing is wrong, and a later
    # sync merges what both did.
    _end(app, attempt, str(error), "error",
         LATER if attempt.get("quiet") and isinstance(
             error, sync_client.Conflict409) else STOPPED)


def ask_register_again(app) -> bool:
    """account_sync.LoginForgotten, put to the user: only they can find out
    whether a backup from before 6.0 was put back. True to hand the login in
    once more."""
    session = getattr(app, "_session", 0)
    return app._confirm(
        "The server has forgotten this login",
        "This account has logged in to this server with SecretSpace 6.0 "
        "before. The server now says that it does not know that login.\n\n"
        "This is right only if the server's admin put back a backup from "
        "before the update to 6.0. Ask them first. If they did, choose "
        "“Register again”.\n\n"
        "If nobody put back a backup, choose “Cancel”: this may not be the "
        "real server. Your vaults stay on this PC either way.",
        ok_text="Register again", enter_confirms=False) and getattr(app, "_session", 0) == session


def _next_vault(app, run, attempt):
    if not run["queue"] and not run["moves_done"]:
        # Entries moved to a vault the server now has: the originals go, and
        # the vaults they were in are synced once more.
        run["moves_done"] = True
        run["queue"] = [v for v in app.finish_moves()
                        if v in run["synced"] and v not in run["skip"]]
    if not run["queue"]:
        return _convert_step(app, run, attempt)
    _sync_step(app, run, attempt, run["queue"].pop(0), retry_allowed=True)


def _convert_step(app, run, attempt):
    """
    After every vault is in step: the vaults this account owns that are
    still in the format of SecretSpace 3 move to the current one, where
    every member has converted (account_sync.convert_vaults). For an account
    that has none left this asks the server nothing.
    """
    account = run["account"]
    waiting = [v for v in account.vault_ids()
               if v != account.personal_id and v in app.vaults
               and v not in run["skip"]
               and account.vault_format(v) is not account_crypto.NOW
               and account.vault_role(v) == accounts.ROLE_OWNER]
    if not waiting:
        return _upgrade_step(app, run, attempt)
    local = dict.fromkeys(waiting)      # as they are saved on this device

    def done(converted):
        if not _still_open(app, attempt):
            return _logout_in_background(run["server"])
        for vault_id, data in converted.items():
            app.set_vault_data(vault_id, data, saved=True)
        run["converted"] = [app.vault_name(v) for v in converted]
        _upgrade_step(app, run, attempt)

    _in_background(app, lambda: account_sync.convert_vaults(
        account, run["server"], local), done,
        on_error=lambda e: _upgrade_step(app, run, attempt)
        if _still_open(app, attempt) else _logout_in_background(run["server"]))


def _upgrade_step(app, run, attempt):
    """
    Owner decision U (SecretSpace 5.0): the vaults this account owns whose
    key is not post-quantum for every member yet get a new one by
    themselves, once every member has post-quantum keys
    (account_sync.upgrade_vaults). Once per sync, after everything else;
    the sync summary says which.
    """
    account = run["account"]
    waiting = [v for v in account.vault_ids()
               if v != account.personal_id and v in app.vaults
               and v not in run["skip"]
               and account.vault_role(v) == accounts.ROLE_OWNER
               and account.vault_record(v).get("on_server")
               and not account.vault_record(v).get("gone_from_server")]
    if not waiting:
        return _all_done(app, run, attempt)
    local = dict.fromkeys(waiting)

    def done(upgraded):
        if not _still_open(app, attempt):
            return _logout_in_background(run["server"])
        for vault_id, data in upgraded.items():
            app.set_vault_data(vault_id, data, saved=True)
        run["upgraded"] = [app.vault_name(v) for v in upgraded]
        run["check"] = [app.vault_name(v) for v in waiting
                        if account.vault_record(v).get("check_members")]
        _all_done(app, run, attempt)

    _in_background(app, lambda: account_sync.upgrade_vaults(
        account, run["server"], local), done,
        on_error=lambda e: _all_done(app, run, attempt)
        if _still_open(app, attempt) else _logout_in_background(run["server"]))


def _sync_step(app, run, attempt, vault_id, retry_allowed):
    def failed(error):
        if not _still_open(app, attempt):
            return _logout_in_background(run["server"])
        if isinstance(error, sync_client.Conflict409) and retry_allowed:
            if _asks(attempt) and attempt.get("then") is None:
                app.toast("The server moved on — merging again")
            return _sync_step(app, run, attempt, vault_id, retry_allowed=False)
        if isinstance(error, account_sync.NeedsNewerApp):
            run["too_new"].append(app.vault_name(vault_id))    # on with the rest
            return _next_vault(app, run, attempt)
        if run["many"] and not account_sync.ends_sync(error):
            run["skip"].add(vault_id)
            run["failed"].append((app.vault_name(vault_id), str(error)))
            return _next_vault(app, run, attempt)
        _logout_in_background(run["server"])
        _refresh(app)
        _failed(app, attempt, error)

    def work():
        # None: the vault as it is saved on this device, not the open one,
        # which the user may be changing at this moment.
        session = account_sync.AccountSync(run["account"], run["server"], vault_id)
        return session, session.prepare(None)

    def prepared(payload):
        session, result = payload
        if not _still_open(app, attempt):
            return _logout_in_background(run["server"])
        if not session.has_work():
            return _next_vault(app, run, attempt)
        choices = None
        if result.conflicts and not _asks(attempt):
            run["skip"].add(vault_id)               # on with the rest
            run["undecided"].append(app.vault_name(vault_id))
            return _next_vault(app, run, attempt)
        if result.conflicts:
            choices = conflict_dialog(
                app, result, app.vault_name(vault_id) if run["many"] else "")
            if choices is None:
                if not _still_open(app, attempt):
                    return _logout_in_background(run["server"])
                _logout_in_background(run["server"])
                _refresh(app)
                return _end(
                    app, attempt, "Sync cancelled — nothing changed" + (
                        f" in “{app.vault_name(vault_id)}”" if run["many"] else ""),
                    "warn", STOPPED)

        def commit():
            return session.commit(None, choices)

        def committed(merged):
            if not _still_open(app, attempt):
                return _logout_in_background(run["server"])
            app.set_vault_data(vault_id, merged, saved=True)
            if vault_id not in run["updated"]:
                run["updated"].append(vault_id)
            summary = f"Synced — {result.summary()}"
            if session.first_push:
                summary = "Synced — the server now has this account's vault"
            elif session.base_ignored:
                summary += " (first sync with this server)"
            run["summary"] = summary
            _next_vault(app, run, attempt)

        _in_background(app, commit, committed, on_error=failed)

    _in_background(app, work, prepared, on_error=failed)


def _all_done(app, run, attempt=None):
    attempt = attempt or {}
    _logout_in_background(run["server"])
    changes, updated = run["changes"], run["updated"]
    converted = run.get("converted") or []
    upgraded = run.get("upgraded") or []
    if not attempt.get("quiet") or updated or changes or converted or upgraded:
        _refresh(app)
    # What was left out, each as its own sentence after the rest.
    left = [f"“{name}” was changed here and on another device — press Sync "
            "to choose what to keep" for name in run["undecided"]]
    left += [account_sync.not_synced(name, why) for name, why in run["failed"]]
    if not run["many"] and not changes and not converted and not upgraded \
            and not run["too_new"] and not left:
        # An account with only its personal vault: what phase 2 said.
        return _end(app, attempt, run["summary"] or "Already up to date")
    parts = []
    if updated:
        parts.append(f"{len(updated)} vault{'s' if len(updated) != 1 else ''} "
                     "updated")
    if changes.added:
        parts.append("new from the server: " + ", ".join(changes.added))
    if changes.uploaded:
        parts.append("now on the server: " + ", ".join(changes.uploaded))
    for old, new in changes.renamed:
        parts.append(f"“{old}” is now “{new}”")
    if changes.rekeyed:
        parts.append("new key for: " + ", ".join(changes.rekeyed))
    if converted:
        parts.append("moved to the new format: " + ", ".join(converted))
    if upgraded:
        parts.append("new post-quantum key for: " + ", ".join(upgraded))
    for name, role in changes.roles:
        parts.append(f"you are now {role} of “{name}”")
    kind = "info"
    if run["too_new"]:
        parts.append("except " + ", ".join(run["too_new"]) + ", changed by a "
                     "newer SecretSpace: your own changes stay on this PC "
                     "until you update")
        kind = "warn"
    if changes.gone:
        parts.append("not on the server, kept on this PC only: " +
                     ", ".join(changes.gone) + " (see Vaults)")
        kind = "warn"
    if run.get("check") and _asks(attempt):
        parts.append("check the members of: " + ", ".join(run["check"]) +
                     " (see Vaults)")
        kind = "warn"
    if changes.removed:
        parts.append("no longer shared with you, so removed from this PC: " +
                     ", ".join(changes.removed))
        kind = "warn"
    if changes.server_too_old:
        parts.append("this server keeps only the Personal vault — the others "
                     "need SecretSpace Server 2.0.0 or newer")
        kind = "warn"
    if left:
        done = ["Synced — " + "; ".join(parts)] if parts else []
        return _end(app, attempt, ". ".join(s.rstrip(".") for s in done + left),
                    "error" if run["failed"] else "warn", STOPPED)
    _end(app, attempt,
         "Synced — " + "; ".join(parts) if parts else "Already up to date",
         kind, STOPPED if run["too_new"] else DONE)


def plain_http_ok(app, url) -> bool:
    """Ask before an unencrypted address of another machine is used. True
    to go on (always for https:// and for this PC itself)."""
    if not account_sync.is_plain_remote(url):
        return True
    return app._confirm(
        "This connection is not encrypted",
        "The address starts with http://, so what this PC and the server "
        "say to each other can be read on the network in between.\n\n"
        "Your vaults stay safe: they are encrypted on this PC before they "
        "leave it. But someone listening could take over the account ON "
        "THE SERVER: lock you out there, or delete what it holds.\n\n"
        "Fine inside a network you trust (your home, your office). Anywhere "
        "else use an https:// address.\n\nContinue?", danger=False)


def _logout_in_background(server):
    """Log out without the window waiting: a logout is a network call too,
    and a slow server must never freeze the window (Lab flow, 2026-11-10:
    on the main thread it stalled the UI for 20 s)."""
    threading.Thread(target=server.logout, daemon=True).start()


# ==========================================================================
# Settings -> Sync: put this account on a server
# ==========================================================================
def server_dialog(app, on_done=None):
    """
    Connect the open account to a server. If the server already has it (set
    up from another device) logging in is enough; otherwise it is created
    there, with the server's token as the sign-up code.

    For an account that already syncs this is where its settings are
    changed (Settings -> Sync -> Edit...): the address and the certificate
    file come filled in, and either may be changed alone. No token: the
    account is on the server already, and each device logs in with the
    account's own login. The token is asked for only when the address is a
    server that does not have the account yet.
    """
    account = app.account
    editing = bool(account.server)
    top = app._modal("Change sync settings" if editing else "Sync with a server",
                     560, 640)
    shell = dialog_shell(
        top, "Change sync settings" if editing else "Sync with a server",
        ("Change the server's address, its certificate file, or both. It is "
         "the same server when the address and port stay the same — also "
         "when http:// becomes https:// — and your vaults stay in step with "
         "it.") if editing else
        "The server keeps this account's vault encrypted — it never gets your "
        "master password, your Secret Key or anything it could open your "
        "vault with. It needs SecretSpace Server "
        f"{account_sync.MIN_SERVER} or newer.")
    wrap = shell.body

    url_entry = field(wrap, "Server address", placeholder="http://192.168.1.50:8787")
    token_entry = field(wrap, "Server token (only for a server this account is "
                        "not on yet)" if editing else
                        "Server token (only to create the account there)",
                        show="•")
    ca_entry = field(wrap, "Certificate file (only for https, optional)",
                     placeholder="C:\\SecretSpace\\server.crt")
    def browse():
        chosen = filedialog.askopenfilename(
            parent=top, title="The server's certificate file",
            filetypes=[("Certificate", "*.crt *.pem *.cer"), ("All files", "*.*")])
        if chosen:
            ca_entry.delete(0, "end")
            ca_entry.insert(0, chosen)

    ghost_button(wrap, "Choose a file…", browse, width=150).pack(
        anchor="w", pady=(SP.s, 0))
    if editing:
        url_entry.insert(0, account.server["url"])
        ca_entry.insert(0, account.server.get("ca_file", ""))

    note(wrap, ("Leave the token empty: this account is on the server "
                "already. It is needed only to create the account on another "
                "server.") if editing else
         "The token is the one the server's setup shows (the same one 2.x "
         "vaults use). It lets you make an account there; it does not open "
         "anyone's vault.", shell.text_width, size=T.caption, pady=(SP.m, 0))
    status = MessageLabel(wrap, text="", font=F(T.small), text_color=MUTED,
                          wraplength=shell.text_width, justify="left", anchor="w")
    status.pack(anchor="w", fill="x", pady=(SP.m, 0))

    def connect(register_again=False):
        url = url_entry.get().strip()
        if not url.startswith(("http://", "https://")):
            return status.configure(text="Enter the server address, starting "
                                         "with http:// or https://",
                                    text_color=DANGER)
        token, ca_file = token_entry.get().strip(), ca_entry.get().strip()
        if editing and url.rstrip("/") == account.server["url"] and \
                ca_file == account.server.get("ca_file", "") and \
                not token and not register_again:
            top.destroy()
            return app.toast("Nothing changed")
        if ca_file and not os.path.isfile(ca_file):
            return status.configure(text=f"There is no file {ca_file}.",
                                    text_color=DANGER)
        if not register_again and not plain_http_ok(app, url):
            return
        status.configure(text="Contacting the server…", text_color=MUTED)

        def done(outcome):
            top.destroy()
            if on_done:
                on_done()
            app.toast("Account created on the server — syncing…"
                      if outcome == "created" else
                      "Sync settings changed — syncing…" if editing else
                      "Connected to the server — syncing…")
            run_sync(app)

        def failed(e):
            if isinstance(e, account_sync.LoginForgotten):
                status.configure(text="")
                if ask_register_again(app):
                    connect(register_again=True)
                return
            status.configure(text=str(e), text_color=DANGER)

        _in_background(app, lambda: account_sync.connect(
            account, url, ca_file, token, register_again), done, on_error=failed)

    ghost_button(shell.buttons, "Cancel", top.destroy, width=110).pack(side="left")
    accent_button(shell.buttons, "Save & sync" if editing else "Connect & sync",
                  connect, width=160).pack(side="right")
    top.bind("<Escape>", lambda e: top.destroy())
    app._fit_modal(top)


def forget_server(app):
    """Stop syncing this account from this device. The server keeps its copy."""
    app.account.set_server(None)
    if getattr(app, "auto_sync", None) is not None:
        app.auto_sync.locked()          # nothing waits for that server now
        app.show_sync_status()
    app.toast("This PC no longer syncs the account. The server's copy is kept.")


# ==========================================================================
# The login screen: sign in from a server
# ==========================================================================
def sign_in_dialog(app):
    """
    Bring an account onto this device from its server -- a new PC, or this
    one after the master password was changed on another.
    """
    top = app._modal("Sign in from a server", 540, 720)
    shell = dialog_shell(
        top, "Sign in from a server",
        "For an account you already use on another device. You need the "
        "server address, your username and master password, and — on a new "
        "device — the Secret Key from your Emergency Kit.")
    wrap = shell.body

    url_entry = field(wrap, "Server address", placeholder="http://192.168.1.50:8787")
    ca_entry = field(wrap, "Certificate file (only for https, optional)",
                     placeholder="C:\\SecretSpace\\server.crt")
    user_entry = field(wrap, "Username")
    pw_entry = field(wrap, "Master password", show="•")
    key_entry = field(wrap, "Secret Key (from the Emergency Kit)",
                      placeholder="A4-XXXXX-XXXXX-…")
    note(wrap, "Already have this account on this PC? Leave the Secret Key "
         "empty; this PC keeps it.", shell.text_width, size=T.caption, pady=(SP.s, 0))
    status = MessageLabel(wrap, text="", font=F(T.small), text_color=DANGER,
                          wraplength=shell.text_width, justify="left", anchor="w")
    status.pack(anchor="w", fill="x", pady=(SP.m, 0))

    def sign_in(convert=False, register_again=False):
        url = url_entry.get().strip()
        username = user_entry.get().strip()
        password = pw_entry.get()
        if not url.startswith(("http://", "https://")):
            return status.configure(text="Enter the server address, starting "
                                         "with http:// or https://",
                                    text_color=DANGER)
        if not (username and password):
            return status.configure(text="Enter your username and master password.",
                                    text_color=DANGER)
        if not register_again and not plain_http_ok(app, url):
            return
        status.configure(text="Signing in — this takes a moment…", text_color=MUTED)

        def work():
            return account_sync.sign_in(url, ca_entry.get().strip(), username,
                                        password, key_entry.get().strip() or None,
                                        convert, register_again)

        def done(payload):
            account, data = payload
            top.destroy()
            loaded = data if data is not None else account.load_vault()
            app.open_account(account, loaded, password)
            app.toast(f"Signed in as “{account.username}”")
            if data is None:            # this PC had it: merge its own changes
                run_sync(app)

        def failed(e):
            if isinstance(e, accounts.NeedsConversion):
                # Right details, and an account still as SecretSpace 3 left
                # it: signing in converts it on the server. Ask first.
                import conversion_ui    # late: it imports this module's users
                status.configure(text="")
                if conversion_ui.ask_conversion(app, username, on_server=True):
                    sign_in(convert=True, register_again=register_again)
                return
            if isinstance(e, account_sync.LoginForgotten):
                status.configure(text="")
                if ask_register_again(app):
                    sign_in(convert, register_again=True)
                return
            if isinstance(e, accounts.SecretKeyNeeded):
                text = ("Enter the Secret Key from your Emergency Kit — this PC "
                        "does not have it for this password.")
            else:
                text = str(e)
            status.configure(text=text, text_color=DANGER)

        _in_background(app, work, done, on_error=failed)

    ghost_button(shell.buttons, "Cancel", top.destroy, width=110).pack(side="left")
    accent_button(shell.buttons, "Sign in", sign_in, width=140).pack(side="right")
    pw_entry.bind("<Return>", lambda e: sign_in())
    top.bind("<Escape>", lambda e: top.destroy())
    app._fit_modal(top)


# ==========================================================================
# The login screen: the master password was changed on another device
# ==========================================================================
def new_password_dialog(app, username):
    """
    "Changed it on another device?", offered after a wrong master password:
    the account's new keyset comes from the server it is stored with
    (account_sync.sign_in_again). The address is shown, so the user sees
    where the login goes.
    """
    server = accounts.server_of(username)
    if not server:
        return
    needs = accounts.secret_needs(username)
    top = app._modal("New master password from another device", 540, 480)
    shell = dialog_shell(
        top, "New master password from another device",
        f"SecretSpace gets it from your server: {server['url']}. This needs a "
        "connection to the server once.")
    wrap = shell.body
    new_entry = field(wrap, "New master password", show="•")
    old_entry = None
    state = {"busy": False, "key": None}

    def ask_key(label, why):
        """The field for a Secret Key from the Emergency Kit."""
        state["key"] = field(wrap, label, placeholder="A4-XXXXX-XXXXX-…")
        state["key"].bind("<Return>", lambda e: go())
        note(wrap, why, shell.text_width, size=T.caption, pady=(SP.s, 0))

    if needs == accounts.OLD_PASSWORD:
        old_entry = field(wrap, "Old master password", show="•")
    if needs != accounts.NOTHING:
        ask_key(
            "Or your Secret Key (from the Emergency Kit)"
            if old_entry else "Secret Key (from the Emergency Kit)",
            "The Secret Key stored on this PC opens with your old "
            "master password. If you do not know that any more, enter the "
            "Secret Key instead." if old_entry else
            "This PC cannot read the Secret Key it stored.")
    status = MessageLabel(wrap, text="", font=F(T.small), text_color=DANGER,
                          wraplength=shell.text_width, justify="left", anchor="w")
    status.pack(anchor="w", fill="x", pady=(SP.m, 0))

    def tell(text, color=DANGER):
        if top.winfo_exists():
            status.configure(text=text, text_color=color)

    def go(convert=False, register_again=False):
        if state["busy"]:
            return
        new = new_entry.get()
        old = old_entry.get() if old_entry else ""
        key = state["key"].get().strip() if state["key"] else ""
        if not new:
            return tell("Enter the new master password.")
        if needs != accounts.NOTHING and not (old or key):
            return tell("Enter your old master password, or your Secret Key."
                        if old_entry else "Enter your Secret Key.")
        if key:
            try:
                account_crypto.parse_secret_key(key)
            except ValueError as e:
                return tell(str(e))
        wait = lockout.remaining(username)
        if old_entry and not key and wait:
            return tell(f"Too many attempts. Try again in {wait} second(s).")
        if not app._hold_account(username):
            return tell("This account is in use: open in another SecretSpace "
                        "window, or by the command line.")
        state["busy"] = True
        tell("Asking your server…", MUTED)
        session = getattr(app, "_session", 0)

        def current():
            """Did nobody open an account meanwhile?"""
            state["busy"] = False
            return app.account is None and \
                getattr(app, "_session", 0) == session

        def work():
            account = account_sync.sign_in_again(
                username, new, old, key or None, convert, register_again)
            return account, account.load_vault()

        def done(payload):
            account, loaded = payload
            if not current():
                return
            top.destroy()
            lockout.reset(username)
            app.open_account(account, loaded, new)
            run_sync(app)               # what was changed here meanwhile

        def failed(e):
            if not current():
                return
            app._release_account()
            if not top.winfo_exists():
                return
            if isinstance(e, accounts.NeedsConversion):
                import conversion_ui    # late: it imports this module's users
                tell("")
                if conversion_ui.ask_conversion(app, username, on_server=True):
                    go(convert=True, register_again=register_again)
                return
            if isinstance(e, account_sync.LoginForgotten):
                tell("")
                if ask_register_again(app):
                    go(convert, register_again=True)
                return
            if isinstance(e, account_sync.OldPasswordWrong):
                lockout.record_failure(username)
                text = "The old master password is not right."
            elif isinstance(e, accounts.SecretKeyNeeded):
                reason = getattr(e, "reason", "")
                text = (f"{reason} Unlock it and try again, or enter the "
                        "Secret Key from your Emergency Kit." if reason else
                        "This PC cannot read the Secret Key it stored. Enter "
                        "it from your Emergency Kit.")
            elif isinstance(e, account_sync.LoginFailed):
                text = str(e)
                if "Wrong username" in text:
                    text = "Your server does not accept this new master " \
                        "password" + (" with this Secret Key." if key else ".")
                    if state["key"] is None:
                        # A recovery on a device that could not read the old
                        # Secret Key made a new one.
                        status.pack_forget()
                        ask_key("Secret Key (from the Emergency Kit)",
                                "Only if the account was recovered with its "
                                "12 words: it may have a new Secret Key since "
                                "then.")
                        status.pack(anchor="w", fill="x", pady=(SP.m, 0))
                        app._fit_modal(top)
            elif isinstance(e, sync_client.ServerUnreachable):
                text = ("Your server cannot be reached. Check that this PC is "
                        "on the server's network or VPN, then try again.")
            else:
                text = str(e)
            if "Nothing was changed" not in text:
                text = text.rstrip() + " Nothing on this PC was changed."
            tell(text)

        _in_background(app, work, done, on_error=failed)

    ghost_button(shell.buttons, "Cancel", top.destroy, width=110).pack(side="left")
    accent_button(shell.buttons, "Unlock", go, width=140).pack(side="right")
    for box in (new_entry, old_entry):
        if box is not None:
            box.bind("<Return>", lambda e: go())
    top.bind("<Escape>", lambda e: top.destroy())
    top.after(200, lambda: new_entry.winfo_exists() and new_entry.focus())
    app._fit_modal(top)
    return top
