"""
The server admin window (DESIGN-ADMIN.md): Settings -> Sync -> Server admin.

For an account that the server's admin list names -- which only root on the
server changes, with ``sudo secretspace-setup admin add NAME``. Four parts:

- **Status**: the server's version, start, platform, disk, accounts and
  vaults, HTTPS and its certificate, sign-up, the admins;
- **Accounts**: every account; disable, enable, delete (never your own);
- **Sign-up code**: the code new accounts are made with; a new one, or off;
- **Log**: logins, recoveries, accounts made and admin actions, and the
  server's recent requests.

Nothing here reads or shows what is in a vault: the server cannot read it.

The same rules as the other screens: the network runs on a worker thread
(sync_ui._in_background), widgets are touched only on the main one, and a
worker's work never holds a widget. The formatting is in plain functions
above the window, so the tests check it without opening one.
"""

import threading
from datetime import datetime, timezone

import customtkinter as ctk

import account_sync
from history_ui import local_time
from sync_ui import _in_background
from theme import (T, SP, R, F, TEXT, MUTED, CARD, CHOICE, CARD_HOVER, INPUT_BG,
                   BORDER, WARN, DANGER, MONO)
from widgets import (dialog_shell, ghost_button, accent_button, danger_button,
                     small_button, entry, error_label, note, setting_row,
                     avatar, Tooltip)

#: The four parts of the window, in their order.
TABS = ("Status", "Accounts", "Sign-up code", "Log")

#: Lines of each log the window asks for and shows.
LOG_LIMIT = 100

#: A certificate this close to its end is shown as a warning.
CERT_WARN_DAYS = 30

SETTINGS_HINT = ("Accounts, the sign-up code, status and log of this "
                 "server. For its admins; never what is in a vault.")


# ==========================================================================
# Plain helpers (tested in tests/test_admin.py)
# ==========================================================================
def admin_button_state(features):
    """
    Settings -> Sync -> Server admin: (enabled, hint). ``features`` is what
    the server's /health listed, or None while that is not known yet
    (``enabled`` is then None: still asking).
    """
    if features is None:
        return None, "Asking the server what it can do…"
    if account_sync.FEATURE_ADMIN in features:
        return True, SETTINGS_HINT
    return False, account_sync.ADMIN_TOO_OLD


def human_size(n) -> str:
    """Bytes for a person: 0 B, 512 B, 1.5 KB, 12.3 MB, 1.2 GB."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        return "unknown"
    if n < 0:
        return "unknown"
    if n < 1024:
        return f"{n} B"
    size = float(n)
    for unit in ("KB", "MB", "GB", "TB"):
        size /= 1024
        if size < 1024 or unit == "TB":
            return f"{size:.1f} {unit}"
    return f"{n} B"                                  # not reached


def when(stamp, never="never") -> str:
    """A server timestamp (UTC) in this PC's time, or ``never`` if blank."""
    if not stamp:
        return never
    return local_time(str(stamp))


def _parse(stamp):
    try:
        return datetime.strptime(str(stamp), "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def fingerprint_text(sha256) -> str:
    """A certificate's SHA-256 as browsers show it: AB:CD:..., in two lines
    of 16 pairs (a label wraps only at spaces)."""
    raw = "".join(c for c in str(sha256 or "") if c not in ": ").upper()
    if len(raw) != 64:
        return raw or "unknown"
    pairs = [raw[i:i + 2] for i in range(0, 64, 2)]
    return ":".join(pairs[:16]) + ":\n" + ":".join(pairs[16:])


def cert_line(tls: dict, now=None):
    """(text, warn) for the certificate's end."""
    expires = _parse(tls.get("expires"))
    if expires is None:
        return "Valid until: not known", False
    now = now or datetime.now(timezone.utc)
    days = (expires - now).days
    text = "Valid until " + local_time(tls["expires"])
    if expires <= now:
        return text + " — it has EXPIRED: apps cannot connect", True
    if days < CERT_WARN_DAYS:
        return text + f" — {days} day{'s' if days != 1 else ''} left", True
    return text, False


def status_sections(status: dict, now=None) -> list:
    """
    The Status part: [(section title, [(label, value, style)])] with style
    None, "mono" or "warn".
    """
    status = status or {}
    server = [("Version", f"SecretSpace Server {status.get('version') or '?'}", None),
              ("Running since", when(status.get("started_at"), "not known"), None)]
    plat = str(status.get("platform") or "")
    if status.get("python"):
        plat = (plat + "  ·  " if plat else "") + f"Python {status['python']}"
    server.append(("Platform", plat or "not known", None))
    needed = status.get("min_client")
    if isinstance(needed, dict) and needed:
        server.append(("Oldest app it takes", "  ·  ".join(
            f"{k.capitalize()} {v}" for k, v in sorted(needed.items())), None))

    disk = status.get("disk") or {}
    store = []
    if disk.get("total"):
        store.append(("Disk", f"{human_size(disk.get('free'))} free of "
                              f"{human_size(disk.get('total'))}",
                      "warn" if int(disk.get("free") or 0) <
                      int(disk["total"]) // 20 else None))
    else:
        store.append(("Disk", "not known", None))
    store.append(("Accounts", str(status.get("accounts", "?")), None))
    store.append(("Vaults", str(status.get("vaults", "?")), None))

    tls = status.get("tls") or {}
    if tls.get("on"):
        text, warn = cert_line(tls, now)
        https = [("HTTPS", "On", None),
                 ("Certificate", text, "warn" if warn else None),
                 ("SHA-256", fingerprint_text(tls.get("sha256")), "mono")]
    else:
        https = [("HTTPS", "Off: apps reach this server over plain http://, "
                           "which anyone on the network in between can read",
                  "warn")]

    admins = [str(a) for a in status.get("admins") or []]
    access = [("Sign-up", "Open: whoever has the sign-up code can make an "
                          "account" if status.get("signup_open")
               else "Off: nobody can make an account", None),
              ("Admins", ", ".join(admins) or "none", None)]
    return [("Server", server), ("Storage", store), ("HTTPS", https),
            ("Sign-up and admins", access)]


def is_me(record: dict, me: str) -> bool:
    return str(record.get("username", "")).lower() == (me or "").lower()


def account_marks(record: dict, me: str) -> str:
    """What follows the name: (you), Admin, Disabled."""
    marks = []
    if is_me(record, me):
        marks.append("you")
    if record.get("admin"):
        marks.append("admin")
    if record.get("disabled"):
        marks.append("disabled")
    return ("  ·  ".join(marks)).capitalize() if marks else ""


def account_line(record: dict) -> str:
    """The quiet line under an account's name."""
    count = int(record.get("vaults") or 0)
    return "  ·  ".join([
        "Made " + when(record.get("created_at"), "at an unknown time"),
        "last login " + when(record.get("last_login")),
        f"{count} vault{'s' if count != 1 else ''}",
        human_size(record.get("bytes", 0))])


def delete_message(name: str) -> str:
    """What a delete does, said before it is done."""
    return (f"This deletes the account “{name}” on the server:\n\n"
            f"•  the account itself, so {name} can no longer log in or sync;\n"
            f"•  {name}'s personal vault;\n"
            f"•  every shared vault that only {name} was in.\n\n"
            f"{name} is taken out of the vaults shared with others; those "
            "vaults stay for the others. What is already on "
            f"{name}'s own devices stays there, but no longer syncs.\n\n"
            "The server keeps the deleted files in its “deleted” folder, "
            "where only its root user can get them back.")


def delete_confirmed(typed: str, name: str) -> bool:
    """The typed name must be the account's, exactly (spaces around aside)."""
    return bool(name) and (typed or "").strip() == name


def signup_source_text(signup: dict) -> str:
    if not signup.get("open"):
        return ("Sign-up is off: nobody can make a new account on this "
                "server. New code turns it on again.")
    if signup.get("source") == "token":
        return ("This is the server's token, set when the server was "
                "installed. It is also what 2.x vaults sync with. A new code "
                "made here takes its place for sign-ups only.")
    return ("Set here, in the admin window. The server's token no longer "
            "makes accounts; it still syncs 2.x vaults.")


NEW_CODE_MESSAGE = (
    "Make a new sign-up code?\n\nThe old code stops working for new "
    "sign-ups. Accounts that already exist are not affected, and neither is "
    "the 2.x vault sync (it keeps using the server's token).\n\nGive the new "
    "code only to people who should have an account here.")

SIGNUP_OFF_MESSAGE = (
    "Turn off sign-up?\n\nNobody can make a new account on this server until "
    "you make a new code here. Accounts that already exist are not affected, "
    "and neither is the 2.x vault sync.")


_EVENTS = {
    "login": "{by} logged in",
    "account_created": "{by}'s account was made",
    "account_recovered": "{by} recovered the account with the recovery phrase",
    "account_converted": "{by}'s account was converted to the current format",
    "password_changed": "{by} changed the master password",
    "recovery_phrase_changed": "{by} made a new recovery phrase",
    "admin_disable": "{by} (admin) disabled the account {account}",
    "admin_enable": "{by} (admin) enabled the account {account} again",
    "admin_delete": "{by} (admin) deleted the account {account}",
    "admin_signup_new": "{by} (admin) made a new sign-up code",
    "admin_signup_off": "{by} (admin) turned sign-up off",
}


def describe_event(line: dict) -> str:
    """One line of the server's log of logins as a sentence."""
    event = str(line.get("event") or "")
    by = str(line.get("by") or "?")
    account = str(line.get("account") or "?")
    if event == "login_failed":
        text = (f"Too many wrong logins as {by}: paused" if line.get("status") == 429
                else f"A login as {by} failed")
    elif event == "recovery_failed":
        text = f"A recovery of {by} with a recovery phrase failed"
    elif event in _EVENTS:
        text = _EVENTS[event].format(by=by, account=account)
    else:
        text = f"{by}: {event or 'something happened'}"
    if line.get("address"):
        text += f"   ·   from {line['address']}"
    return text


def event_rows(events) -> list:
    """(when, sentence) per event, in the order given (newest first)."""
    return [(when(line.get("at"), "unknown time"), describe_event(line))
            for line in events or [] if isinstance(line, dict)]


def access_text(lines) -> str:
    """The recent access lines ("<UTC time> <address> - <request> <code>"),
    with the time in this PC's zone."""
    out = []
    for line in lines or []:
        stamp, _, rest = str(line).partition(" ")
        moment = _parse(stamp)
        if moment is None:
            out.append(str(line))
        else:
            out.append(moment.astimezone().strftime("%d %b %H:%M:%S") + "  " + rest)
    return "\n".join(out)


class AdminSession:
    """
    The window's login to the server, made on first use and kept while the
    window is open (one login, not one per click: each login is a line in
    the log). A session that expired is renewed once. Used from worker
    threads only; ``close`` logs out without waiting.
    """

    def __init__(self, account, login=None):
        self.account = account
        self._login = login or account_sync.admin_session
        self._server = None
        self._lock = threading.Lock()
        self.closed = False

    def _session(self, stale=None):
        with self._lock:
            if self.closed:
                raise account_sync.SyncError("The admin window was closed.")
            if self._server is None or self._server is stale:
                self._server = self._login(self.account)
            return self._server

    def call(self, work):
        server = self._session()
        try:
            return work(server)
        except account_sync.LoginFailed:
            # 401: the session ended (expired, or the server restarted).
            return work(self._session(stale=server))

    def close(self):
        with self._lock:
            server, self._server, self.closed = self._server, None, True
        if server is not None:
            threading.Thread(target=server.logout, daemon=True).start()


# ==========================================================================
# Settings -> Sync
# ==========================================================================
def settings_row(app, settings_top, card, hint_width):
    """The Server admin row of Settings -> Sync (the account is on a server).
    Enabled once /health says the server has the admin API."""
    account = app.account
    holder = setting_row(card, "Server admin", "", hint_width)
    # The hint changes once the server has answered: a label of our own in
    # the row's text column (setting_row's left cell).
    text = holder.master.grid_slaves(row=0, column=0)[0]
    hint = ctk.CTkLabel(text, text="", font=F(T.small), text_color=MUTED,
                        wraplength=hint_width, justify="left", anchor="w")
    hint.pack(anchor="w", pady=(SP.hair, 0))

    def open_it():
        settings_top.destroy()
        open_admin(app)

    button = ghost_button(holder, "Server admin…", open_it, width=150)
    button.pack()

    def show(features):
        enabled, words = admin_button_state(features)
        if not settings_top.winfo_exists():
            return
        button.configure(state="normal" if enabled else "disabled")
        hint.configure(text=words, text_color=MUTED if enabled is not False
                       else WARN)

    def failed(error):
        if settings_top.winfo_exists():
            button.configure(state="normal")    # the window says what is wrong
            hint.configure(text=SETTINGS_HINT, text_color=MUTED)

    known = getattr(account, "server_features", None)
    show(known)
    if known is None:
        def mine(callback):
            return lambda value: callback(value) if app.account is account else None
        _in_background(app, lambda: account_sync.server_features(account),
                       mine(show), on_error=mine(failed))


def open_admin(app):
    """Ask for the master password, then open the window."""
    import dialogs                       # late: dialogs imports this module
    if not dialogs.ask_master_password(
            app, "Server admin",
            "Enter your master password to manage this account's server.",
            action="Open"):
        return
    admin_window(app)


# ==========================================================================
# The window
# ==========================================================================
def admin_window(app):
    account = app.account
    me = account.username
    url = (account.server or {}).get("url", "")
    top = app._modal("Server admin", 720, 700)
    shell = dialog_shell(
        top, "Server admin",
        f"{url}  ·  signed in as {me}. Accounts and settings of the server "
        "only — never what is in a vault: the server cannot read that.",
        scroll=True)
    body = shell.body
    body.grid_columnconfigure(0, weight=1)
    width = shell.text_width
    session = AdminSession(account)
    state = {"tab": TABS[0], "seq": 0, "busy": False}

    # -- plumbing -----------------------------------------------------------
    def alive():
        return app.account is account and top.winfo_exists()

    def status(text, colour=MUTED):
        if alive():
            status_label.configure(text=text, text_color=colour)

    def clear():
        for child in body.winfo_children():
            child.destroy()

    def message(text, colour=MUTED):
        clear()
        ctk.CTkLabel(body, text=text, font=F(T.label), text_color=colour,
                     wraplength=width - SP.xxl, justify="left").grid(
            row=0, column=0, sticky="w", padx=SP.s, pady=SP.xxl)

    def ask(work, show, waiting="Asking the server…"):
        """Fetch for the part on screen; a late answer for another part (or
        an older ask) is dropped."""
        state["seq"] += 1
        seq, tab = state["seq"], state["tab"]
        status(waiting)

        def current():
            return alive() and state["seq"] == seq and state["tab"] == tab

        def done(value):
            if current():
                status("")
                show(value)

        def failed(error):
            if current():
                status("")
                message(str(error), DANGER)

        _in_background(app, lambda: session.call(work), done, on_error=failed)

    def act(work, waiting, then):
        """A change on the server, then the part again. Errors stay on the
        part's page, above its content."""
        if state["busy"]:
            return status("Wait for the current step to finish.", WARN)
        state["busy"] = True
        status(waiting)

        def done(value):
            state["busy"] = False
            if alive():
                then(value)

        def failed(error):
            state["busy"] = False
            if alive():
                status(str(error), DANGER)

        _in_background(app, lambda: session.call(work), done, on_error=failed)

    def section_title(row, text):
        ctk.CTkLabel(body, text=text, font=F(T.small, "bold"), text_color=MUTED,
                     anchor="w").grid(row=row, column=0, sticky="w",
                                      padx=SP.s, pady=(SP.l, SP.s))

    def card(row):
        frame = ctk.CTkFrame(body, fg_color=CARD, corner_radius=R.card)
        frame.grid(row=row, column=0, sticky="ew", padx=SP.hair, pady=SP.hair)
        frame.grid_columnconfigure(1, weight=1)
        return frame

    # -- Status ---------------------------------------------------------------
    def show_status(found):
        clear()
        row = 0
        for title, facts in status_sections(found):
            section_title(row, title)
            box = card(row + 1)
            row += 2
            last = len(facts) - 1
            for i, (label, value, style) in enumerate(facts):
                gap = (SP.m if i == 0 else SP.xs, SP.m if i == last else SP.xs)
                ctk.CTkLabel(box, text=label, font=F(T.small), text_color=MUTED,
                             anchor="nw", width=150).grid(
                    row=i, column=0, sticky="nw", padx=(SP.l, SP.s), pady=gap)
                font = (ctk.CTkFont(family=MONO, size=T.small) if style == "mono"
                        else F(T.label))
                ctk.CTkLabel(box, text=value, font=font,
                             text_color=WARN if style == "warn" else TEXT,
                             anchor="w", justify="left",
                             wraplength=width - 200).grid(
                    row=i, column=1, sticky="w", padx=(0, SP.l), pady=gap)

    # -- Accounts -------------------------------------------------------------
    def show_accounts(found):
        clear()
        if not found:
            return message("There are no accounts on this server.")
        status(f"{len(found)} account{'s' if len(found) != 1 else ''}")
        for i, record in enumerate(found):
            account_row(i, record)

    def account_row(index, record):
        name = str(record.get("username", "?"))
        row = ctk.CTkFrame(body, fg_color=CARD, corner_radius=R.row)
        row.grid(row=index, column=0, sticky="ew", padx=SP.hair, pady=SP.xs)
        row.grid_columnconfigure(1, weight=1)
        avatar(row, name).grid(row=0, column=0, padx=(SP.l, 0), pady=SP.m)
        info = ctk.CTkFrame(row, fg_color="transparent")
        info.grid(row=0, column=1, sticky="w", padx=(SP.m, SP.s), pady=SP.m)
        top_line = ctk.CTkFrame(info, fg_color="transparent")
        top_line.pack(anchor="w")
        ctk.CTkLabel(top_line, text=name, font=F(T.body, "bold"),
                     text_color=TEXT, anchor="w").pack(side="left")
        marks = account_marks(record, me)
        if marks:
            ctk.CTkLabel(top_line, text="   " + marks, font=F(T.small, "bold"),
                         text_color=WARN if record.get("disabled") else MUTED,
                         anchor="w").pack(side="left")
        ctk.CTkLabel(info, text=account_line(record), font=F(T.small),
                     text_color=MUTED, anchor="w", justify="left",
                     wraplength=width - 330).pack(anchor="w")
        if is_me(record, me):
            ctk.CTkLabel(row, text="Your own account:\nnot changed here",
                         font=F(T.caption), text_color=MUTED,
                         justify="right").grid(row=0, column=2, padx=(0, SP.l))
            return
        buttons = ctk.CTkFrame(row, fg_color="transparent")
        buttons.grid(row=0, column=2, padx=(0, SP.l))
        if record.get("disabled"):
            toggle = small_button(buttons, "Enable", lambda: set_disabled(name, False),
                                  width=80)
            tip = f"Let {name} log in and sync again"
        else:
            toggle = small_button(buttons, "Disable", lambda: set_disabled(name, True),
                                  width=80)
            tip = f"{name} can no longer log in or sync; nothing is deleted"
        toggle.pack(side="left", padx=(0, SP.s))
        Tooltip(toggle, tip)
        small_button(buttons, "Delete…", lambda: delete(name), danger=True,
                     width=80).pack(side="left")

    def set_disabled(name, disabled):
        if disabled and not app._confirm(
                f"Disable {name}",
                f"Disable the account “{name}”?\n\n{name} is logged out at "
                "once and can no longer log in or sync. Nothing is deleted; "
                "Enable lets them in again.", danger=False):
            return
        act(lambda server: (server.admin_set_disabled(name, disabled),
                            server.admin_accounts())[1],
            f"{'Disabling' if disabled else 'Enabling'} {name}…",
            lambda found: (show_accounts(found), status(
                f"{name} is {'disabled' if disabled else 'enabled again'}.")))

    def delete(name):
        if not delete_dialog(app, name):
            return
        act(lambda server: (server.admin_delete_account(name),
                            server.admin_accounts())[1],
            f"Deleting {name}…",
            lambda found: (show_accounts(found),
                           status(f"The account {name} was deleted.")))

    # -- Sign-up code -----------------------------------------------------------
    def show_signup(found):
        clear()
        section_title(0, "The sign-up code")
        box = card(1)
        box.grid_columnconfigure(0, weight=1)
        code = str(found.get("code") or "")
        if found.get("open") and code:
            ctk.CTkLabel(box, text=code, font=ctk.CTkFont(family=MONO, size=T.lead,
                                                          weight="bold"),
                         text_color=TEXT, anchor="w").grid(
                row=0, column=0, sticky="w", padx=SP.l, pady=(SP.l, SP.xs))
            small_button(box, "Copy", lambda: app._copy(
                code, "Sign-up code copied", sensitive=True), width=70).grid(
                row=0, column=1, padx=(SP.s, SP.l), pady=(SP.l, SP.xs))
        else:
            ctk.CTkLabel(box, text="No code: sign-up is off", font=F(T.body, "bold"),
                         text_color=WARN, anchor="w").grid(
                row=0, column=0, sticky="w", padx=SP.l, pady=(SP.l, SP.xs))
        ctk.CTkLabel(box, text=signup_source_text(found), font=F(T.small),
                     text_color=MUTED, anchor="w", justify="left",
                     wraplength=width - 60).grid(
            row=1, column=0, columnspan=2, sticky="w", padx=SP.l, pady=(0, SP.l))
        note_row = ctk.CTkLabel(
            body, text="Someone who makes an account enters this code once, "
            "in Settings → Sync → Set up (or when creating an account with a "
            "server). Their vaults stay unreadable to you and to the server.",
            font=F(T.small), text_color=MUTED, anchor="w", justify="left",
            wraplength=width - SP.xxl)
        note_row.grid(row=2, column=0, sticky="w", padx=SP.s, pady=(SP.m, 0))
        actions = ctk.CTkFrame(body, fg_color="transparent")
        actions.grid(row=3, column=0, sticky="w", padx=SP.s, pady=(SP.l, 0))
        accent_button(actions, "New code…", new_code, width=140).pack(side="left")
        if found.get("open"):
            ghost_button(actions, "Turn off sign-up…", signup_off, width=170,
                         danger=True).pack(side="left", padx=(SP.s, 0))

    def new_code():
        if not app._confirm("New sign-up code", NEW_CODE_MESSAGE, danger=False):
            return
        act(lambda server: server.admin_new_signup_code(), "Making a new code…",
            lambda found: (show_signup(found), status("A new code is in use.")))

    def signup_off():
        if not app._confirm("Turn off sign-up", SIGNUP_OFF_MESSAGE, danger=False):
            return
        act(lambda server: server.admin_close_signup(), "Turning sign-up off…",
            lambda found: (show_signup(found), status("Sign-up is off.")))

    # -- Log ------------------------------------------------------------------
    def show_log(found):
        clear()
        section_title(0, "Logins, accounts and admin actions (newest first)")
        rows = event_rows(found.get("events"))
        box = card(1)
        if not rows:
            ctk.CTkLabel(box, text="Nothing yet.", font=F(T.label),
                         text_color=MUTED).grid(row=0, column=0, padx=SP.l,
                                                pady=SP.l, sticky="w")
        for i, (moment, text) in enumerate(rows):
            if i:
                ctk.CTkFrame(box, height=1, corner_radius=0, fg_color=BORDER).grid(
                    row=2 * i - 1, column=0, columnspan=2, sticky="ew", padx=SP.l)
            ctk.CTkLabel(box, text=moment, width=140, anchor="nw", font=F(T.small),
                         text_color=MUTED).grid(row=2 * i, column=0, sticky="nw",
                                                padx=(SP.l, SP.s), pady=SP.s)
            ctk.CTkLabel(box, text=text, anchor="w", justify="left",
                         wraplength=width - 200, font=F(T.label),
                         text_color=TEXT).grid(row=2 * i, column=1, sticky="w",
                                               padx=(0, SP.l), pady=SP.s)
        section_title(2, "Recent requests (since the server started)")
        lines = access_text(found.get("access"))
        box = ctk.CTkTextbox(body, height=240, corner_radius=R.inner,
                             fg_color=INPUT_BG, text_color=TEXT, border_width=1,
                             border_color=BORDER, wrap="none",
                             font=ctk.CTkFont(family=MONO, size=T.caption))
        box.grid(row=3, column=0, sticky="ew", padx=SP.hair)
        box.insert("1.0", lines or "None yet.")
        box.configure(state="disabled")

    # -- the parts and the footer ---------------------------------------------
    loaders = {
        "Status": lambda: ask(lambda server: server.admin_status(), show_status),
        "Accounts": lambda: ask(lambda server: server.admin_accounts(),
                                show_accounts),
        "Sign-up code": lambda: ask(lambda server: server.admin_signup(),
                                    show_signup),
        "Log": lambda: ask(lambda server: server.admin_log(LOG_LIMIT), show_log),
    }

    def pick(tab):
        state["tab"] = tab
        message("Asking the server…")
        loaders[tab]()

    bar = ctk.CTkFrame(top, fg_color="transparent")
    # Between the header and the body: before the body's outermost frame
    # (a scrolling body is a frame inside a canvas inside a frame).
    outer = body
    while outer.master is not top:
        outer = outer.master
    bar.pack(side="top", fill="x", padx=SP.dialog, pady=(SP.m, 0),
             before=outer)
    tabs = ctk.CTkSegmentedButton(
        bar, values=list(TABS), command=pick, font=F(T.small, "bold"), height=34,
        corner_radius=R.button, fg_color=INPUT_BG, unselected_color=INPUT_BG,
        unselected_hover_color=CARD_HOVER, selected_color=CHOICE,
        selected_hover_color=CHOICE, text_color=TEXT)
    tabs.pack(side="left")
    tabs.set(TABS[0])

    ghost_button(shell.buttons, "Close", top.destroy, width=100).pack(side="left")
    status_label = ctk.CTkLabel(shell.buttons, text="", font=F(T.small),
                                text_color=MUTED, anchor="w", justify="left",
                                wraplength=360)
    status_label.pack(side="left", padx=(SP.m, 0))
    ghost_button(shell.buttons, "Refresh", lambda: pick(state["tab"]),
                 width=110).pack(side="right")

    def closed(event):
        if event.widget is top:
            session.close()

    top.bind("<Destroy>", closed, add="+")
    top.bind("<Escape>", lambda e: top.destroy())
    pick(TABS[0])


def delete_dialog(app, name) -> bool:
    """The delete confirmation: what goes, and the name typed to confirm.
    True to delete."""
    top = app._modal(f"Delete {name}", 520, 520)
    shell = dialog_shell(top, f"Delete the account “{name}”",
                         "On the server. This cannot be undone here.",
                         danger=True)
    note(shell.body, delete_message(name), shell.text_width, color=TEXT,
         size=T.label, pady=(SP.m, 0))
    ctk.CTkLabel(shell.body, text=f"Type {name} to confirm", anchor="w",
                 font=F(T.small, "bold"), text_color=MUTED).pack(
        anchor="w", pady=(SP.l, SP.s))
    typed = entry(shell.body, placeholder=name)
    typed.pack(fill="x")
    err = error_label(shell.body, shell.text_width)
    outcome = {"ok": False}

    def go():
        if not delete_confirmed(typed.get(), name):
            err.configure(text=f"Type the account's name, {name}, exactly.")
            return
        outcome["ok"] = True
        top.destroy()

    def typing(_=None):
        button.configure(state="normal" if delete_confirmed(typed.get(), name)
                         else "disabled")

    ghost_button(shell.buttons, "Cancel", top.destroy, width=110).pack(side="left")
    button = danger_button(shell.buttons, "Delete account", go, width=160)
    button.pack(side="right")
    typing()
    typed.bind("<KeyRelease>", typing)
    typed.bind("<Return>", lambda e: go())
    top.bind("<Escape>", lambda e: top.destroy())
    top.after(200, typed.focus)
    app._fit_modal(top)
    app.root.wait_window(top)
    return outcome["ok"]
