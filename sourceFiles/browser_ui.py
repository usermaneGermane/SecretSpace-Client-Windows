"""
Browser autofill in the app (browser_access): the door, the windows that
ask, and Settings -> Browser autofill.

Questions come in on worker threads; widgets are touched only on the main
one. The door opens when an account with browser autofill on is unlocked and
stays open while the app runs, also locked: a browser's request then asks
the user to unlock (master password, or Windows Hello where it is on). A 2FA
code always asks the master password again. A login the browser offers to
save, or a new password to update, is stored only from the app's own window
(save_window, update_window), through the app's own save.

Each window is built by a ``build_*`` function into any container and
reports through ``done``: the tests build them into a withdrawn root, so
no window is shown.
"""

import threading
from types import SimpleNamespace

import customtkinter as ctk

import browser_access
import browser_register
import local_door
from history_ui import local_time
from theme import T, SP, F, TEXT, MUTED, GREEN
from widgets import (accent_button, dialog_shell, ghost_button, note,
                     option_menu, section, setting_row, small_button,
                     error_label, field)

#: Allow cannot be pressed at once: a click meant for something else, as the
#: window appears, must not count.
WAIT_MS = 1500


def printable(text) -> str:
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}"
                   for c in str(text))


class Guard:
    """The app's side of browser autofill: the gate, its door, and how the
    gate reaches the user. One per app window, for its whole life."""

    def __init__(self, app):
        self.app = app
        self.gate = browser_access.Gate(self)
        self._door = None
        self._unlocked = threading.Condition()
        self._settings = None                    # a rebuild, while open

    # -- the account ----------------------------------------------------------
    def opened(self):
        """An account was unlocked (or its setting changed)."""
        account = self.app.account
        if account is None:
            return
        if browser_access.is_enabled(account):
            if self.gate.username != account.username or self.gate.ring is None:
                self.gate.load(account)
            self._open_door()
        elif self.gate.username == account.username:
            self.forget(account.username)
        with self._unlocked:
            self._unlocked.notify_all()

    def forget(self, username):
        """Off, or the account deleted: no more answers for it."""
        if self.gate.username == username:
            self.gate.unload()
            self.close()

    def close(self):
        if self._door is not None:
            self._door.close()
            self._door = None

    def _open_door(self):
        if self._door is None or not self._door.is_open:
            try:
                self._door = local_door.Door(
                    browser_access.session_path(), self.gate.answer, "browser",
                    closed_text=browser_access.GONE)
            except OSError as e:
                self.app.toast(f"Browsers cannot connect: {e}", "error")

    # -- what the gate asks of the app (browser_access.Gate) -------------------
    def current(self):
        account = getattr(self.app, "account", None)
        return (account, self.app.vaults) if account is not None else None

    def on_main(self, work, seconds):
        """Run ``work()`` on the main thread; its result, or what it raised."""
        if threading.current_thread() is threading.main_thread():
            return work()
        result, ready = [], threading.Event()

        def run():
            try:
                result.append((True, work()))
            except Exception as e:                       # handed back
                result.append((False, e))
            ready.set()
        try:
            self.app.root.after(0, run)
        except RuntimeError:
            raise browser_access.Refused("SecretSpace is closing.") from None
        if not ready.wait(seconds):
            raise browser_access.Refused("SecretSpace did not answer.")
        ok, value = result[0]
        if ok:
            return value
        if isinstance(value, browser_access.Refused):
            raise value
        raise browser_access.Refused("Something went wrong in SecretSpace.")

    def wait_unlocked(self, username, why, seconds):
        """Show the app at its login screen, for ``username``; True once
        that account is open."""
        def show():
            if self.app.account is not None:
                return
            self._to_front()
            try:
                self.app._pick_login_user(username)
            except Exception:
                pass
            self.app.toast(printable(why) + " — unlock SecretSpace", "warn")
        try:
            self.on_main(show, 10)
        except browser_access.Refused:
            return False
        with self._unlocked:
            self._unlocked.wait_for(
                lambda: (self.current() or (None,))[0] is not None, seconds)
        now = self.current()
        return bool(now) and now[0].username == username

    def ask_pairing(self, browser, code):
        self._to_front()
        return pairing_window(self.app, browser, code)

    def ask_master_password(self, title, text):
        import dialogs                   # late: it imports this module's users
        self._to_front()
        return dialogs.ask_master_password(self.app, title, text,
                                           action="Give the code")

    def ask_save(self, browser, site, proposal):
        self._to_front()
        return save_window(self.app, browser, site, proposal)

    def ask_update(self, browser, site, entries, preferred):
        self._to_front()
        return update_window(self.app, browser, site, entries, preferred)

    def write(self, vault_id):
        """The app's own save: the change log, history, read-only rules."""
        saved = self.app._save()
        try:
            self.app.refresh_account_list()
        except Exception:
            pass
        return bool(saved)

    def changed(self):
        """Settings, if open, shows the new pairings and log lines."""
        rebuild = self._settings
        if rebuild is None:
            return

        def run():
            try:
                rebuild()
            except Exception:
                self._settings = None
        try:
            self.app.root.after(0, run)
        except RuntimeError:
            pass

    def _to_front(self):
        """Seen also when the app is behind the browser."""
        try:
            root = self.app.root
            root.deiconify()
            root.lift()
            root.attributes("-topmost", True)
            root.after(400, lambda: root.attributes("-topmost", False))
            root.bell()
        except Exception:
            pass


def run_window(app, title, width, height, build):
    """A modal window of the app: ``build(top, done)`` fills it; closing it,
    Escape or no answer is None. Returns what ``done`` was given."""
    top = app._modal(title, width, height)
    outcome = {}

    def done(value):
        if "value" in outcome:
            return
        outcome["value"] = value
        if top.winfo_exists():
            top.destroy()
    build(top, done)
    top.protocol("WM_DELETE_WINDOW", lambda: done(None))
    top.bind("<Escape>", lambda e: done(None))
    app.root.wait_window(top)
    return outcome.get("value")


def _countdown(top, buttons, seconds, done):
    """No answer in time is a no."""
    left = ctk.CTkLabel(buttons, text="", font=F(T.small), text_color=MUTED)
    left.pack(side="right", padx=SP.m)

    def tick(n):
        if not top.winfo_exists():
            return
        if n <= 0:
            return done(None)
        left.configure(text=f"{n} s")
        top.after(1000, lambda: tick(n - 1))
    tick(seconds)
    return left


def build_pairing(top, browser, code, done):
    """'<browser> wants to fill from SecretSpace' and the code. Allow
    waits a moment before it can be pressed."""
    shell = dialog_shell(
        top, f"{printable(browser)} wants to fill from SecretSpace",
        "Allow only if you started this in the SecretSpace extension and it "
        "shows the same code.")
    ctk.CTkLabel(shell.body, text=" ".join(code), font=F(T.heading * 2, "bold"),
                 text_color=TEXT).pack(pady=(SP.l, SP.s))
    note(shell.body, "The browser can then ask for the logins of the sites "
         "you visit, each time you click the SecretSpace icon, and offer to "
         "save new ones. 2FA codes always ask your master password.",
         shell.text_width, pady=(SP.s, 0))
    refuse = ghost_button(shell.buttons, "Refuse", lambda: done(False),
                          width=120)
    refuse.pack(side="left")
    allow = accent_button(shell.buttons, "Allow", lambda: done(True), width=150)
    allow.pack(side="right")
    allow.configure(state="disabled")
    top.after(WAIT_MS, lambda: allow.winfo_exists()
              and allow.configure(state="normal"))
    _countdown(top, shell.buttons, browser_access.DECIDE_SECONDS,
               lambda _: done(False))
    return SimpleNamespace(allow=allow, refuse=refuse)


def pairing_window(app, browser, code):
    """True for Allow; closing the window, or no answer in time, is a no."""
    return bool(run_window(app, "A browser asks", 520, 380,
                           lambda top, done: build_pairing(top, browser, code,
                                                           done)))


def build_save(top, browser, site, proposal, done):
    """
    Save a login the browser saw: which vault (only those the account may
    change), the name, the username. The password is not shown, nor put
    into any field here. ``done({"vault", "name", "username"})`` or
    ``done(None)``.
    """
    shell = dialog_shell(
        top, f"Save this login for {printable(site)}?",
        f"{printable(browser)} saw you sign in. Nothing is saved unless you "
        "press Save.", scroll=False)
    width = shell.text_width
    name = field(shell.body, "Name")
    name.insert(0, proposal.get("name", ""))
    user = field(shell.body, "Username")
    user.insert(0, proposal.get("username", ""))
    note(shell.body, "Password: •••••••• (as typed on the page; shown in "
         "SecretSpace once saved)", width, pady=(SP.s, 0))
    note(shell.body, "Address: " + printable(site), width, pady=(SP.xs, 0))
    if proposal.get("twins"):
        note(shell.body, "You already have a login for this site with this "
             "username: “" + "”, “".join(printable(t) for t in
                                          proposal["twins"])
             + "”. Save another one only if you mean to.", width,
             color=TEXT, pady=(SP.s, 0))
    err = error_label(shell.body, width)
    names = {printable(n): v for v, n in proposal["vaults"]}
    picked = {"vault": proposal["vault"]}
    menu = None
    if len(names) > 1:
        menu = option_menu(shell.buttons, list(names),
                           lambda label: picked.update(vault=names[label]),
                           width=150)
        menu.set(next(n for n, v in names.items() if v == proposal["vault"]))

    def save():
        if not name.get().strip():
            err.configure(text="A name is needed.")
            return
        done({"vault": picked["vault"], "name": name.get().strip(),
              "username": user.get().strip()})
    cancel = ghost_button(shell.buttons, "Cancel", lambda: done(None),
                          width=110)
    cancel.pack(side="left")
    button = accent_button(shell.buttons, "Save", save, width=120)
    button.pack(side="right")
    if menu is not None:
        menu.pack(side="right", padx=(0, SP.m))
    return SimpleNamespace(name=name, username=user, menu=menu, save=button,
                           cancel=cancel, error=err, picked=picked,
                           vaults=names)


def save_window(app, browser, site, proposal):
    return run_window(app, "Save a login", 520, 520,
                      lambda top, done: build_save(top, browser, site,
                                                   proposal, done))


def build_update(top, browser, site, entries, preferred, done):
    """
    Which of the site's entries gets the new password: only entries that
    match the site, in vaults the account may change. ``done(ref)`` or
    ``done(None)``.
    """
    shell = dialog_shell(
        top, f"Update a password for {printable(site)}?",
        f"{printable(browser)} saw a new password. The old one is kept in "
        "the entry's history. Nothing changes unless you press Update.")
    width = shell.text_width
    choice = ctk.StringVar(value=preferred)
    radios = {}
    for e in entries:
        text = printable(e["name"]) + (f" — {printable(e['username'])}"
                                       if e["username"] else "") + \
            f"  ·  {printable(e['vault'])}"
        radio = ctk.CTkRadioButton(shell.body, text=text, variable=choice,
                                   value=e["ref"], font=F(T.label),
                                   text_color=TEXT, fg_color=GREEN)
        radio.pack(anchor="w", pady=(SP.s, 0))
        radios[e["ref"]] = radio
    note(shell.body, "The new password: •••••••• (as typed on the page)",
         width, pady=(SP.m, 0))
    cancel = ghost_button(shell.buttons, "Cancel", lambda: done(None),
                          width=110)
    cancel.pack(side="left")
    button = accent_button(shell.buttons, "Update",
                           lambda: done(choice.get() or None), width=120)
    button.pack(side="right")
    return SimpleNamespace(radios=radios, choice=choice, update=button,
                           cancel=cancel)


def update_window(app, browser, site, entries, preferred):
    return run_window(app, "Update a password", 520, 460,
                      lambda top, done: build_update(top, browser, site,
                                                     entries, preferred, done))


def settings_dialog(app):
    """Settings -> Browser autofill: on or off, connect the browsers, the
    paired ones, and what was filled."""
    import dialogs                       # late: it imports this module's users
    account = app.account
    guard = app.browser_guard
    top = app._modal("Browser autofill", 600, 660)
    shell = dialog_shell(
        top, "Browser autofill",
        "The SecretSpace extension in Chrome, Edge, Brave or Firefox fills "
        "your logins from this app, on this PC only, when you click its icon.",
        scroll=True)
    wrap = shell.body
    hint = shell.text_width - 150

    def alive():
        return app.account is account and top.winfo_exists()

    def turn(on):
        if on and not (dialogs.ask_master_password(
                app, "Browser autofill",
                "Paired browsers can then ask for the logins of the sites you "
                "visit. Enter your master password to confirm.",
                action="Turn on") and app.account is account):
            return rebuild() if alive() else None
        browser_access.set_enabled(account, on)
        if on:
            guard.opened()
        else:
            guard.forget(account.username)
        if alive():
            rebuild()

    def rebuild():
        if not alive():
            guard._settings = None
            return
        for child in wrap.winfo_children():
            child.destroy()
        enabled = browser_access.is_enabled(account)
        card = section(wrap, "Browser autofill", first=True)
        box = ctk.CTkSwitch(setting_row(
            card, "Let browsers fill",
            "Only browsers you pair, only on this PC, only when you click. "
            "While SecretSpace is locked, a browser asks you to unlock it.",
            hint, first=True), text="", width=46, progress_color=GREEN)
        if enabled:
            box.select()
        box.configure(command=lambda: turn(bool(box.get())))
        box.pack()
        if enabled:
            connect_section()
            paired_section()
        log_section()

    def connect_section():
        card = section(wrap, "Connect browsers")
        found = browser_register.status()
        text = ", ".join(f"{b}: {'connected' if ok else 'not connected'}"
                         for b, ok in found)
        accent_button(setting_row(
            card, "Connect browsers",
            "Tells Chrome, Edge, Brave and Firefox where SecretSpace is. "
            + text + ".", hint, first=True), "Connect",
            connect, width=110).pack()
        note(wrap, "Then add the SecretSpace extension to the browser and "
             "press Pair in it (see the README). A browser that was open "
             "may need a restart.", shell.text_width, pady=(SP.s, 0))

    def connect():
        try:
            done = browser_register.register()
        except Exception as e:
            app.toast(f"Could not connect the browsers: {e}", "error")
            return
        ok = [b for b, yes, _ in done if yes]
        app.toast("Connected: " + ", ".join(ok) if ok else
                  "No browser was found to connect", "info" if ok else "warn")
        rebuild()

    def paired_section():
        card = section(wrap, "Paired browsers")
        pairings = guard.gate.pairings(account)
        for i, p in enumerate(pairings):
            row = setting_row(card, printable(p["browser"]) or "A browser",
                              "Paired " + local_time(p.get("added", "")),
                              hint, first=not i)

            def remove(pid=p["id"], name=p["browser"]):
                if app._confirm("Remove this browser?",
                                f"“{printable(name)}” can then no longer fill "
                                "from SecretSpace, until it is paired again.",
                                ok_text="Remove"):
                    guard.gate.remove(account, pid)
                    rebuild()
            small_button(row, "Remove", remove, danger=True, width=90).pack()
        if not pairings:
            note(card, "None yet. Press Pair in the SecretSpace extension.",
                 hint, pady=(SP.l, SP.l))

    def log_section():
        card = section(wrap, "What was filled on this device")
        lines = list(reversed(browser_access.read_log(account)))[:50]
        for line in lines:
            where = " — ".join(printable(x) for x in (
                line.get("entry", ""), line.get("site", "")) if x)
            note(card, f"{local_time(line.get('at', ''))}   "
                 f"{printable(line.get('browser', ''))}   "
                 f"{printable(line.get('what', ''))}"
                 + (f"\n{where}" if where else ""), hint + 110, color=TEXT,
                 pady=(SP.xs, SP.xs))
        if not lines:
            note(card, "Nothing yet.", hint, pady=(SP.s, SP.s))

    guard._settings = rebuild
    rebuild()
    ghost_button(shell.buttons, "Close", top.destroy, width=110).pack(side="right")
    top.bind("<Escape>", lambda e: top.destroy())
    top.bind("<Destroy>", lambda e: e.widget is top and setattr(
        guard, "_settings", None))
