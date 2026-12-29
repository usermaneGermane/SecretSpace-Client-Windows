"""
Start the real app on the desktop, unlock a throwaway account, copy a
password, open Settings and an entry, close the app the way its window's X
does, and save screenshots -- the check that the unit tests cannot make.

CI runs it on windows-latest:

    python tools/smoke_gui.py OUT_DIR

It writes login.png, main.png, settings.png and entry.png to OUT_DIR, and
list-*.png: the list of ~60 entries in two vaults, dark and light (All
vaults with each row's vault name, one vault without, a selected row, the
list scrolled to the middle, the last entry picked with the keyboard). Since
5.3.0 also, dark and light: unlock-*.png (the unlock screen), detail-*.png
(an entry with an address and a 2FA code), narrow-*.png (the window 1000 px
wide: the entry's header wraps), settings-*.png and settings-sync-*.png
(Settings as a page) and edit-*.png (the edit window). Since
5.3.1 also ask-*.png: the window an AI agent's request opens (one entry,
its details open, several entries), dark and light. It
exits non-zero if a step failed or the app did not close by itself. It never
touches a real vault: the data folder, config.json and %APPDATA% all point
into a temporary folder. Screenshots are taken only with ``--screenshots`` (CI): they grab the
screen area under the window. ``--no-clipboard`` skips the copy step (for a run
on a PC whose clipboard should stay as it is).

The same check as SecretSpace for Linux's tools/smoke_gui.py, less what only
Linux has (the X11 window class, file modes).
"""

import argparse
import os
import sys
import tempfile
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))

_parser = argparse.ArgumentParser()
_parser.add_argument("out_dir", nargs="?", default="smoke-out")
_parser.add_argument("--no-clipboard", action="store_true",
                     help="do not copy a password (leaves the clipboard alone)")
_parser.add_argument("--screenshots", action="store_true",
                     help="save screenshots (CI only: it grabs the screen "
                          "area under the window, so never on a used PC)")
ARGS = _parser.parse_args()

sys.path.insert(0, os.path.join(os.path.dirname(HERE), "sourceFiles"))

TMP = tempfile.mkdtemp(prefix="secretspace-smoke-")
os.environ["APPDATA"] = os.path.join(TMP, "AppData")
os.environ["SECRETSPACE_DATA_DIR"] = os.path.join(TMP, "vault")
os.makedirs(os.environ["APPDATA"])

import customtkinter as ctk                                    # noqa: E402

import accounts                                                # noqa: E402
import appconfig                                               # noqa: E402
import vault                                                   # noqa: E402
from gui import PasswordManagerGUI                             # noqa: E402
from theme import apply_appearance                             # noqa: E402
from gui import ALL_VAULTS as ALL_VAULTS_NAME                  # noqa: E402
from gui import header_layout, HEADER_MIN_TITLE               # noqa: E402
from theme import SP                                           # noqa: E402

# config.json would otherwise land in the checkout (a source run keeps its
# data beside the program).
appconfig.config_file = lambda: os.path.join(TMP, "config.json")

USER, PASSWORD = "demo", "correct horse battery staple"
#: The window for the pictures, and the narrow one (the header wraps).
WIDE, NARROW = (1280, 800), (1000, 760)
UNLOCK_WAIT_S = 30
failures = []


def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name, flush=True)
    if not ok:
        failures.append(name)


def screenshot(root, path):
    root.update()
    if not ARGS.screenshots:        # off unless asked (CI): no screen grab
        return True
    try:
        from PIL import ImageGrab
        # Only the app's window (its dialogs open on top of it), not the
        # rest of the desktop.
        x, y = root.winfo_rootx(), root.winfo_rooty()
        box = (x, y, x + root.winfo_width(), y + root.winfo_height())
        ImageGrab.grab(bbox=box, all_screens=True).save(path)
        return True
    except Exception as e:
        print(f"screenshot failed: {e}", flush=True)
        return False


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    check("not an installed copy", not vault.is_installed())
    account = accounts.prepare_account(USER, PASSWORD).save()
    data = account.load_vault()
    for site, user in (("github.com", "alice"),
                       ("mail.example.org", "alice@example.org")):
        vault.add_account(data, site, user, "hunter2-" + site)
    vault.add_account(data, "ssh://192.168.222.133", "user", "hunter2-ssh",
                      url="ssh://192.168.222.133")
    # The entry the detail and edit pictures show: an address, a 2FA secret.
    vault.add_account(data, "bank.example", "a.smith", "Tq7!vM2#pR9zLw4@kXe8",
                      url="https://bank.example/login",
                      totp="JBSWY3DPEHPK3PXP",
                      notes="PIN reminder is in the paper folder.")
    # A list long enough to scroll: ~60 entries in two vaults, some with a
    # note or a 2FA code (the marks under the name).
    for n in range(32):
        vault.add_account(data, f"Service {n:02d}.example", f"user{n}",
                          "pw", notes="note" if n % 4 == 0 else "")
    account.save_vault(data)
    work = account.create_vault("Work").hex
    file = account.vault_file(work)
    data = file.load()
    for n in range(26):
        vault.add_account(data, f"Work tool {n:02d}", f"alice.w{n}", "pw",
                          totp="JBSWY3DPEHPK3PXP" if n % 5 == 0 else "")
    file.save(data)

    apply_appearance(appconfig.appearance())
    root = ctk.CTk()
    app = PasswordManagerGUI(root)
    # The mockups' size, at the top left (a runner's screen may be small).
    root.geometry(f"{WIDE[0]}x{WIDE[1]}+0+0")
    closed = []
    root.bind("<Destroy>", lambda e: e.widget is root and closed.append(True))
    check("the window is up", root.winfo_exists())
    check("the window title names SecretSpace", "SecretSpace" in root.title())
    started = time.monotonic()

    def step_login():
        check("login screen shows the account",
              USER in accounts.list_accounts())
        check("login screenshot",
              screenshot(root, os.path.join(out_dir, "login.png")))
        app._pick_login_user(USER)
        shoot_modes("unlock", step_unlock)

    def step_unlock():
        app.password_entry.insert(0, PASSWORD)
        app.unlock_vault()
        wait_unlocked()

    def shoot_modes(name, then, before=None):
        """``name``-dark.png and ``name``-light.png, then ``then()``; the
        mode in use is put back."""
        def one(modes):
            if not modes:
                apply_appearance(appconfig.appearance())
                root.after(300, guarded(then))
                return
            mode = modes[0]
            ctk.set_appearance_mode(mode)
            if before:
                before()

            def take():
                check(f"{name}-{mode}.png", screenshot(
                    root, os.path.join(out_dir, f"{name}-{mode}.png")))
                one(modes[1:])
            root.after(700, guarded(take))
        one(["dark", "light"])

    def wait_unlocked():
        if app.current_user == USER or \
                time.monotonic() - started > UNLOCK_WAIT_S:
            root.after(1000, step_main)
        else:
            root.after(250, wait_unlocked)

    def step_main():
        check("unlocked", app.current_user == USER)
        check("unlocked through Argon2id + the stored Secret Key",
              app.account is not None and app.account.username == USER)
        check("main screenshot",
              screenshot(root, os.path.join(out_dir, "main.png")))
        root.after(300, step_list)

    def step_list():
        """The list on a real screen (5.1.4: only the rows on screen are
        built), dark and light, each view saved as a picture."""
        import entry_list
        from gui import ALL_VAULTS
        lst = app.entry_list
        rows = lambda: [s.row for s in lst.slots if s.row is not None]
        check("the list has all 62 entries", len(lst.items) == 62)
        check("only the rows on screen are built",
              0 < len(rows()) < 40 and len(rows()) <= len(lst.rows_on_screen())
              + entry_list.SPARE_ROWS)
        middle = len(lst.items) * lst._slot_height() // 2

        def all_vaults():
            app._on_vault_pick(ALL_VAULTS)
            check("All vaults shows each row's vault name",
                  all(r.shown[4] for _, _, r in
                      lst.rows_on_screen()))

        def one_vault():
            app._on_vault_pick("Work")
            check("one vault shows no vault name",
                  not any(r.shown[4] for _, _, r in
                          lst.rows_on_screen()))

        def pick_third():
            lst.scroll_to(0)
            app._select(lst.items[2]["id"])
            check("the picked row is painted selected",
                  [e for _, e, r in lst.rows_on_screen() if r.selected]
                  == [lst.items[2]["id"]])

        def to_middle():
            lst.scroll_to(middle)
            check("scrolled to the middle", lst.offset > 0
                  and lst.rows_on_screen()[0][0] > 0)

        def to_end():
            lst.view.focus_set()
            lst.move_selection("end")
            check("End picks the last entry and shows it",
                  lst.rows_on_screen()[-1][1] == lst.items[-1]["id"]
                  == app._selected_id)

        shots = []
        for mode in ("dark", "light"):
            shots += [
                (lambda m=mode: ctk.set_appearance_mode(m), None),
                (all_vaults, f"list-all-vaults-{mode}.png"),
                (pick_third, f"list-selected-{mode}.png"),
                (to_middle, f"list-scrolled-middle-{mode}.png"),
                (one_vault, f"list-one-vault-{mode}.png"),
                (to_end, f"list-end-key-{mode}.png"),
            ]
        shots.append((lambda: (apply_appearance(appconfig.appearance()),
                               app._on_vault_pick(ALL_VAULTS)), None))

        def run(i=0):
            if i == len(shots):
                root.after(300, step_detail)
                return
            act, name = shots[i]
            act()
            if name:
                root.after(400, guarded(lambda: (
                    check(name, screenshot(root, os.path.join(out_dir, name))),
                    run(i + 1))))
            else:
                root.after(400, guarded(lambda: run(i + 1)))
        run()

    def close_dialogs():
        for w in root.winfo_children():
            if isinstance(w, ctk.CTkToplevel):
                w.destroy()

    def bank():
        return next(a for a in app.entry_list.items
                    if a["site"] == "bank.example")

    def step_detail():
        """The open entry, wide and narrow (5.3.0: the header wraps)."""
        app._on_vault_pick(ALL_VAULTS_NAME)
        app._select(bank()["id"])
        app.entry_list.see(bank()["id"])
        check("the entry has its four field rows",
              all(t in [w.cget("text") for w in labels(app.detail)]
                  for t in ("Username", "Password", "Address", "2FA code")))
        shoot_modes("detail", step_narrow)

    def step_narrow():
        root.geometry(f"{NARROW[0]}x{NARROW[1]}+0+0")
        root.update()

        def after():
            # SEC-38: with Copy password gone from the header its buttons
            # are narrower and may still fit beside a short name; they must
            # be where header_layout puts them for the header's width.
            actions, title = app._header_actions, app._header_title
            scale = title._get_widget_scaling()
            where, _ = header_layout(
                actions.master.winfo_width(),
                title.cget("font").measure(title.cget("text")) * scale,
                actions.winfo_reqwidth(), round(SP.l * scale),
                round(HEADER_MIN_TITLE * scale))
            row = actions.grid_info().get("row")
            check("narrow: the header's buttons are where the layout puts "
                  "them, the name not cut",
                  row == (0 if where == "beside" else 2)
                  and "\u2026" not in title.cget("text"))
            root.geometry(f"{WIDE[0]}x{WIDE[1]}+0+0")
            root.update()
            app.settings_dialog()
            root.after(1000, step_settings)
        shoot_modes("narrow", after)

    def step_settings():
        check("settings is a page in the main window",
              app.settings_page is not None and not any(
                  isinstance(w, ctk.CTkToplevel)
                  for w in root.winfo_children()))
        check("settings screenshot",
              screenshot(root, os.path.join(out_dir, "settings.png")))

        def sync_section():
            app.show_settings("Sync and server")
            shoot_modes("settings-sync", leave_settings)

        def leave_settings():
            app.close_settings()
            check("back to the entries", app.settings_page is None)
            app.account_dialog(bank())
            root.after(1500, step_entry)
        shoot_modes("settings", sync_section,
                    before=lambda: app.show_settings("Security"))

    def step_entry():
        check("entry dialog screenshot",
              screenshot(root, os.path.join(out_dir, "entry.png")))
        form = next((w.form for w in root.winfo_children()
                     if isinstance(w, ctk.CTkToplevel) and hasattr(w, "form")),
                    None)
        check("the edit window hides the 2FA secret",
              form is not None and form.totp.cget("show") == "•")
        close_dialogs()
        root.after(300, guarded(lambda: edit_shots(["dark", "light"])))

    def edit_shots(modes):
        """The edit window in each mode: opened after the switch (on
        Windows a switch hides an open window to recolour its title bar)."""
        if not modes:
            apply_appearance(appconfig.appearance())
            return root.after(300, guarded(
                lambda: ask_shots(list(ASK_SHOTS))))
        ctk.set_appearance_mode(modes[0])

        def take():
            top = next((w for w in root.winfo_children()
                        if isinstance(w, ctk.CTkToplevel)), None)
            check(f"edit-{modes[0]}.png", top is not None and screenshot(
                top, os.path.join(out_dir, f"edit-{modes[0]}.png")))
            close_dialogs()
            root.after(300, guarded(lambda: edit_shots(modes[1:])))
        root.after(400, guarded(lambda: (app.account_dialog(bank()),
                                         root.after(1500, guarded(take)))))

    #: (picture, mode, several entries, details open)
    ASK_SHOTS = [(f"ask-{what}-{mode}.png", mode, several, details)
                 for what, several, details in (("one", False, False),
                                                ("details", False, True),
                                                ("several", True, False))
                 for mode in ("dark", "light")]

    def ask_request(several):
        """A request as an AI agent's would come, for 5.3.1's window: the
        owner's mock-up (one entry), or one for four entries."""
        work = next(v for v in app.account.vault_ids()
                    if v != app.account.personal_id)
        personal = app.account.personal_id
        server = {"id": "smoke-1", "site": "ubuntu-pqc-srv",
                  "username": "admin"}
        uses = [("SSHPASS", server, "password", work)]
        command = ["sshpass", "-e", "ssh", "admin@192.168.222.133", "uptime"]
        if several:
            uses += [("SSH_OTP", server, "otp", work)] + [
                (name, {"id": f"smoke-{n}", "site": site, "username": user},
                 "password", personal)
                for n, (name, site, user) in enumerate((
                    ("GH_TOKEN", "github.com", "alice"),
                    ("MAIL_PASS", "mail.example.org", "alice@example.org"),
                    ("BANK_PASS", "bank.example", "a.smith")), 2)]
            command = ["deploy.sh", "--hosts", "pqc 1, pqc 2",
                       "--note", "it's the \"weekly\" run", "--verbose"]
        wanted = {"command": command,
                  "program": "C:\\Tools\\" + command[0] + ".exe",
                  "cwd": "C:\\Users\\demo\\Projects\\pqc-lab",
                  "client": "claude-code",
                  "reason": "Check that the PQC test server is up",
                  "env": {n: {"entry": e["id"], "field": f}
                          for n, e, f, _ in uses}}
        return wanted, {n: (v, e) for n, e, _, v in uses}

    def ask_shots(shots):
        """The AI approval window in each mode: opened after the switch,
        pictured once Allow can be pressed, then refused."""
        if not shots:
            from theme import apply_appearance
            apply_appearance(appconfig.appearance())
            return root.after(300, guarded(
                lambda: list_shots(list(LIST_SHOTS))))
        name, mode, several, details = shots[0]
        ctk.set_appearance_mode(mode)
        import ai_ui
        answers = []

        def shoot(end):
            top = next((w for w in root.winfo_children()
                        if isinstance(w, ctk.CTkToplevel)), None)
            check(f"{name}: the window asks", top is not None
                  and top.title() == "An AI agent asks")
            if top is not None and details:
                top.toggle_details()
            check(name, top is not None and screenshot(
                top, os.path.join(out_dir, name)))
            end(False)
            check(f"{name}: closing it is a no", answers == [False])
            root.after(300, guarded(lambda: ask_shots(shots[1:])))

        def open_it():
            wanted, found = ask_request(several)
            end = ai_ui.request_window(app, wanted, found, answers.append)
            root.after(ai_ui.WAIT_MS + 500, guarded(lambda: shoot(end)))
        root.after(400, guarded(open_it))

    #: The window that asks about a list (SEC-53), with and without "Names
    #: only", and the one about a damaged account file (SEC-48).
    LIST_SHOTS = [(f"ask-{state}-{mode}.png", mode, state)
                  for state in ("list", "list-names", "damaged-file")
                  for mode in ("dark", "light")]

    def list_shots(shots):
        """Each opened after the mode switch, pictured, then closed: a no."""
        import ai_ui
        import dialogs
        if not shots:
            from theme import apply_appearance
            apply_appearance(appconfig.appearance())
            return root.after(300, guarded(
                lambda: update_shots(list(UPDATE_SHOTS))))
        name, mode, state = shots[0]
        ctk.set_appearance_mode(mode)
        answers = []

        def take():
            top = next((w for w in root.winfo_children()
                        if isinstance(w, ctk.CTkToplevel)), None)
            check(name, top is not None and screenshot(
                top, os.path.join(out_dir, name)))
            if top is not None:
                top.event_generate("<Escape>")
                if top.winfo_exists():      # no keyboard focus here
                    top.destroy()

        def closed(no):
            check(f"{name}: closing it is a no", answers == [no])
            root.after(300, guarded(lambda: list_shots(shots[1:])))

        def open_it():
            root.after(ai_ui.WAIT_MS + 500, guarded(take))
            if state == "damaged-file":
                answers.append(dialogs.ask_forget_sealed(app, USER))
                return closed(False)
            ai_ui.list_window(
                app, {"client": "claude-code", "search": "git"
                      if state == "list" else ""}, {False: 57, True: 41},
                state == "list-names", lambda answer: (
                    answers.append(answer),
                    root.after(100, guarded(lambda: closed(None)))))
        root.after(400, guarded(open_it))

    #: Check now's window (SEC-42) in its three states and the new-version
    #: box (SEC-43), each in both modes: (picture, mode, state).
    UPDATE_SHOTS = [(f"update-{state}-{mode}.png", mode, state)
                    for state in ("checking", "up-to-date", "failed", "newer")
                    for mode in ("dark", "light")]

    def update_shots(shots):
        """Each opened after the mode switch, pictured, then closed. GitHub
        is never asked: the check's answer is this script's."""
        import update_check
        if not shots:
            from theme import apply_appearance
            apply_appearance(appconfig.appearance())
            return root.after(300, guarded(step_entry_done))
        name, mode, state = shots[0]
        ctk.set_appearance_mode(mode)
        page = "https://github.com/"

        def take(what=None):
            top = next((w for w in root.winfo_children()
                        if isinstance(w, ctk.CTkToplevel)), None)
            if what is not None:
                check(f"{name}: {state}", what())
            check(name, top is not None and screenshot(
                top, os.path.join(out_dir, name)))
            close_dialogs()
            root.after(300, guarded(lambda: update_shots(shots[1:])))

        def run(work, done, on_error):
            """The check's answer: none yet, the same version, an error."""
            if state == "up-to-date":
                root.after(0, lambda: done(update_check.Release(
                    update_check.__version__, page)))
            elif state == "failed":
                root.after(0, lambda: on_error(OSError(
                    "could not reach GitHub (smoke test)")))

        def open_it():
            if state == "newer":
                # The box waits for an answer: it is pictured and closed
                # (that is Later, so no browser opens) from inside its wait.
                root.after(1500, guarded(lambda: take(lambda: next(
                    (w.pm_buttons for w in root.winfo_children()
                     if hasattr(w, "pm_buttons")), None)
                    == ("Later", "Open the download page"))))
                update_check.offer(app, update_check.Release("9.9.9", page))
                return
            win = update_check.CheckWindow(app, fetch=lambda: None, run=run)
            root.after(1500, guarded(lambda: take(
                lambda: win.state == state.replace("-", " "))))
        root.after(400, guarded(open_it))

    def step_entry_done():
        close_dialogs()
        if not ARGS.no_clipboard:
            import pyperclip
            app._copy("hunter2-github.com", "Password copied", sensitive=True)
            check("password on the clipboard",
                  pyperclip.paste() == "hunter2-github.com")
            # Closing clears a copied password at once (gui._on_close).
        root.after(300, step_close)

    def step_close():
        # What the window's X does: save, clear the clipboard, destroy.
        app._on_close()

    def guarded(fn):
        def run():
            try:
                fn()
            except Exception:
                traceback.print_exc()
                failures.append(fn.__name__)
                root.destroy()
        return run

    def labels(widget):
        out = []
        for child in widget.winfo_children():
            if isinstance(child, ctk.CTkLabel):
                out.append(child)
            out += labels(child)
        return out

    step_main = guarded(step_main)
    step_list = guarded(step_list)
    step_settings = guarded(step_settings)
    step_entry = guarded(step_entry)
    step_detail = guarded(step_detail)
    step_narrow = guarded(step_narrow)
    step_unlock = guarded(step_unlock)
    step_close = guarded(step_close)
    root.after(2000, guarded(step_login))
    watchdog = root.after(240000, lambda: (failures.append("timed out"),
                                          root.destroy()))   # never hang CI
    root.mainloop()
    try:
        root.after_cancel(watchdog)
    except Exception:
        pass
    check("reached the main window", app.current_user == USER)
    check("the app closed its window by itself", bool(closed))
    if not ARGS.no_clipboard:
        import pyperclip
        check("closing cleared the copied password",
              pyperclip.paste() in ("", None))
    check("the account's vault is still readable",
          accounts.unlock(USER, PASSWORD).load_vault()["accounts"] != [])
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(ARGS.out_dir))
