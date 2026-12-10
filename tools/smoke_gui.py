"""
Start the real app on the desktop, unlock a throwaway account, copy a
password, open Settings and an entry, close the app the way its window's X
does, and save screenshots -- the check that the unit tests cannot make.

CI runs it on windows-latest:

    python tools/smoke_gui.py OUT_DIR

It writes login.png, main.png, settings.png and entry.png to OUT_DIR and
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

# config.json would otherwise land in the checkout (a source run keeps its
# data beside the program).
appconfig.config_file = lambda: os.path.join(TMP, "config.json")

USER, PASSWORD = "demo", "correct horse battery staple"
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
                       ("mail.example.org", "alice@example.org"),
                       ("bank.example", "a.smith")):
        vault.add_account(data, site, user, "hunter2-" + site)
    account.save_vault(data)

    apply_appearance(appconfig.appearance())
    root = ctk.CTk()
    app = PasswordManagerGUI(root)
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
        app.password_entry.insert(0, PASSWORD)
        app.unlock_vault()
        wait_unlocked()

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
        app.settings_dialog()
        root.after(1500, step_settings)

    def close_dialogs():
        for w in root.winfo_children():
            if isinstance(w, ctk.CTkToplevel):
                w.destroy()

    def step_settings():
        check("settings screenshot",
              screenshot(root, os.path.join(out_dir, "settings.png")))
        close_dialogs()
        app.account_dialog(app._selected_entry())
        root.after(1500, step_entry)

    def step_entry():
        check("entry dialog screenshot",
              screenshot(root, os.path.join(out_dir, "entry.png")))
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

    step_main = guarded(step_main)
    step_settings = guarded(step_settings)
    step_entry = guarded(step_entry)
    step_close = guarded(step_close)
    root.after(2000, guarded(step_login))
    watchdog = root.after(90000, lambda: (failures.append("timed out"),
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
