"""
Settings -> "Log out of this device" (6.0.1): takes an account that is on a
server off this PC.

A sync comes first, and nothing is removed before account_sync.log_out has
compared every vault here with what the server agreed to. When that finds
something, or the sync did not go through, a second window names it: only the
user's "Log out anyway" removes it.
"""

import account_sync
import account_sync_ui
from crypto_utils import password_matches
from theme import DANGER, MUTED, SP
from widgets import (accent_button, check, dialog_shell, error_label, field,
                     ghost_button)

TITLE = "Log out of this device"
#: How many vaults the second window names one by one.
NAMED = 8


def log_out_dialog(app):
    account = app.account
    top = app._modal(TITLE, 500, 420)
    shell = dialog_shell(
        top, TITLE,
        "This removes the account and its vaults from this PC. They stay on "
        "your server and on your other devices. To come back you sign in with "
        "the server address, your master password and your Secret Key.")
    wrap = shell.body
    pw = field(wrap, "Master password", show="•")
    have_kit = check(wrap, "I have my Secret Key or Emergency Kit",
                     shell.text_width)
    import dialogs                       # late: it imports this module
    ghost_button(wrap, "Save kit…", lambda: dialogs._save_kit_again(app),
                 width=120).pack(anchor="w", pady=(SP.m, 0))
    status = error_label(wrap, shell.text_width)
    state = {"busy": False}

    def here():
        """Is the window still open, on the same open account?"""
        return app.account is account and top.winfo_exists()

    def tell(text, color=DANGER):
        status.configure(text=text, text_color=color)

    def busy(on):
        state["busy"] = on
        go_button.configure(state="disabled" if on else "normal")

    def go():
        if state["busy"]:
            return
        if not password_matches(pw.get(), app.master_password):
            pw.delete(0, "end")
            return tell("Incorrect master password.")
        if not have_kit.get():
            return tell("Without your Secret Key you cannot sign in again. "
                        "Save the kit if you do not have it, then tick the "
                        "box.")
        busy(True)
        tell("Syncing…", MUTED)
        start()

    def start():
        if not here():
            return
        if app._syncing:                 # one is running: after it
            return app.root.after(300, start)
        account_sync_ui.run_sync(app, then=synced)

    def synced(outcome, message):
        if not here():
            return                       # closed meanwhile: nothing happens
        why = "" if outcome == account_sync_ui.DONE else message
        try:
            # With a failed sync nothing is removed yet, whatever the
            # comparison says: the server did not confirm it.
            left = account_sync.unsynced(account) if why else \
                account_sync.log_out(account)
        except Exception as e:           # noqa: BLE001 - said, whatever it is
            busy(False)
            return tell(f"The account could not be removed: {e}")
        if not why and not left:
            return gone()
        tell("")
        yes = app._confirm(
            "Log out anyway?", only_here_text(why, left),
            ok_text="Log out anyway", enter_confirms=False)
        if not here():
            return
        busy(False)
        if not yes:
            return
        try:
            account_sync.log_out(account, anyway=True)
        except Exception as e:           # noqa: BLE001
            return tell(f"The account could not be removed: {e}")
        gone()

    def gone():
        top.destroy()
        dialogs.account_removed(
            app, "Logged out. Your account is still on the server.")

    ghost_button(shell.buttons, "Cancel", top.destroy, width=110).pack(
        side="left")
    go_button = accent_button(shell.buttons, "Log out", go, width=130)
    go_button.pack(side="right")
    pw.bind("<Return>", lambda e: go())
    top.bind("<Escape>", lambda e: top.destroy())
    top.after(200, lambda: pw.winfo_exists() and pw.focus())
    return top


def only_here_text(why: str, left: list) -> str:
    """The second window: why, and what would be lost."""
    text = (why.rstrip(".") + "." if why else
            "Not everything on this PC is on your server.") + "\n\n"
    if not left:
        return text + ("This PC knows of nothing that is only here, but it "
                       "could not check that with your server.")
    text += "If you log out now, this is lost:\n"
    text += "\n".join("•  " + only_here_line(one) for one in left[:NAMED])
    if len(left) > NAMED:
        text += f"\n•  and {len(left) - NAMED} more vaults"
    return text


def only_here_line(one) -> str:
    count = one.entries
    entries = "" if count is None else \
        f"{count} entr{'y' if count == 1 else 'ies'}"
    if one.why == account_sync.UNKNOWN:
        said = "could not be compared, so there may be changes in it"
    elif one.why in (account_sync.CHANGED, account_sync.READ_ONLY):
        said = (entries + " changed here") if count else "changed here"
    else:
        said = ("not on the server any more" if one.why == account_sync.GONE
                else "not on the server") + (f", {entries}" if entries else "")
    return f"“{one.name}”: {said}"
