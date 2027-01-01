"""
The Vaults window (phase 3): the vaults of the open account -- add one,
rename one, delete one -- and since phase 4 the way to each vault's members
and its record of changes (sharing_ui.py).

An account always has its personal vault. Any further vault has its own
random key, kept wrapped to the account's key, so each can be shared with
other people without touching the rest.

The same rules as the other screens: the network (deleting a vault on the
server) runs on a worker thread, widgets are touched only on the main one.

A vault on a server shows its short id (5.1.1): the first characters of its
id, which the server's admin web page lists it by -- the server never sees a
vault's name.
"""

import customtkinter as ctk

import account_sync
import accounts
import sharing_ui
from sync_ui import _in_background
from theme import T, SP, R, F, TEXT, MUTED, CARD, WARN, tile_colors
from widgets import (dialog_shell, ghost_button, accent_button, small_button,
                     field, error_label, Tooltip)


def _count(data) -> str:
    live = sum(1 for a in data.get("accounts", []) if not a.get("archived"))
    return f"{live} entr{'y' if live == 1 else 'ies'}"


def vault_id_line(server_id) -> str:
    """The quiet line under a vault on a server: "Vault ID  4c7f7ed9", the
    short id the server's admin page lists it by. "" when there is none."""
    short = accounts.short_vault_id(server_id)
    return f"Vault ID  {short}" if short else ""


def _vault_id_label(app, parent, server_id):
    """The vault's short id, muted; the whole id on hover, copied on a
    click (the app's own copy: the clipboard differs per system)."""
    label = ctk.CTkLabel(parent, text=vault_id_line(server_id), anchor="w",
                         font=F(T.caption), text_color=MUTED, cursor="hand2")
    label.pack(anchor="w")
    label.bind("<Button-1>",
               lambda e: app._copy(server_id, "Vault ID copied"), add="+")
    Tooltip(label, f"{server_id}  ·  click to copy")
    return label


def _status(app, vault_id):
    """(text, colour) under a vault's name: where it lives."""
    account = app.account
    if vault_id == account.personal_id:
        return "Your own vault. It comes with the account.", MUTED
    record = account.vault_record(vault_id)
    role = account.vault_role(vault_id)
    if record.get("id_taken") and record.get("gone_from_server"):
        return ("Not on this server: it has another vault with the same id. "
                "Kept on this PC only. Put it on the server as a new vault, "
                "or delete it here.", WARN)
    if record.get("gone_from_server"):
        return ("Not on the server any more. Kept on this PC only, and no "
                "longer synced. Put it back, or delete it here.", WARN)
    if not account.server:
        return "On this PC.", MUTED
    if record.get("check_members"):
        return "Check the members of this vault.", WARN
    if record.get("on_server"):
        others = int(record.get("members", 1) or 1) - 1
        if role != accounts.ROLE_OWNER:
            return (f"Shared with you — you are "
                    f"{sharing_ui._a(sharing_ui.role_label(role).lower())}.",
                    MUTED)
        if others > 0:
            return (f"Shared with {others} other "
                    f"{'person' if others == 1 else 'people'}.", MUTED)
        return "On the server — your other devices get it when they sync.", MUTED
    return "On this PC until the next sync puts it on the server.", MUTED


def vaults_dialog(app):
    account = app.account
    if account is None:
        return
    top = app._modal("Vaults", 580, 640)
    shell = dialog_shell(
        top, "Vaults",
        "Keep logins apart: home, work, a project. Every vault has its own "
        "key. Share one with other people under Members; Activity shows who "
        "changed what.",
        scroll=True)
    listing = shell.body
    listing.grid_columnconfigure(0, weight=1)

    def changed(message=None, kind="info"):
        app.load_vaults()
        app.refresh_account_list()
        if top.winfo_exists():
            rebuild()
        if message:
            app.toast(message, kind)

    def rebuild():
        for child in listing.winfo_children():
            child.destroy()
        sharing_ui.fingerprint_card(app, listing, shell.text_width)
        for i, vault_id in enumerate(account.vault_ids(), start=1):
            _vault_row(app, listing, i, vault_id, changed, for_the_server)

    def for_the_server():
        # Kept in account.json, so no save of a vault says so.
        if getattr(app, "auto_sync", None) is not None:
            app.auto_sync.changed()

    def new_vault():
        name = _ask_name(app, "New vault", "What should it be called? You can "
                         "change the name later.", "", "Create vault",
                         lambda text: account.create_vault(text))
        if name:
            for_the_server()
            changed(f"Vault “{name}” created" + (
                " — it goes to the server with the next sync"
                if account.server else ""))

    rebuild()
    ghost_button(shell.buttons, "Close", top.destroy, width=110).pack(side="left")
    accent_button(shell.buttons, "New vault…", new_vault,
                  width=150).pack(side="right")
    top.bind("<Escape>", lambda e: top.destroy())


def _vault_row(app, parent, index, vault_id, changed,
               for_the_server=lambda: None):
    account = app.account
    personal = vault_id == account.personal_id
    name = app.vault_name(vault_id)
    record = account.vault_record(vault_id)

    row = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=R.row)
    row.grid(row=index, column=0, sticky="ew", padx=SP.hair,
             pady=(SP.m if index == 0 else SP.xs, SP.xs))
    row.grid_columnconfigure(1, weight=1)

    # The vault's tile, as in the list at the left of the main window.
    tile_bg, tile_ink, _ = tile_colors(name)
    ctk.CTkLabel(row, text=(name[:1].upper() or "?"), width=40, height=40,
                 corner_radius=R.inner, fg_color=tile_bg, text_color=tile_ink,
                 font=F(T.lead, "bold")).grid(row=0, column=0, padx=(SP.l, 0),
                                          pady=SP.m)
    info = ctk.CTkFrame(row, fg_color="transparent")
    info.grid(row=0, column=1, sticky="w", padx=(SP.m, SP.s), pady=SP.m)
    ctk.CTkLabel(info, text=name, anchor="w", font=F(T.body, "bold"),
                 text_color=TEXT).pack(anchor="w")
    text, colour = _status(app, vault_id)
    # (Three buttons beside it while the members are to be checked.)
    width = 160 if record.get("check_members") else 240
    ctk.CTkLabel(info, text=f"{_count(app.vaults.get(vault_id, {}))}  ·  {text}",
                 anchor="w", justify="left", wraplength=width, font=F(T.small),
                 text_color=colour).pack(anchor="w")
    server_id = account.server_vault_id(vault_id)
    if server_id:                        # local-only vaults show no id
        _vault_id_label(app, info, server_id)

    side = ctk.CTkFrame(row, fg_color="transparent")
    side.grid(row=0, column=2, padx=(0, SP.l), pady=SP.s)
    upper = ctk.CTkFrame(side, fg_color="transparent")
    upper.pack(anchor="e")
    owner = account.vault_role(vault_id) == accounts.ROLE_OWNER

    def members():
        why_not = sharing_ui.can_share(app, vault_id)
        if why_not:
            return app.toast(why_not, "warn")
        sharing_ui.members_dialog(app, vault_id, changed=lambda: changed())

    if not personal:
        small_button(upper, "Members", members, width=84).pack(
            side="left", padx=(0, SP.s))
    small_button(upper, "Activity",
                 lambda: sharing_ui.activity_dialog(app, vault_id),
                 width=78).pack(side="left")
    if personal:
        return

    buttons = ctk.CTkFrame(side, fg_color="transparent")
    buttons.pack(anchor="e", pady=(SP.s, 0))

    def rename():
        new = _ask_name(app, f"Rename “{name}”", "The new name shows on all "
                        "your devices after they sync.", name, "Rename",
                        lambda text: account.rename_vault(vault_id, text))
        if new:
            for_the_server()
            changed(f"Renamed to “{new}”")

    def put_back():
        if getattr(app, "_syncing", False):
            return app.toast("Wait for the sync to finish", "warn")
        try:
            account_sync.put_vault_back(account, vault_id)
        except (ValueError, OSError) as e:      # its file cannot be read
            return app.toast(f"Not put back: {e}", "error")
        for_the_server()
        changed(f"“{name}” goes back onto the server with the next sync")

    def delete():
        _delete_vault(app, vault_id, name, changed)

    def check():
        if sharing_ui.check_members_dialog(app, vault_id):
            changed()

    if record.get("check_members") and not record.get("gone_from_server"):
        small_button(buttons, "Check", check, accent=True, width=78).pack(
            side="left", padx=(0, SP.s))
    # Only an owner's copy is put back: someone else's vault still on the
    # server would be refused there (and a removed member keeps nothing).
    if record.get("gone_from_server") and account.server and owner:
        small_button(buttons, "Put back", put_back, accent=True,
                     width=84).pack(side="left", padx=(0, SP.s))
    elif owner:
        small_button(buttons, "Rename", rename, width=84).pack(
            side="left", padx=(0, SP.s))
    leaving = not owner and not record.get("gone_from_server")
    small_button(buttons, "Leave" if leaving else "Delete", delete, danger=True,
                 width=78).pack(side="left")


def _ask_name(app, title, subtitle, initial, action, apply):
    """
    Ask for a vault name and run ``apply(name)``, which raises ValueError
    with the reason when the name will not do. Returns the name as it was
    stored, or None when the window was closed.
    """
    top = app._modal(title, 460, 280)
    shell = dialog_shell(top, title, subtitle)
    box = field(shell.body, "Name", placeholder="e.g. Home")
    box.insert(0, initial)
    err = error_label(shell.body, shell.text_width)
    outcome = {"name": None}

    def go():
        try:
            apply(box.get())
        except ValueError as e:
            err.configure(text=str(e))
            return
        outcome["name"] = " ".join(box.get().split())
        top.destroy()

    ghost_button(shell.buttons, "Cancel", top.destroy, width=110).pack(side="left")
    accent_button(shell.buttons, action, go, width=150).pack(side="right")
    box.bind("<Return>", lambda e: go())
    top.bind("<Escape>", lambda e: top.destroy())
    top.after(200, box.focus)
    app.root.wait_window(top)
    return outcome["name"]


def _delete_vault(app, vault_id, name, changed):
    account = app.account
    record = account.vault_record(vault_id)
    on_server = bool(account.server and record.get("on_server")
                     and not record.get("gone_from_server"))
    stored = len(app.vaults.get(vault_id, {}).get("accounts", []))
    where = ("on this PC and on the server, so it disappears from your other "
             "devices too" if on_server else "on this PC")
    leaving = on_server and account.vault_role(vault_id) != accounts.ROLE_OWNER
    import dialogs                       # late: dialogs imports this module's users
    if leaving:
        if not dialogs.ask_master_password(
                app, f"Leave “{name}”",
                "You stop being a member of this vault, and its copy on this "
                "PC is removed. The vault stays for the others; an owner can "
                "add you again. Enter your master password to confirm.",
                action="Leave vault"):
            return
    elif not dialogs.ask_master_password(
            app, f"Delete “{name}”",
            f"This deletes the vault and everything in it "
            f"({stored} entr{'y' if stored == 1 else 'ies'}, archive included) "
            f"{where}" + (", for every member" if on_server and
                          account.is_shared(vault_id) else "") +
            ". It cannot be undone here. Enter your master password "
            "to confirm.", action="Delete vault"):
        return
    if getattr(app, "_syncing", False):
        return app.toast("Wait for the sync to finish, then delete the vault",
                         "warn")

    def done(_):
        if app.account is not account:
            return                       # locked meanwhile
        changed(f"You left “{name}”" if leaving else f"Vault “{name}” deleted",
                "warn")

    def failed(error):
        if app.account is account:
            app.toast(f"The vault was not {'left' if leaving else 'deleted'}: "
                      f"{error}", "error")

    app.toast("Leaving…" if leaving else "Deleting…")
    _in_background(app, lambda: account_sync.delete_vault(account, vault_id),
                   done, on_error=failed)
