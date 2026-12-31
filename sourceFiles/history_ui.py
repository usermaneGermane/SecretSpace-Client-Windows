"""
The revision history section of the entry details.

Presentation only: recording, reverting and clearing revisions all live in
vault.py (update_entry, revert_entry, clear_history), and merging them across
PCs in sync.py. Nothing here decides what a revision is.
"""

from datetime import datetime, timezone

import customtkinter as ctk

import vault
from theme import (T, SP, R, F, TEXT, MUTED, GREEN, GREEN_HOVER, DANGER,
                   BORDER, CARD_HOVER, ON_ACCENT, HEADER_BG, MONO)
from widgets import Tooltip

#: How the fields are named to the user.
FIELD_LABELS = {"site": "name", "username": "username",
                "password": "password", "notes": "notes", "totp": "2FA",
                "url": "address"}

#: Seconds a revealed earlier password stays visible, as on the row itself.
REVEAL_SECONDS = 10


def local_time(stamp: str) -> str:
    """A stored UTC timestamp, in this PC's time zone, for display."""
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            moment = datetime.strptime(stamp, fmt).replace(tzinfo=timezone.utc)
            return moment.astimezone().strftime("%d %b %Y, %H:%M")
        except (TypeError, ValueError):
            continue
    return "unknown time"


def short_when(stamp: str, now=None) -> str:
    """
    A stored UTC timestamp, short enough for a list row: the time for today,
    the day and month for this year, else the month and year.
    """
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            moment = datetime.strptime(stamp, fmt).replace(tzinfo=timezone.utc)
            break
        except (TypeError, ValueError):
            continue
    else:
        return ""
    moment = moment.astimezone()
    now = (now or datetime.now(timezone.utc)).astimezone()
    if moment.date() == now.date():
        return moment.strftime("%H:%M")
    if moment.year == now.year:
        return f"{moment.day} {moment.strftime('%b')}"
    return moment.strftime("%b %Y")


def changed_when(stamp: str, now=None) -> str:
    """
    When an entry changed, for the line under its name: "today 07:29",
    "yesterday 18:02", "12 Dec, 07:29", or with the year when it is not
    this one. "" for a stamp that cannot be read.
    """
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            moment = datetime.strptime(stamp, fmt).replace(tzinfo=timezone.utc)
            break
        except (TypeError, ValueError):
            continue
    else:
        return ""
    moment = moment.astimezone()
    now = (now or datetime.now(timezone.utc)).astimezone()
    clock = moment.strftime("%H:%M")
    days = (now.date() - moment.date()).days
    if days == 0:
        return "today " + clock
    if days == 1:
        return "yesterday " + clock
    day = f"{moment.day} {moment.strftime('%b')}"
    if moment.year == now.year:
        return f"{day}, {clock}"
    return f"{day} {moment.year}, {clock}"


#: What a version without a password shows in its password column.
NO_PASSWORD = "no password"


def describe(rev: dict) -> str:
    """What the edit that replaced this version changed, in a few words."""
    changed = rev.get("changed") or []
    if not changed:
        return "earlier version"
    text = ", ".join(FIELD_LABELS.get(f, f) for f in changed) + " changed"
    # The password is shown on the line itself; a changed site or username
    # would otherwise be invisible, so name what it used to be.
    was = []
    if "site" in changed:
        was.append(f"name was {rev.get('site') or '—'}")
    if "username" in changed:
        was.append(f"username was {rev.get('username') or '—'}")
    return text + ("  ·  " + ", ".join(was) if was else "")


def _small_button(parent, text, command, accent=False, danger=False, width=62):
    if accent:
        return ctk.CTkButton(parent, text=text, command=command, width=width,
                             height=30, corner_radius=R.small, fg_color=GREEN,
                             hover_color=GREEN_HOVER, text_color=ON_ACCENT,
                             font=F(T.caption, "bold"))
    return ctk.CTkButton(parent, text=text, command=command, width=width,
                         height=30, corner_radius=R.small, fg_color="transparent",
                         border_width=1, border_color=BORDER,
                         hover_color=CARD_HOVER,
                         text_color=DANGER if danger else TEXT,
                         font=F(T.caption, "bold"))


def panel(app, parent, acc, bare=False):
    """
    Build the history of ``acc`` into ``parent`` and return the frame, for
    the caller to place. Revert and Clear refresh the app, which rebuilds it.
    ``bare``: the versions only, on the colour of the card they go in (the
    details pane's History card has its own heading, 5.3.0).
    """
    panel = ctk.CTkFrame(parent, fg_color="transparent" if bare else HEADER_BG,
                         corner_radius=R.row)
    panel.grid_columnconfigure(1, weight=1)

    history = acc.get("history") or []
    if bare:
        ctk.CTkLabel(panel, text=f"Newest first · the last {vault.HISTORY_LIMIT} "
                                 "are kept", font=F(T.small),
                     text_color=MUTED, anchor="w").grid(
            row=0, column=0, columnspan=6, sticky="w", padx=SP.m,
            pady=(0, SP.xs))
    head = ctk.CTkFrame(panel, fg_color="transparent")
    if not bare:
        head.grid(row=0, column=0, columnspan=6, sticky="ew", padx=SP.m,
                  pady=(SP.m, SP.xs))
    ctk.CTkLabel(head, text="Earlier versions", font=F(T.label, "bold"),
                 text_color=TEXT).pack(side="left")
    ctk.CTkLabel(head, text=f"   newest first · the last {vault.HISTORY_LIMIT} "
                            "are kept", font=F(T.caption),
                 text_color=MUTED).pack(side="left")

    if not history:
        ctk.CTkLabel(panel, text="None yet. Each time you edit this entry, "
                     "the version you replace is kept here.", font=F(T.small),
                     text_color=MUTED, anchor="w").grid(
            row=1, column=0, columnspan=6, sticky="w", padx=SP.m, pady=(0, SP.m))
        return panel

    for i, rev in enumerate(history, start=1):
        _revision_line(app, panel, i, acc, rev)

    if not _writable(app, acc):
        ctk.CTkLabel(panel, text="", height=6).grid(row=len(history) + 1,
                                                    column=0)
        return panel
    clear = _small_button(panel, "Clear history",
                          lambda: _clear(app, acc), danger=True, width=110)
    clear.grid(row=len(history) + 1, column=0, columnspan=6, sticky="e",
               padx=SP.m, pady=(SP.s, SP.m))
    Tooltip(clear, "Forget these versions here and on your other PCs")
    return panel


def _writable(app, acc) -> bool:
    """May the open account change this entry? (Yes for an app without
    accounts' vault roles.)"""
    check = getattr(app, "entry_writable", None)
    return True if check is None else bool(check(acc.get("id")))


def changed_by(app, acc, rev) -> str:
    """“by user1” for a version made in a vault other people are in."""
    who = rev.get("by")
    account = getattr(app, "account", None)
    if not who or account is None:
        return ""
    home = getattr(app, "_entry_vault", {}).get(acc.get("id"))
    return f"by {who}" if account.is_shared(home) else ""


def _revision_line(app, panel, line, acc, rev):
    ctk.CTkLabel(panel, text=local_time(rev.get("replaced_at", "")), width=150,
                 anchor="w", font=F(T.small), text_color=TEXT).grid(
        row=line, column=0, sticky="w", padx=(SP.m, SP.s), pady=SP.xs)
    # Wrapped: the details pane is narrower than the old full-width row.
    who = changed_by(app, acc, rev)
    ctk.CTkLabel(panel, text=describe(rev) + ("\n" + who if who else ""),
                 anchor="w", font=F(T.caption),
                 text_color=MUTED, wraplength=170, justify="left").grid(
        row=line, column=1, sticky="w", pady=SP.xs)

    secret = rev.get("password", "")
    pwd = ctk.CTkLabel(panel, text="•" * 8 if secret else NO_PASSWORD,
                       width=110, anchor="e",
                       font=ctk.CTkFont(family=MONO, size=T.label)
                       if secret else F(T.caption),
                       text_color=MUTED)
    pwd.grid(row=line, column=2, padx=(SP.s, SP.s), pady=SP.xs)

    reveal = {"shown": False, "job": None}

    def toggle():
        if reveal["shown"]:
            pwd.configure(text="•" * 8, text_color=MUTED)
            show.configure(text="Show")
            reveal["shown"] = False
            if reveal["job"]:
                app.root.after_cancel(reveal["job"])
                reveal["job"] = None
        else:
            pwd.configure(text=secret or "—", text_color=TEXT)
            show.configure(text="Hide")
            reveal["shown"] = True
            reveal["job"] = app.root.after(REVEAL_SECONDS * 1000, toggle)

    # A version without a password (SEC-44): nothing to show or copy.
    if secret:
        show = _small_button(panel, "Show", toggle)
        show.grid(row=line, column=3, padx=SP.hair, pady=SP.xs)
        _small_button(panel, "Copy",
                      lambda: app._copy(secret, "Earlier password copied",
                                        sensitive=True)).grid(
            row=line, column=4, padx=SP.hair, pady=SP.xs)
    if not _writable(app, acc):
        return
    revert = _small_button(panel, "Revert", lambda: _revert(app, acc, rev),
                           accent=True)
    revert.grid(row=line, column=5, padx=(SP.hair, SP.m), pady=SP.xs)
    Tooltip(revert, "Make this version current again — the current one is "
                    "kept here, so this can be undone")


def _as_it_is_now(app, acc):
    """The entry in the open vault: a sync may have replaced the one this
    panel was built with, and a change to that one would be lost. None when
    it is gone."""
    vaults = getattr(app, "vaults", None)
    if vaults is None:
        return acc
    return next((found for found in (vault.find_entry(data, acc["id"])
                                     for data in vaults.values())
                 if found is not None), None)


def _gone(app):
    app.refresh_account_list()
    app.toast("This entry is no longer here", "warn")


def _revert(app, acc, rev):
    when = local_time(rev.get("replaced_at", ""))
    if not app._confirm(
            "Revert to an earlier version",
            f"Make the version of “{acc['site']}” replaced on {when} "
            "current again?\n\nThe current version is kept in this entry's "
            "history, so you can switch back.", danger=False):
        return
    acc = _as_it_is_now(app, acc)
    if acc is None:
        return _gone(app)
    if vault.revert_entry(acc, rev["rid"]):
        app._save()
        app.refresh_account_list()
        app.toast("Reverted — the previous version is in its history")


def _clear(app, acc):
    if not app._confirm(
            "Clear history",
            f"Forget every earlier version of “{acc['site']}”?\n\n"
            "This cannot be undone, and your other PCs forget them too on "
            "their next sync. Worth doing if an old password was exposed.",
            ok_text="Clear"):
        return
    acc = _as_it_is_now(app, acc)
    if acc is None:
        return _gone(app)
    vault.clear_history(acc)
    app._save()
    app.refresh_account_list()
    app.toast("History cleared", "warn")
