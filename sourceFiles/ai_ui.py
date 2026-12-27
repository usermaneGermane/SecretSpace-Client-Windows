"""
AI agents: the window that asks, and the one in Settings (ai_access).

Questions come in on worker threads; widgets are touched only on the main
one. Nothing is ever allowed without a click in the window, not even twice
the same.
"""

import json
import math
import os
import re
import shlex
import subprocess
import sys
import threading

import customtkinter as ctk

import ai_access
import icons
import vault
from history_ui import local_time
from theme import (T, SP, R, F, MONO, TEXT, MUTED, BORDER, GREEN, INPUT_BG,
                   CARD, WARN, WARN_BG, WARN_LINE, tile_colors)
from widgets import (danger_button, dialog_shell, ghost_button, note,
                     section, setting_row)

#: What the user allowed of a list (list_window); anything else is a no.
NAMES, EVERYTHING = "names", "everything"

#: Allow cannot be pressed at once: a click meant for something else, as the
#: window appears, must not count.
WAIT_MS = 1500

#: Characters that count as printable but show as nothing, or as a space:
#: Unicode's Default_Ignorable_Code_Point (the ones isprintable() lets
#: through), the fillers and the blank Braille pattern.
_BLANK = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164"
    "\ufe00-\ufe0f\uffa0\ufffc\U0001d159\U000e0000-\U000e0fff]")
#: More spaces than this in a row are counted instead: they could push what
#: follows out of sight.
SPACES = 8


def _marked(match) -> str:
    return "".join(f"\\u{ord(c):04x}" if ord(c) < 0x10000
                   else f"\\U{ord(c):08x}" for c in match[0])


def printable(text) -> str:
    """Nothing in what an AI sends may hide what will run."""
    text = "".join(c if c.isprintable() and not _BLANK.match(c)
                   else _marked([c]) for c in str(text))
    return re.sub(" {%d,}" % (SPACES + 1),
                  lambda m: f"[{len(m[0])} spaces]", text)


def shown_command(command) -> str:
    """Each argument on its own line: how they are split cannot be faked."""
    return "\n".join(("    " if i else "") + printable(c)
                     for i, c in enumerate(command))


class Guard:
    """Answers AI agents while an account is open."""

    def __init__(self, app):
        self.app = app
        self.account = app.account
        self._door = None
        self._closed = False
        self._one = threading.Lock()         # one window at a time
        self._pending = None

    def refresh(self):
        """Open or close the door as the marks say."""
        wanted = bool(not self._closed and
                      ai_access.allowed_vaults(self.account))
        if wanted and self._door is None:
            try:
                self._door = ai_access.Door(self.account.username, self._answer)
            except OSError as e:
                self.app.toast(f"AI agents cannot connect: {e}", "error")
        elif not wanted and self._door is not None:
            self._door.close()
            self._door = None

    def close(self):
        """The account is locked: no more answers, and no window left."""
        self._closed = True
        self.refresh()
        if self._pending is not None:
            self._pending(None)

    # -- on a worker thread ----------------------------------------------------
    def _on_main(self, work, seconds):
        """Run ``work(done)`` on the main thread; what it gave ``done``."""
        result, ready = [], threading.Event()

        def done(value):
            if not result:
                result.append(value)
                ready.set()

        try:
            self.app.root.after(0, lambda: work(done))
        except RuntimeError:
            raise ai_access.Refused("SecretSpace is closing.") from None
        if not ready.wait(seconds):
            raise ai_access.Refused("SecretSpace did not answer.")
        if isinstance(result[0], ai_access.Refused):
            raise result[0]
        return result[0]

    def _answer(self, request):
        if request.get("ask") == "list":
            wanted, work = ai_access.check_list(request), self._list
        elif request.get("ask") == "use":
            wanted, work = ai_access.check_request(request), self._use
        else:
            raise ai_access.Refused("The question was not understood.")
        if not self._one.acquire(blocking=False):
            raise ai_access.Refused("SecretSpace is asking the user about "
                                    "another request. Try again after it.")
        try:
            return self._on_main(lambda done: work(wanted, done),
                                 ai_access.DECIDE_SECONDS + 5)
        finally:
            self._one.release()

    # -- on the main thread ------------------------------------------------------
    def _safely(self, done, work):
        """Whatever goes wrong is a no, not a program left waiting."""
        try:
            if self._closed or self.app.account is not self.account:
                raise ai_access.Refused("SecretSpace was locked.")
            return work()
        except ai_access.Refused as e:
            done(e)
        except Exception:
            done(ai_access.Refused("Something went wrong in SecretSpace."))

    def _log(self, client, what, result):
        try:
            ai_access.add_to_log(self.account, client, what, result)
        except Exception:
            self.app.toast("The AI log could not be written", "error")

    def _list(self, wanted, done):
        def go():
            # What would be sent, with and without "Names only": the window
            # counts it, and nothing that came later is added.
            shown = {names: {e["id"] for e in ai_access.describe(
                self.account, self.app.vaults, names, wanted["search"])}
                for names in (False, True)}

            def decided(answer):
                if self._pending is None:
                    return
                self._pending = None

                def finish():
                    names = answer == NAMES
                    if not names and answer != EVERYTHING:
                        self._log(wanted["client"], "list the entries",
                                  "refused")
                        raise ai_access.Refused("The user did not allow it.")
                    if names != ai_access.names_only(self.account):
                        self._remember(names)
                    entries = [e for e in ai_access.describe(
                        self.account, self.app.vaults, names,
                        wanted["search"]) if e["id"] in shown[names]]
                    self._log(wanted["client"], f"listed {len(entries)} "
                              f"entr{'y' if len(entries) == 1 else 'ies'}: "
                              + ("names only" if names else
                                 "names, usernames, addresses"), "allowed")
                    done({"entries": entries})
                self._safely(done, finish)

            self._pending = list_window(
                self.app, wanted, {n: len(ids) for n, ids in shown.items()},
                ai_access.names_only(self.account), decided)
        self._safely(done, go)

    def _remember(self, names):
        try:
            ai_access.set_names_only(self.account, names)
        except (OSError, ValueError):
            self.app.toast("“Names only” could not be saved", "error")

    def _use(self, wanted, done):
        def go():
            found = ai_access.find_entries(self.account, self.app.vaults,
                                           wanted["env"])
            what = "run: " + " ".join(wanted["command"])[:300] + \
                "  (" + wanted["program"] + ")  with " + \
                ", ".join(f"{wanted['env'][n]['field']} of "
                          f"“{found[n][1]['site']}”" for n in found)

            def decided(yes):
                if self._pending is None:
                    return
                self._pending = None

                def finish():
                    if not yes:
                        self._log(wanted["client"], what, "refused")
                        raise ai_access.Refused("The user did not allow it.")
                    # As they are now: a sync may have changed or removed them
                    # while the window was open.
                    values = ai_access.values_of(ai_access.find_entries(
                        self.account, self.app.vaults, wanted["env"]),
                        wanted["env"])
                    self._log(wanted["client"], what, "allowed")
                    done({"values": values,
                          "names_only": ai_access.names_only(self.account)})
                self._safely(done, finish)

            self._pending = request_window(self.app, wanted, found, decided)
        self._safely(done, go)


# -- the window that asks (5.3.1: the owner's "minimal, details folded") ------
#: What each field is called in the window (ai_access.FIELDS).
FIELD_WORDS = {"password": "password", "username": "username",
               "url": "address", "notes": "notes", "otp": "2FA code"}
#: A request for several entries names this many under its heading; the
#: rest are counted ("and 2 more") and named in the details.
NAMED_ENTRIES = 3
#: Lines of the command shown at once; a longer one scrolls in its box.
COMMAND_LINES = 5
#: Over the command when its end is out of sight. Allow waits for it.
UNSEEN = ("The command is longer than this box. Scroll to its end, or open "
          "the details, before you can allow it.")
#: How often the window looks whether the end is in sight.
LOOK_MS = 150
#: Under the buttons' row of the window, over them.
ONCE = "Allow once: this run only, nothing is remembered."
DETAILS_HINT = "its reason, folder, each part"


def one_line(command, windows=None) -> str:
    """
    The command on one line, quoted the way this system's shell reads it:
    list2cmdline on Windows, shlex.join elsewhere. One helper, so the
    module is the same in both apps. Nothing in it may hide a part
    (printable); the details show each part on its own line.
    """
    if windows is None:
        windows = os.name == "nt"
    line = subprocess.list2cmdline(command) if windows else shlex.join(command)
    return printable(line)


def field_word(field) -> str:
    """'password', 'address', '2FA code': a field as the window calls it."""
    return FIELD_WORDS.get(field, printable(field))


def in_words(words) -> str:
    """'a', 'a and b', 'a, b and c'."""
    words = list(words)
    if len(words) < 2:
        return "".join(words)
    return ", ".join(words[:-1]) + " and " + words[-1]


def by_entry(wanted, found) -> list:
    """
    The entries a request uses, in the order it names them: (vault id,
    entry, fields), each field once, in ai_access.FIELDS's order.
    """
    groups = {}
    for name, (vault_id, entry) in found.items():
        key = (vault_id, entry.get("id") or id(entry))
        groups.setdefault(key, (vault_id, entry, set()))[2].add(
            wanted["env"][name]["field"])
    order = list(ai_access.FIELDS)
    return [(vault_id, entry, sorted(fields, key=lambda f: (
        order.index(f) if f in order else len(order), f)))
        for vault_id, entry, fields in groups.values()]


def _fields_in_words(fields) -> str:
    return in_words(field_word(f) for f in fields)


def heading(wanted, found) -> list:
    """
    The line over the command, as (text, bold) parts: the client's name
    (as the agent gives it) in bold, then what it wants.
    """
    groups = by_entry(wanted, found)
    if len(groups) == 1:
        words = _fields_in_words(groups[0][2])
        what = ("these " if words == "notes" else "this ") + words
    else:
        what = f"secrets of {len(groups)} entries"
    return [(printable(wanted["client"]), True),
            (f" asks to run one command with {what}:", False)]


def warning(wanted, found) -> str:
    """The amber box: refuse unless asked for, and why."""
    groups = by_entry(wanted, found)
    if len(groups) == 1:
        fields = groups[0][2]
        what = "the " + _fields_in_words(fields)
        it = "it" if len(fields) == 1 and fields != ["notes"] else "them"
    else:
        what, it = "these secrets", "them"
    return (f"Refuse unless you asked for this. The command gets {what} and "
            f"can do anything with {it}; {printable(wanted['client'])} sees "
            "only the output.")


def entry_line(entry, fields, vault_name) -> list:
    """Under the entry's name: 'password · admin · vault **Work**'."""
    bits = [_fields_in_words(fields)]
    if entry.get("username"):
        bits.append(printable(entry["username"]))
    return [(" · ".join(bits) + " · vault ", False),
            (printable(vault_name), True)]


def gets(wanted, found, vault_name) -> list:
    """The details' list: each variable, what it gets, from where."""
    lines = []
    for name, (vault_id, entry) in found.items():
        lines.append(
            f"{field_word(wanted['env'][name]['field'])} of "
            f"“{printable(entry.get('site', ''))}”"
            + (f" ({printable(entry['username'])})"
               if entry.get("username") else "")
            + f"  —  vault “{printable(vault_name(vault_id))}”, "
            f"as {printable(name)}")
    return lines


def plain(parts) -> str:
    """(text, bold) parts as the text they read."""
    return "".join(text for text, _ in parts)


def _lines(font, texts, width) -> int:
    """About how many lines ``texts`` (one per line) take, wrapped at
    ``width`` (points: a CTkFont measures in them)."""
    return sum(max(1, math.ceil(font.measure(t) * 1.05 / max(width, 1)))
               for t in texts)


def _rich(parent, parts, width, size, color=MUTED, pady=(0, 0)):
    """
    A centred line of (text, bold) parts, the bold ones in TEXT. On one
    line when it fits; else each part wraps on lines of its own, so nothing
    runs off the side.
    """
    fonts = [F(size, "bold") if bold else F(size) for _, bold in parts]
    holder = ctk.CTkFrame(parent, fg_color="transparent")
    holder.pack(pady=pady)
    one = sum(f.measure(t) for f, (t, _) in zip(fonts, parts)) <= width
    for font, (text, bold) in zip(fonts, parts):
        ctk.CTkLabel(holder, text=text if one else text.strip(), font=font,
                     text_color=TEXT if bold else color, height=0,
                     wraplength=width, justify="center").pack(
            side="left" if one else "top")
    return holder


def _box(parent, text, font, lines, **more):
    """Read-only monospace text in a box, ``lines`` high; more scrolls."""
    box = ctk.CTkTextbox(
        parent, corner_radius=R.button, fg_color=INPUT_BG, border_color=BORDER,
        border_width=1, border_spacing=SP.xs, font=font, text_color=TEXT,
        height=lines * font.metrics("linespace") + 2 * R.button + SP.s, **more)
    box.insert("1.0", text)
    box.configure(state="disabled")
    return box


def request_window(app, wanted, found, decided):
    """
    Ask the user about one command. ``decided(True/False)`` is called once;
    closing the window, or no answer in time, is a no. Returns a function
    that ends it.

    The entry (or the entries), the command on one line, a warning, and
    the rest folded under Show details (5.3.1). Nothing is remembered.
    """
    top = app._modal("An AI agent asks", 600, 640)
    top.configure(fg_color=CARD)
    width = getattr(top, "pm_width", 600) - 2 * SP.dialog - SP.xs
    groups = by_entry(wanted, found)
    # "seen": the command's end; None while nothing says it is out of sight.
    state = {"over": False, "details": None, "seen": None}

    def end(yes):
        if state["over"]:
            return
        state["over"] = True
        if top.winfo_exists():
            top.destroy()
        decided(yes)

    left, hold = _buttons(top, ONCE, lambda: end(False), lambda: end(True))

    # The rest scrolls when it must (the details open, a long list); its
    # scroll bar shows only then.
    body = ctk.CTkScrollableFrame(top, fg_color="transparent", corner_radius=0)
    body.pack(fill="both", expand=True, padx=(SP.dialog, SP.s), pady=(SP.xs, 0))
    bar = (body.cget("scrollbar_button_color"),
           body.cget("scrollbar_button_hover_color"))

    if len(groups) == 1:
        vault_id, entry, fields = groups[0]
        site = printable(entry.get("site", ""))
        tile, ink, _ = tile_colors(entry.get("site", ""))
        ctk.CTkLabel(body, text=site[:1].upper() or "?", width=64, height=64,
                     corner_radius=R.row, fg_color=tile, text_color=ink,
                     font=F(T.glyph_l, "bold")).pack(pady=(SP.xxl, 0))
        ctk.CTkLabel(body, text=site, font=F(T.title, "bold"), text_color=TEXT,
                     wraplength=width, justify="center").pack(pady=(SP.m, 0))
        _rich(body, entry_line(entry, fields, app.vault_name(vault_id)),
              width, T.label, pady=(SP.xs, 0))
        _rich(body, heading(wanted, found), width, T.lead, color=TEXT,
              pady=(SP.xl, 0))
    else:
        _rich(body, heading(wanted, found), width, T.lead, color=TEXT,
              pady=(SP.xxl, SP.xs))
        for vault_id, entry, fields in groups[:NAMED_ENTRIES]:
            _rich(body, [(printable(entry.get("site", "")), True),
                         ("  ·  " + _fields_in_words(fields), False)],
                  width, T.body, pady=(SP.xs, 0))
        if len(groups) > NAMED_ENTRIES:
            ctk.CTkLabel(body, text=f"and {len(groups) - NAMED_ENTRIES} more",
                         font=F(T.label), text_color=MUTED,
                         height=0).pack(pady=(SP.xs, 0))

    # The command as a shell would read it, on one line, wrapped in its box.
    line = one_line(wanted["command"])
    mono = ctk.CTkFont(family=MONO, size=T.body)
    room = width - 2 * (R.button + SP.xs)
    tall = _lines(mono, [line], room)
    command = _box(body, line, mono, min(COMMAND_LINES, tall), wrap="char")
    command.pack(fill="x", pady=(SP.m, 0))
    # The file it comes to: "git" says nothing about which git.
    note(body, "Runs " + printable(wanted["program"]), width, color=TEXT,
         size=T.label, pady=(SP.s, 0))

    def look():
        """Is the end of the command in sight, or was it?"""
        if state["seen"] is not False or not top.winfo_exists():
            return
        top_, bottom = command.yview()
        state["seen"] = bottom >= 1.0
        hold(not state["seen"])
        if state["seen"] and top_ <= 0:         # it all fits after all
            state["warning"].destroy()
            fit()

    def unseen():
        """Part of it is below the edge: say so, and no Allow until it was
        looked at. ``tall`` is an estimate, so the box itself is asked too."""
        state["seen"] = False
        hold(True)
        state["warning"] = _amber(body, UNSEEN, width, before=command)
        body.after_idle(fit)

    def watch():
        if not top.winfo_exists():
            return
        if command.winfo_viewable():
            if state["seen"] is None and command.yview()[1] < 1.0:
                unseen()
            look()
        top.after(LOOK_MS, watch)

    _amber(body, warning(wanted, found), width)

    # Show details: folded at first.
    row = ctk.CTkFrame(body, fg_color="transparent", border_color=BORDER,
                       border_width=1, corner_radius=R.button, height=40,
                       cursor="hand2")
    row.pack(fill="x", pady=(SP.m, SP.xs))
    row.pack_propagate(False)
    chevron = ctk.CTkLabel(row, text="", width=14, height=14, cursor="hand2",
                           image=icons.icon("chevron-right", 14))
    chevron.pack(side="left", padx=(SP.m + SP.hair, SP.s))
    title = ctk.CTkLabel(row, text="Show details", font=F(T.label, "bold"),
                         text_color=TEXT, height=0, cursor="hand2")
    title.pack(side="left")
    hint = ctk.CTkLabel(row, text=DETAILS_HINT, font=F(T.label),
                        text_color=MUTED, height=0, cursor="hand2")
    hint.pack(side="right", padx=(SP.s, SP.m + SP.hair))

    def details():
        """Its reason, folder, each part, and what each variable gets."""
        box = ctk.CTkFrame(body, fg_color="transparent")

        def caption(text, first=False):
            note(box, text, width, pady=(SP.xs if first else SP.m, SP.xs))
        caption("Its reason, in its own words (not checked)", first=True)
        note(box, printable(wanted["reason"]) if wanted["reason"]
             else "It gave none.", width,
             color=TEXT if wanted["reason"] else MUTED, size=T.label)
        caption("Folder")
        note(box, printable(wanted["cwd"] or "(its own folder)"), width,
             color=TEXT, size=T.label)
        parts = len(wanted["command"])
        caption(f"Command, {parts} part{'' if parts == 1 else 's'}")
        small = ctk.CTkFont(family=MONO, size=T.small)
        shown = shown_command(wanted["command"])
        # Whole: the window scrolls, not this box, so nothing is below its
        # edge unnoticed.
        _box(box, shown, small, _lines(small, shown.split("\n"), room),
             wrap="char").pack(fill="x")
        caption("It gets")
        for text in gets(wanted, found, app.vault_name):
            note(box, text, width, color=TEXT, size=T.label,
                 pady=(0, SP.xs))
        return box

    def fit(see=None):
        """The scroll bar only when the middle does not fit; ``see``: a
        widget to scroll to the top."""
        try:
            top.update_idletasks()
            canvas = body._parent_canvas
            fits = body.winfo_reqheight() <= canvas.winfo_height()
            colours = (CARD, CARD) if fits else bar
            body.configure(scrollbar_button_color=colours[0],
                           scrollbar_button_hover_color=colours[1])
            if see is not None and not fits:
                canvas.yview_moveto(see.winfo_y() / max(1, body.winfo_reqheight()))
        except Exception:
            pass

    def toggle(_=None):
        if state["details"] is None:
            state["details"] = details()
            state["seen"] = True            # every part is in them
            hold(False)
        if state["details"].winfo_manager():
            state["details"].pack_forget()
            chevron.configure(image=icons.icon("chevron-right", 14))
            title.configure(text="Show details")
            fit()
        else:
            state["details"].pack(fill="x", after=row)
            chevron.configure(image=icons.icon("chevron-down", 14))
            title.configure(text="Hide details")
            fit(see=row)

    for w in (row, chevron, title, hint):
        w.bind("<Button-1>", toggle)
    top.toggle_details = toggle
    top.command_box = command
    if tall > COMMAND_LINES:
        unseen()
    watch()
    body._parent_canvas.bind("<Configure>", lambda e: fit(), add="+")
    fit()

    _wait(app, top, left, lambda: end(False))
    return end


def _buttons(top, once, refuse, allow_it):
    """
    The row under both windows. Packed first: a long request squeezes the
    middle, never them. Refuse is the easy one; Allow has no key and waits a
    moment. Returns the label the seconds left go in, and ``hold(on)``,
    which keeps Allow from being pressed for another reason.
    """
    foot = ctk.CTkFrame(top, fg_color="transparent")
    foot.pack(side="bottom", fill="x", padx=SP.dialog, pady=(SP.m, SP.l))
    ctk.CTkLabel(foot, text=once, font=F(T.small), text_color=MUTED,
                 height=0).pack(pady=(0, SP.m))
    buttons = ctk.CTkFrame(foot, fg_color="transparent")
    buttons.pack(fill="x")
    ghost_button(buttons, "Refuse", refuse, width=120).pack(side="left")
    allow = danger_button(buttons, "Allow once", allow_it, width=150)
    allow.pack(side="right")
    allow.configure(state="disabled")
    waits = {"moment": True, "held": False}

    def renew(which, on):
        waits[which] = on
        if allow.winfo_exists():
            allow.configure(state="disabled" if any(waits.values())
                            else "normal")

    top.after(WAIT_MS, lambda: renew("moment", False))
    timer = ctk.CTkFrame(buttons, fg_color="transparent")
    timer.pack(side="right", padx=SP.m)
    ctk.CTkLabel(timer, text="Refused in", font=F(T.small), text_color=MUTED,
                 height=0).pack(side="left")
    left = ctk.CTkLabel(timer, text="", font=F(T.small, "bold"),
                        text_color=TEXT, height=0)
    left.pack(side="left", padx=(SP.xs, 0))
    return left, lambda on: renew("held", on)


def _amber(parent, text, width, **where):
    """The amber box of both windows. Returns it."""
    warn = ctk.CTkFrame(parent, fg_color=WARN_BG, border_color=WARN_LINE,
                        border_width=1, corner_radius=R.button)
    warn.pack(fill="x", pady=(SP.l, 0), **where)
    ctk.CTkLabel(warn, text="", image=icons.icon("warning", 18, WARN),
                 width=18, height=18).pack(side="left", anchor="n",
                                           padx=(SP.m, SP.s), pady=SP.m)
    ctk.CTkLabel(warn, text=text, font=F(T.label), text_color=WARN,
                 wraplength=width - 64, justify="left", anchor="w",
                 height=0).pack(side="left", fill="x", expand=True,
                                padx=(0, SP.m), pady=SP.m)
    return warn


def _wait(app, top, left, refuse):
    """Count down to a no; so is every way of closing the window."""
    def tick(seconds):
        if not top.winfo_exists():
            return
        if seconds <= 0:
            return refuse()
        left.configure(text=f"{seconds} s")
        top.after(1000, lambda: tick(seconds - 1))

    tick(ai_access.DECIDE_SECONDS)
    top.protocol("WM_DELETE_WINDOW", refuse)
    top.bind("<Escape>", lambda e: refuse())
    # However it is destroyed (with the main window, by a lock): a no.
    top.bind("<Destroy>", lambda e: e.widget is top and refuse())
    # Seen also when the app is behind the AI tool's window.
    try:
        app.root.deiconify()
        top.lift()
        top.attributes("-topmost", True)
        top.bell()
    except Exception:
        pass


# -- the window that asks about a list (5.3.7, SEC-53) ------------------------
LIST_ONCE = "Allow once: this list only. Your choice of “Names only” is kept."
NAMES_ONLY = "Names only"
NAMES_ONLY_HINT = "Leave out the usernames and web addresses."


def count_of(n) -> str:
    """'1 entry', '57 entries'."""
    return f"{n} entr{'y' if n == 1 else 'ies'}"


def list_heading(wanted) -> list:
    """(text, bold) parts, as :func:`heading`."""
    what = " asks for the list of your entries"
    if wanted["search"]:
        what += f" with “{printable(wanted['search'])}” in them"
    return [(printable(wanted["client"]), True), (what + ".", False)]


def list_sent(count, names) -> str:
    """Exactly what goes to the AI, of how many entries: describe()'s keys
    in words."""
    if not count:
        return ("Nothing is sent but that no entry fits." if not names else
                "Nothing is sent but that no entry's name fits.")
    fields = ("name" if names else "name, username, web address") + \
        ", the vault it is in, an id, and which fields are filled in"
    return f"Sent for {count_of(count)}: {fields}."


def list_kept(names) -> str:
    """What does not go."""
    return ("Not sent: usernames, web addresses, passwords, notes and 2FA "
            "secrets." if names else
            "Not sent: passwords, notes and 2FA secrets.")


LIST_WARNING = ("Refuse unless you asked for this. What is sent usually goes "
                "to the company that runs the AI.")


def list_window(app, wanted, counts, names, decided):
    """
    Ask the user about one list. ``counts``: {names only?: how many entries
    would be sent}; ``names``: is "Names only" ticked at first (the setting).
    ``decided`` is called once: NAMES, EVERYTHING, or None for a no (closing
    the window, no answer in time). Returns a function that ends it with one
    of them.
    """
    top = app._modal("An AI agent asks", 600, 480)
    top.configure(fg_color=CARD)
    width = getattr(top, "pm_width", 600) - 2 * SP.dialog - SP.xs
    state = {"over": False}

    def end(answer):
        if state["over"]:
            return
        state["over"] = True
        if top.winfo_exists():
            top.destroy()
        decided(answer)

    left, _ = _buttons(top, LIST_ONCE, lambda: end(None),
                       lambda: end(NAMES if box.get() else EVERYTHING))
    body = ctk.CTkFrame(top, fg_color="transparent")
    body.pack(fill="both", expand=True, padx=SP.dialog, pady=(SP.xs, 0))
    _rich(body, list_heading(wanted), width, T.lead, color=TEXT,
          pady=(SP.xxl, 0))
    sent = ctk.CTkLabel(body, text="", font=F(T.body, "bold"), text_color=TEXT,
                        wraplength=width, justify="center", height=0)
    sent.pack(pady=(SP.l, 0))
    kept = ctk.CTkLabel(body, text="", font=F(T.label), text_color=MUTED,
                        wraplength=width, justify="center", height=0)
    kept.pack(pady=(SP.s, 0))

    def say():
        on = bool(box.get())
        sent.configure(text=list_sent(counts[on], on))
        kept.configure(text=list_kept(on))

    box = ctk.CTkCheckBox(body, text=NAMES_ONLY, font=F(T.body, "bold"),
                          text_color=TEXT, fg_color=GREEN, command=say)
    if names:
        box.select()
    box.pack(pady=(SP.xl, 0))
    ctk.CTkLabel(body, text=NAMES_ONLY_HINT, font=F(T.label),
                 text_color=MUTED, height=0).pack(pady=(SP.xs, 0))
    say()
    _amber(body, LIST_WARNING, width)
    _wait(app, top, left, lambda: end(None))
    return end


def client_config(account) -> str:
    """What an AI tool's MCP settings need, with the program's full path:
    the tool may not have it on its PATH."""
    if vault.is_installed() and os.name == "nt":
        command = [os.path.join(vault.get_app_dir(), "cli",
                                "secretspace-cli.exe")]
    elif vault.is_installed():
        command = ["/usr/bin/secretspace-cli"]
    else:
        command = [sys.executable, os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "cli.py")]
    return json.dumps({"mcpServers": {"secretspace": {
        "command": command[0],
        "args": command[1:] + ["mcp", "--account", account.username]}}},
        indent=2)


def settings_dialog(app):
    """Settings -> AI agents (MCP): on or off, which vaults, how to connect,
    and what was asked."""
    import dialogs                       # late: it imports this module's users
    account = app.account
    top = app._modal("AI agents (MCP)", 600, 660)
    shell = dialog_shell(
        top, "AI agents (MCP)",
        "An AI agent on this device can use logins of the vaults you choose, "
        "without seeing the secrets. You are asked about every list and "
        "every use.",
        scroll=True)
    wrap = shell.body
    hint = shell.text_width - 150

    def confirmed(title, text):
        # Asked only to give more, never to take it back.
        return dialogs.ask_master_password(app, title, text, action="Allow") \
            and app.account is account          # not locked meanwhile

    def change(give, title, text, apply):
        if not give or confirmed(title, text):
            apply()
            app.ai_guard.refresh()
        if app.account is account and top.winfo_exists():
            rebuild()

    def switch(row, on, command):
        box = ctk.CTkSwitch(row, text="", width=46, progress_color=GREEN)
        if on:
            box.select()
        box.configure(command=lambda: command(bool(box.get())))
        box.pack()
        return box

    def rebuild():
        for child in wrap.winfo_children():
            child.destroy()
        enabled = ai_access.is_enabled(account)
        marked = ai_access.marked_vaults(account)
        card = section(wrap, "MCP", first=True)
        switch(setting_row(
            card, "Let AI agents connect",
            "Only while this account is unlocked. Off: agents get nothing.",
            hint, first=True), enabled, lambda on: change(
                on, "Let AI agents connect",
                "Agents reach only the vaults you choose, and every use is "
                "still asked about. Enter your master password to confirm.",
                lambda: ai_access.set_enabled(account, on)))
        if enabled:
            names_row(card)
            vaults_section(marked)
            connect_section()
        log_section()

    def names_row(card):
        switch(setting_row(
            card, NAMES_ONLY,
            "On: a list gives agents the names of your entries, no usernames "
            "and no web addresses, and these are taken out of a command's "
            "output too. You can change it each time an agent asks for the "
            "list.", hint), ai_access.names_only(account),
            lambda on: change(
                not on, "Give usernames and web addresses",
                "A list you allow then gives agents the usernames and web "
                "addresses too. Enter your master password to confirm.",
                lambda: ai_access.set_names_only(account, on)))

    def vaults_section(marked):
        seen = "names" if ai_access.names_only(account) else \
            "names, usernames and web addresses"
        card = section(wrap, "Vaults agents may use")
        for i, vault_id in enumerate(account.vault_ids()):
            name = app.vault_name(vault_id)
            text = f"Allowed: agents can ask for a list of the {seen}." \
                if vault_id in marked else "Not visible to agents."
            if account.is_shared(vault_id):
                text += " Shared: other members' logins are in it too."

            def flip(on, vault_id=vault_id, name=name):
                change(on, f"Let AI agents use “{name}”",
                       f"Agents can ask for a list of the {seen} in it, and "
                       "to use its logins. You are asked each time. Enter "
                       "your master password to confirm.",
                       lambda: ai_access.allow_vault(account, vault_id, on))

            switch(setting_row(card, name, text, hint, first=not i),
                   vault_id in marked, flip)
        note(wrap, "For this device only. A vault of its own for agents is "
             "the safest.", shell.text_width, pady=(SP.s, 0))

    def connect_section():
        card = section(wrap, "Connect an AI tool")
        config = client_config(account)
        box = ctk.CTkTextbox(card, height=170, corner_radius=R.inner,
                             fg_color=INPUT_BG, border_color=BORDER,
                             border_width=1, wrap="none",
                             font=ctk.CTkFont(family=MONO, size=T.small))
        box.insert("1.0", config)
        box.configure(state="disabled")
        box.pack(fill="x", padx=SP.l, pady=(SP.l, 0))
        ghost_button(setting_row(
            card, "MCP configuration",
            "Add this to the MCP settings of your AI tool. There is no "
            "secret in it.", hint, first=True), "Copy",
            lambda: app._copy(config, "Configuration copied"),
            width=100).pack()

    def log_section():
        section_title = section(wrap, "What was asked on this device")
        lines = list(reversed(ai_access.read_log(account)))[:50]
        for line in lines:
            note(section_title, f"{local_time(line.get('at', ''))}   "
                 f"{printable(line.get('client', ''))}   "
                 f"{printable(line.get('result', ''))}\n"
                 f"{printable(line.get('what', ''))}", hint + 110, color=TEXT,
                 pady=(SP.xs, SP.xs))
        if not lines:
            note(section_title, "Nothing yet.", hint, pady=(SP.s, SP.s))

    rebuild()
    ghost_button(shell.buttons, "Close", top.destroy, width=110).pack(side="right")
    top.bind("<Escape>", lambda e: top.destroy())
