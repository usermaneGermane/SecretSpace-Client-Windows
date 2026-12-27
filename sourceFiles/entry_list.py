"""
The main window's list of entries, built for the rows on screen only (5.1.4).

A row of the list is a dozen CustomTkinter widgets and takes 15-30 ms to
build, so building one per entry made a long vault fill in chunk after chunk
(464 entries: 8-17 s). Here a few rows -- as many as the list's height holds,
and one more -- are built once and kept: scrolling moves them and shows in
each the entry that is now at its place (:func:`widgets.fill_entry_row`
changes only what differs). The scrollbar is driven by the number of
entries, so 2000 entries cost what 20 do.

The rows lie on one tall frame, the sheet, and scrolling moves the sheet
alone (SEC-61). Moved one by one, a dozen windows were drawn over each
other during a fast scroll: Windows copies a moved window's old pixels and
draws it properly only when no input is waiting. A window cannot be as tall
as a long list, so the sheet covers a stretch of it that starts at ``_base``
and is laid somewhere else when the scrolling leaves that stretch. For the
same reason the wheel and the scrollbar lay the list out once per frame
(FRAME_MS), however many steps came in between.

The rows behave as the rows of the scrolled frame before: the same scroll
steps for the mouse wheel, the same scrollbar. Since 5.3.0 they are a dense
list, edge to edge, a hairline under each (widgets.entry_row), with no gap
between them.
"""

import math
import sys
import time
import tkinter as tk

import customtkinter as ctk

from theme import SP, SELECTED
from widgets import entry_row, fill_entry_row, set_where_shown, ROW_BG

#: How far one step of the mouse wheel goes, as CTkScrollableFrame scrolls:
#: on Windows the wheel's delta / 6 pixels (20 a notch), elsewhere 30 pixels
#: a click (Button-4 / Button-5).
WINDOWS = sys.platform.startswith("win")
UNIT_PX = 1 if WINDOWS else 30

#: CTkScrollableFrame's gap right of its scrollbar (its border width + 1).
BAR_EDGE = 1

#: Rows kept beyond those the list's height holds (a row cut at the top and
#: one cut at the bottom are both on show).
SPARE_ROWS = 1

#: The space above and below each row, and at its sides (points): none,
#: since the rows are a list (5.3.0).
ROW_GAP = 0
ROW_INSET = 0

#: How far the list scrolls on one stretch of the sheet, in pixels. The sheet
#: is this and the list's height tall: far below the 32767 a window's
#: coordinates can be.
SHEET_RANGE = 8000

#: The least time between two layouts while scrolling: about one frame.
FRAME_MS = 16


def _described(describe, acc):
    """What a row shows, as (site, subtitle, when, where, show_where, dot):
    ``describe`` may leave the dot out."""
    if acc is None:
        return "", "", "", "", False, None
    site, subtitle, when, where, show_where, *rest = describe(acc)
    return site, subtitle, when, where, show_where, (rest[0] if rest else None)


class _Slot:
    """One kept row and the entry it shows now."""
    __slots__ = ("row", "index", "acc", "eid", "place")

    def __init__(self):
        self.row = None
        self.index = None       # the position in the list it shows, or None
        self.acc = None         # the entry dict it was last filled from
        self.eid = None
        self.place = None       # (y on the sheet, height), None while hidden


class _Sheet(ctk.CTkBaseClass):
    """The frame the rows lie on: the colour behind it, in light and dark.
    Not a CTkFrame, which would draw a canvas as tall as the sheet.

    A part of a row that scrolls into view is first filled with its frame's
    own colour. CustomTkinter leaves that one as it was when the look is
    switched or the row's colour changes (a dark box flashed in the light
    list), so :meth:`recolour` sets it."""

    def cget(self, attribute_name):
        if attribute_name == "fg_color":     # asked by the rows on it
            return "transparent"
        return super().cget(attribute_name)

    def _draw(self, no_color_updates=False):
        if not no_color_updates:
            self.recolour(self)

    def recolour(self, widget):
        """Give ``widget`` and all in it the colour they lie on."""
        stack = [widget]
        while stack:
            w = stack.pop()
            if isinstance(w, ctk.CTkBaseClass):
                tk.Frame.configure(
                    w, bg=self._apply_appearance_mode(w._bg_color))
                stack.extend(tk.Misc.winfo_children(w))


class EntryList:
    """
    ``frame`` is what the caller grids. ``describe(acc)`` gives what a row
    shows: (site, subtitle, when, where, show_where, dot), texts ready to
    show and the vault's colour;
    it is called for the entries on screen only. ``on_select(eid)`` is
    called when a row is clicked or the keyboard moves the selection.
    ``on_type(char)`` (optional) gets a letter typed while the list has the
    keyboard (the main window puts it in the search box).
    """

    def __init__(self, parent, describe, on_select, on_type=None):
        self.describe = describe
        self.on_select = on_select
        self.on_type = on_type
        self.items = []
        self._index = {}
        self.selected = None
        self.offset = 0                 # pixels scrolled from the top
        self.slots = []
        self._slot_h = None             # (scaling, row height, gap) measured
        self.empty_box = None
        self._bar = None
        self._base = 0                  # the offset the sheet starts at
        self._sheet_place = None        # (y, height) of the sheet
        self._job = None                # the layout a scroll step waits for
        self._laid_out = 0.0            # when the last layout ended

        # The same parts as a CTkScrollableFrame(fg_color="transparent",
        # corner_radius=0): a frame with the view and the scrollbar in it.
        self.frame = ctk.CTkFrame(parent, width=0, height=0, corner_radius=0,
                                  fg_color="transparent")
        self.frame.grid_columnconfigure(0, weight=1)
        self.frame.grid_rowconfigure(0, weight=1)
        self.view = ctk.CTkFrame(self.frame, width=200, height=200,
                                 corner_radius=0, fg_color="transparent")
        self.view.grid(row=0, column=0, sticky="nsew")
        self._sheet = _Sheet(self.view)
        self.scrollbar = ctk.CTkScrollbar(self.frame, orientation="vertical",
                                          command=self._on_scrollbar)
        self.scrollbar.grid(row=0, column=1, sticky="nsew", padx=(0, BAR_EDGE))

        tk.Misc.bind(self.view, "<Configure>", lambda e: self._layout(),
                     add="+")
        tk.Misc.bind(self.view, "<Destroy>", lambda e: self._cancel_job(),
                     add="+")
        self._bind_wheel(self.view)
        self._bind_wheel(self.view._canvas)
        self._bind_wheel(self._sheet)
        # The keyboard, while the list has it (a click on a row gives it).
        for seq, move in (("<Up>", -1), ("<Down>", 1),
                          ("<Prior>", "page-up"), ("<Next>", "page-down"),
                          ("<Home>", "home"), ("<End>", "end")):
            tk.Misc.bind(self.view, seq,
                         lambda e, m=move: self.move_selection(m) or "break")
        tk.Misc.bind(self.view, "<KeyPress>", self._on_key, add="+")

    # ------------------------------------------------------------------
    # What is listed
    # ------------------------------------------------------------------
    def set_items(self, items, selected=None, top=False):
        """
        List ``items`` (entry dicts, in order) with ``selected`` (an id) as
        the selected one. The scroll position is kept: the selected row
        stays where it was on screen while it is still listed, else the
        list stays where it was. ``top`` starts at the top instead (another
        vault), still showing the selected row. A selection that changed
        here is scrolled into view.
        """
        was_at = self._screen_y(self.selected)
        same = selected == self.selected
        self.items = list(items)
        self._index = {a["id"]: i for i, a in enumerate(self.items)}
        self.selected = selected
        self._show_empty(None)
        # What an entry's row shows may have changed with the entry left in
        # the same dict (an edit), or around it (a vault renamed or shared):
        # every row on screen is filled again -- a row whose texts are the
        # same is not touched (fill_entry_row).
        for slot in self.slots:
            slot.acc = None
        if top:
            self.offset = 0
        elif same and was_at is not None and selected in self._index:
            self.offset = self._index[selected] * self._slot_height() - was_at
        self._layout()
        if (top or not same) and selected in self._index:
            self.see(selected)

    def select(self, eid):
        """Mark ``eid`` as selected: only the rows whose colour changes are
        painted again."""
        self.selected = eid
        for slot in self.slots:
            self._paint(slot)

    def show_empty(self, build):
        """No rows: ``build(parent)`` makes the box shown instead."""
        self.set_items([], None)
        box = build(self.view)
        self._show_empty(box)
        box.place(relx=0.5, y=SP.empty, anchor="n")

    def _show_empty(self, box):
        if self.empty_box is not None:
            self.empty_box.destroy()
        self.empty_box = box

    # ------------------------------------------------------------------
    # Scrolling
    # ------------------------------------------------------------------
    def see(self, eid):
        """Scroll as little as needed to show the row of ``eid`` whole."""
        index = self._index.get(eid)
        if index is None:
            return
        slot_h = self._slot_height()
        view_h = self._view_height()
        top, bottom = index * slot_h, (index + 1) * slot_h
        if top < self.offset:
            self.offset = top
        elif bottom > self.offset + view_h:
            self.offset = bottom - view_h
        self._layout()

    def scroll_to(self, offset):
        self.offset = int(offset)
        self._layout()

    def _scroll_soon(self, offset):
        """A step of the wheel or the scrollbar: laid out in a moment,
        together with the steps that follow within the same frame. The first
        step after a pause waits for nothing but the event loop."""
        self.offset = self._clamped(int(offset))
        if self._job is None:
            since = (time.perf_counter() - self._laid_out) * 1000
            self._job = self.view.after(max(0, math.ceil(FRAME_MS - since)),
                                        self._layout)

    def _cancel_job(self):
        if self._job is not None:
            self.view.after_cancel(self._job)
            self._job = None

    def _clamped(self, offset):
        total = len(self.items) * self._slot_height()
        return max(0, min(offset, total - self._view_height()))

    def _on_scrollbar(self, how, amount, what=None):
        """The scrollbar's command, as a canvas's yview takes it."""
        total = len(self.items) * self._slot_height()
        if how == "moveto":
            self._scroll_soon(float(amount) * total)
        elif how == "scroll":
            step = (self._view_height() if what == "pages" else UNIT_PX)
            self._scroll_soon(self.offset + int(amount) * step)

    def _on_wheel(self, event):
        if WINDOWS or event.num not in (4, 5):
            steps = -int(event.delta / 6)
        else:
            steps = -1 if event.num == 4 else 1
        self._scroll_soon(self.offset + steps * UNIT_PX)

    def _bind_wheel(self, widget):
        if WINDOWS:
            tk.Misc.bind(widget, "<MouseWheel>", self._on_wheel, add="+")
        else:
            tk.Misc.bind(widget, "<Button-4>", self._on_wheel, add="+")
            tk.Misc.bind(widget, "<Button-5>", self._on_wheel, add="+")

    # ------------------------------------------------------------------
    # The keyboard
    # ------------------------------------------------------------------
    def move_selection(self, move):
        """Up/Down (+1/-1), a page, Home or End from the selected row."""
        if not self.items:
            return
        here = self._index.get(self.selected)
        page = max(1, self._view_height() // self._slot_height() - 1)
        last = len(self.items) - 1
        if move == "home":
            to = 0
        elif move == "end":
            to = last
        elif here is None:
            to = 0
        elif move == "page-up":
            to = here - page
        elif move == "page-down":
            to = here + page
        else:
            to = here + move
        to = max(0, min(last, to))
        eid = self.items[to]["id"]
        if eid != self.selected:
            self.on_select(eid)
        self.see(eid)

    def _on_key(self, event):
        if (self.on_type and event.char and event.char.isprintable()
                and not event.state & 0x4):          # not with Control
            self.on_type(event.char)
            return "break"

    def _clicked(self, slot):
        self.view.focus_set()
        if slot.eid is not None and slot.eid != self.selected:
            self.on_select(slot.eid)

    # ------------------------------------------------------------------
    # Laying the rows out
    # ------------------------------------------------------------------
    def _view_height(self):
        h = self.view.winfo_height()
        if h <= 1:                       # not laid out yet, or not shown
            top = self.view.winfo_toplevel()
            h = top.winfo_height()
            if h <= 1:
                h = top.winfo_screenheight()
        return h

    def _scaled(self, value):
        return round(self.view._apply_widget_scaling(value))

    def _slot_height(self):
        """A row's height and the gap above and below it, in pixels. The
        row is measured once (and again when the display's scaling
        changes): every row is the same height."""
        scaling = self.view._get_widget_scaling()
        if self._slot_h is None or self._slot_h[0] != scaling:
            if not self.slots or self.slots[0].row is None:
                self._build(self._slot(0),
                            self.items[0] if self.items else None)
            row = self.slots[0].row
            # Measured with the vault's name shown, the tallest a row is.
            label = row.where_label
            shown = bool(label.winfo_manager())
            if not shown:
                set_where_shown(row, True)
            row.update_idletasks()
            height = row.winfo_reqheight()
            if not shown:
                set_where_shown(row, False)
            self._slot_h = (scaling, height, self._scaled(ROW_GAP))
        _, height, gap = self._slot_h
        return height + 2 * gap

    def _slot(self, n):
        while len(self.slots) <= n:
            self.slots.append(_Slot())
        return self.slots[n]

    def _build(self, slot, acc=None):
        """Make the row of a slot, showing ``acc`` from the start (filling
        an empty row afterwards would draw it twice)."""
        site, subtitle, when, where, show_where, dot = _described(
            self.describe, acc)
        slot.row = entry_row(self._sheet, site, subtitle, when, where,
                             selected=acc is not None
                             and acc["id"] == self.selected,
                             on_click=lambda s=slot: self._clicked(s),
                             show_where=show_where, dot=dot)
        stack = [slot.row]
        while stack:
            w = stack.pop()
            self._bind_wheel(w)
            stack.extend(tk.Misc.winfo_children(w))   # CTkFrame hides its canvas

    def _layout(self):
        """Put a kept row at every place on screen and show in it the
        entry of that place; hide the rest."""
        self._cancel_job()               # this is the layout it waited for
        slot_h = self._slot_height()
        view_h = self._view_height()
        total = len(self.items) * slot_h
        self.offset = self._clamped(self.offset)
        bar = ((0.0, 1.0) if total <= view_h else
               (self.offset / total, (self.offset + view_h) / total))
        if bar != self._bar:             # each set() draws the scrollbar
            self.scrollbar.set(*bar)
            self._bar = bar
        # The most rows ever on screen at once: one cut at the top, one at
        # the bottom.
        count = math.ceil(view_h / slot_h) + SPARE_ROWS
        if count > len(self.slots):
            # Taller than before: more rows, and every place reassigned.
            self._slot(count - 1)
            for slot in self.slots:
                slot.index = None
        pool = len(self.slots)
        first = self.offset // slot_h
        last = min(len(self.items), (self.offset + view_h - 1) // slot_h + 1)
        _, row_h, gap = self._slot_h
        hair = self._scaled(ROW_INSET)
        if not 0 <= self.offset - self._base <= SHEET_RANGE:
            # Off this stretch: another one, with the offset in its middle.
            self._base = (max(0, self.offset - SHEET_RANGE // 2)
                          // slot_h * slot_h)
        used = set()
        for index in range(first, last):
            slot = self.slots[index % pool]
            used.add(id(slot))
            acc = self.items[index]
            if slot.row is None:
                self._build(slot, acc)
            if slot.acc is not acc or slot.index != index:
                slot.index, slot.acc, slot.eid = index, acc, acc["id"]
                was_selected = slot.row.selected
                site, subtitle, when, where, show_where, dot = _described(
                    self.describe, acc)
                fill_entry_row(slot.row, site, subtitle, when, where,
                               show_where, selected=slot.eid == self.selected,
                               dot=dot)
                if slot.row.selected != was_selected:
                    self._sheet.recolour(slot.row)
            else:
                self._paint(slot)
            place = (index * slot_h + gap - self._base, row_h)
            if slot.place != place:
                # Placed by Tk itself: CustomTkinter's place() takes no
                # height and would scale the pixels a second time.
                tk.Place.place_configure(slot.row, x=hair, y=place[0],
                                         relwidth=1, width=-2 * hair,
                                         height=row_h)
                slot.place = place
        for slot in self.slots:
            if id(slot) not in used and slot.place is not None:
                tk.Place.place_forget(slot.row)
                slot.place = slot.index = slot.acc = slot.eid = None
        sheet = (self._base - self.offset, SHEET_RANGE + view_h + slot_h)
        if self._sheet_place != sheet:
            tk.Place.place_configure(self._sheet, x=0, y=sheet[0], relwidth=1,
                                     height=sheet[1])
            self._sheet_place = sheet
        self._laid_out = time.perf_counter()

    def _paint(self, slot):
        row = slot.row
        selected = slot.eid == self.selected
        if row is not None and slot.eid is not None and row.selected != selected:
            row.configure(fg_color=SELECTED if selected else ROW_BG)
            row.selected = selected
            self._sheet.recolour(row)

    def _screen_y(self, eid):
        """Where the row of ``eid`` is on screen, or None if it is not."""
        index = self._index.get(eid)
        if index is None or self._slot_h is None:
            return None
        y = index * self._slot_height() - self.offset
        return y if -self._slot_height() < y < self._view_height() else None

    # For the tests and the benchmark.
    def rows_on_screen(self):
        """(position, entry id, row) of every row shown, top first."""
        return sorted((s.index, s.eid, s.row) for s in self.slots
                      if s.place is not None)
