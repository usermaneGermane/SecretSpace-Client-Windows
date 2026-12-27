"""
The main window's list of entries, drawn for the rows on screen only (5.1.4)
and on one canvas (5.3.11).

A row used to be a dozen CustomTkinter widgets, each a window of its own.
Windows moves a window by copying its old pixels and draws it properly only
when no input is waiting, so a fast scroll left pieces of rows drawn over
each other (SEC-61; 5.3.9 moved fewer windows, which made it rarer). Now a
row is a few texts and shapes on one canvas. Tk draws a canvas into memory
first and puts the finished picture on screen, so there is nothing to copy
and never half a row.

A few rows -- as many as the list's height holds, and one more -- are made
once and kept: scrolling moves them and shows in each the entry that is now
at its place, changing only what differs. The scrollbar is driven by the
number of entries, so 2000 entries cost what 20 do. The wheel and the
scrollbar lay the list out once per frame (FRAME_MS), however many steps
came in between.

The rows are a dense list, edge to edge, a hairline under each (5.3.0): the
site in bold, the line under it, and on the right when it changed and, with
several vaults showing, the vault's dot and name.
"""

import math
import sys
import time
import tkinter as tk
import tkinter.font as tkfont

import customtkinter as ctk

from theme import BG, F, HAIRLINE, MUTED, R, SELECTED, SP, T, TEXT

#: An entry's row when it is not the selected one: the window's colour.
ROW_BG = BG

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

#: The height of a row's lines (points): the site, and each of the others.
NAME_LINE = 20
LINE = 18
#: The vault's dot, and the space between it and the vault's name.
DOT = 2 * R.dot
DOT_GAP = SP.xs + SP.hair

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
        self.place = None       # (y in the view, width), None while hidden


class _Row:
    """The canvas items of one row, and what they show."""
    __slots__ = ("tag", "back", "name", "line", "stamp", "dots", "where",
                 "rule", "shown", "selected")


class _View(ctk.CTkFrame):
    """The frame around the canvas; it hears of a change of the look (light
    or dark) and of the display's scaling, and passes it on."""
    restyle = None

    def _draw(self, no_color_updates=False):
        super()._draw(no_color_updates)
        if self.restyle is not None:
            self.restyle()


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
        self._style = None              # (scaling, look) the rows are drawn in
        self._fonts = {}
        self._shown_offset = 0          # the offset of the last layout
        self.empty_box = None
        self._bar = None
        self._job = None                # the layout a scroll step waits for
        self._laid_out = 0.0            # when the last layout ended

        # The same parts as a CTkScrollableFrame(fg_color="transparent",
        # corner_radius=0): a frame with the view and the scrollbar in it.
        self.frame = ctk.CTkFrame(parent, width=0, height=0, corner_radius=0,
                                  fg_color="transparent")
        self.frame.grid_columnconfigure(0, weight=1)
        self.frame.grid_rowconfigure(0, weight=1)
        self.view = _View(self.frame, width=200, height=200,
                          corner_radius=0, fg_color="transparent")
        self.view.grid(row=0, column=0, sticky="nsew")
        self.canvas = ctk.CTkCanvas(self.view, bd=0, highlightthickness=0,
                                    takefocus=0, width=1, height=1)
        self.canvas.place(x=0, y=0, relwidth=1, relheight=1)
        self.canvas.bind("<Button-1>", self._on_click)
        self.scrollbar = ctk.CTkScrollbar(self.frame, orientation="vertical",
                                          command=self._on_scrollbar)
        self.scrollbar.grid(row=0, column=1, sticky="nsew", padx=(0, BAR_EDGE))

        tk.Misc.bind(self.view, "<Configure>", lambda e: self._layout(),
                     add="+")
        tk.Misc.bind(self.view, "<Destroy>", lambda e: self._cancel_job(),
                     add="+")
        self._bind_wheel(self.view)
        self._bind_wheel(self.view._canvas)
        self._bind_wheel(self.canvas)
        # The keyboard, while the list has it (a click on a row gives it).
        for seq, move in (("<Up>", -1), ("<Down>", 1),
                          ("<Prior>", "page-up"), ("<Next>", "page-down"),
                          ("<Home>", "home"), ("<End>", "end")):
            tk.Misc.bind(self.view, seq,
                         lambda e, m=move: self.move_selection(m) or "break")
        tk.Misc.bind(self.view, "<KeyPress>", self._on_key, add="+")
        self._restyle()
        self.view.restyle = self._restyle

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
        # same is not touched (_fill).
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
                                        self._on_frame)

    def _on_frame(self):
        """The layout the scroll steps waited for, drawn at once: left to
        Tk it would wait until no more steps come in."""
        self._layout()
        self.canvas.update_idletasks()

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

    def _on_click(self, event):
        """The row under the mouse, as the list is drawn (a scroll step may
        be waiting)."""
        index = (self._shown_offset + event.y) // self._slot_height()
        if 0 <= index < len(self.items):
            self._clicked(self.items[index]["id"])

    def _clicked(self, eid):
        self.view.focus_set()
        if eid != self.selected:
            self.on_select(eid)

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

    def _colour(self, pair):
        return self.view._apply_appearance_mode(pair)

    def _restyle(self):
        """The look or the display's scaling changed: every row is drawn in
        the new one."""
        style = (self.view._get_widget_scaling(), ctk.get_appearance_mode())
        if style == self._style:
            return
        self._style = style
        self._fonts = {
            part: tkfont.Font(self.canvas,
                              font=self.view._apply_font_scaling(font))
            for part, font in (("name", F(T.lead, "bold")),
                               ("line", F(T.label)), ("side", F(T.small)))}
        self.canvas.configure(bg=self._colour(ROW_BG))
        self.canvas.delete("row")
        for slot in self.slots:
            slot.row = slot.place = slot.index = slot.acc = None
        self._layout()

    def _line_height(self, part, points):
        """A line of text: its height by design, or the letters' if they
        need more."""
        return max(self._scaled(points),
                   self._fonts[part].metrics("linespace"))

    def _slot_height(self):
        """A row's height in pixels: its lines, the space around them and
        the hairline. Every row is the same height."""
        name = self._line_height("name", NAME_LINE)
        line = self._line_height("line", LINE)
        return name + line + 2 * self._scaled(SP.s) + self._scaled(1)

    def _slot(self, n):
        while len(self.slots) <= n:
            self.slots.append(_Slot())
        return self.slots[n]

    def _set(self, item, **what):
        """Change what an item shows."""
        self.canvas.itemconfigure(item, **what)

    def _build(self, slot):
        """Make the items of a slot, hidden and empty."""
        row = slot.row = _Row()
        row.tag = f"row{self.slots.index(slot)}"
        tags = ("row", row.tag)
        make = self.canvas.create_text

        def text(font, colour, anchor):
            return make(0, 0, text="", anchor=anchor, tags=tags,
                        font=self._fonts[font], fill=self._colour(colour))
        row.back = self.canvas.create_rectangle(
            0, 0, 0, 0, width=0, tags=tags, fill=self._colour(ROW_BG))
        row.name = text("name", TEXT, "w")
        row.line = text("line", MUTED, "w")
        row.stamp = text("side", MUTED, "e")
        row.where = text("side", MUTED, "e")
        radius = self._scaled(DOT) / 2
        if ctk.DrawEngine.preferred_drawing_method == "font_shapes":
            # A smooth circle, as CustomTkinter draws one.
            row.dots = [self.canvas.create_aa_circle(
                0, 0, round(radius), angle=angle, tags=tags,
                fill=self._colour(MUTED)) for angle in (0, 90)]
        else:
            row.dots = [self.canvas.create_oval(
                0, 0, 0, 0, width=0, tags=tags, fill=self._colour(MUTED))]
        row.rule = self.canvas.create_rectangle(
            0, 0, 0, 0, width=0, tags=tags, fill=self._colour(HAIRLINE))
        row.shown = ("", "", "", "", False, None)
        row.selected = False

    def _fit(self, part, text, room):
        """``text``, or as much of its start as ``room`` pixels hold."""
        measure = self._fonts[part].measure
        if not text or measure(text) <= room:
            return text
        low, high = 0, len(text)
        while low < high:
            half = (low + high + 1) // 2
            if measure(text[:half].rstrip() + "…") <= room:
                low = half
            else:
                high = half - 1
        return text[:low].rstrip() + "…" if low else ""

    def _fill(self, row, shown, width, wide):
        """Show an entry's texts in a row ``width`` pixels wide. ``wide``: the
        width is not the one its texts were cut for."""
        site, subtitle, when, where, show_where, dot = shown
        old = row.shown
        if shown == old and not wide:
            return
        side = self._side_width(shown)
        room = width - side - 2 * self._scaled(SP.l) - self._scaled(SP.s)
        refit = wide or side != self._side_width(old)
        if refit or old[0] != site:
            self._set(row.name, text=self._fit("name", site, room))
        if refit or old[1] != subtitle:
            self._set(row.line, text=self._fit("line", subtitle, room))
        if old[2] != when:
            self._set(row.stamp, text=when)
        if (old[3], old[4]) != (where, show_where):
            self._set(row.where, text=where if show_where else "")
        if old[5] != dot:
            for item in row.dots:
                self._set(item, fill=self._colour(dot or MUTED))
        row.shown = shown

    def _side_width(self, shown):
        """The width of a row's right-hand part: when, and dot and vault."""
        _, _, when, where, show_where, _ = shown
        measure = self._fonts["side"].measure
        vault = (self._scaled(DOT) + self._scaled(DOT_GAP) + measure(where)
                 if show_where else 0)
        return max(measure(when), vault)

    def _put(self, row, y, width):
        """Lay a row's items out with its top at ``y``."""
        coords = self.canvas.coords
        name_h = self._line_height("name", NAME_LINE)
        line_h = self._line_height("line", LINE)
        side_h = self._line_height("side", LINE)
        height, rule = self._slot_height(), self._scaled(1)
        pad, left = self._scaled(SP.s), self._scaled(SP.l)
        right = width - left
        coords(row.back, 0, y, width, y + height)
        coords(row.rule, 0, y + height - rule, width, y + height)
        coords(row.name, left, y + pad + name_h / 2)
        coords(row.line, left, y + pad + name_h + line_h / 2)
        # The right-hand lines are centred on the row.
        top = y + (height - rule - (2 if row.shown[4] else 1) * side_h) / 2
        coords(row.stamp, right - 1, top + side_h / 2)
        middle = top + side_h * 3 / 2
        coords(row.where, right - 1, middle)
        size = self._scaled(DOT)
        x = (right - 2 - self._fonts["side"].measure(row.shown[3])
             - self._scaled(DOT_GAP) - size / 2)
        for item in row.dots:
            if len(row.dots) == 2:
                coords(item, x, middle)
            else:
                coords(item, x - size / 2, middle - size / 2,
                       x + size / 2, middle + size / 2)
            self._show(item, row.shown[4])

    def _show(self, item, shown):
        self.canvas.itemconfigure(item, state="normal" if shown else "hidden")

    def _layout(self):
        """Put a kept row at every place on screen and show in it the
        entry of that place; hide the rest."""
        self._cancel_job()               # this is the layout it waited for
        slot_h = self._slot_height()
        view_h = self._view_height()
        width = max(self.view.winfo_width(), self._scaled(200))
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
        used = set()
        for index in range(first, last):
            slot = self.slots[index % pool]
            used.add(id(slot))
            acc = self.items[index]
            if slot.row is None:
                self._build(slot)
            row = slot.row
            place = (index * slot_h - self.offset, width)
            before = row.shown
            if (slot.acc is not acc or slot.index != index
                    or slot.place is None or slot.place[1] != width):
                slot.index, slot.acc, slot.eid = index, acc, acc["id"]
                site, subtitle, when, where, show_where, dot = _described(
                    self.describe, acc)
                self._fill(row, (site, subtitle, when, where,
                                 bool(where and show_where), dot), width,
                           slot.place is None or slot.place[1] != width)
            self._paint(slot)
            if slot.place != place or row.shown != before:
                if slot.place is None:
                    self._show(row.tag, True)
                if (slot.place is None or slot.place[1] != width
                        or row.shown[3:5] != before[3:5]):
                    self._put(row, place[0], width)
                elif slot.place != place:
                    self.canvas.move(row.tag, 0, place[0] - slot.place[0])
                slot.place = place
        for slot in self.slots:
            if id(slot) not in used and slot.place is not None:
                self._show(slot.row.tag, False)
                slot.place = slot.index = slot.acc = slot.eid = None
        self._shown_offset = self.offset
        self._laid_out = time.perf_counter()

    def _paint(self, slot):
        row = slot.row
        selected = slot.eid == self.selected
        if row is not None and slot.eid is not None and row.selected != selected:
            self._set(row.back,
                      fill=self._colour(SELECTED if selected else ROW_BG))
            row.selected = selected

    def _screen_y(self, eid):
        """Where the row of ``eid`` is on screen, or None if it is not."""
        index = self._index.get(eid)
        if index is None:
            return None
        y = index * self._slot_height() - self.offset
        return y if -self._slot_height() < y < self._view_height() else None

    # For the tests and the benchmark.
    def rows_on_screen(self):
        """(position, entry id, row) of every row shown, top first."""
        return sorted((s.index, s.eid, s.row) for s in self.slots
                      if s.place is not None)
