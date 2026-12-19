"""
Reusable widgets and modal plumbing, free of application state.

Each function takes the widget it should build into, so these can be used from
gui.py and dialogs.py alike without either importing the other.

Every dialog is built the same way since 2.9.0, to match the main window:
:func:`dialog_shell` gives it a header band (title, optional site tile), a
body, and a footer bar for its buttons; :func:`section` groups settings into
cards like the details card's.
"""

import gc
import tkinter as tk
from types import SimpleNamespace

import customtkinter as ctk

from theme import (WARN, SELECTED, T, SP, R, ON_DANGER, TOOLTIP_BG, TOOLTIP_TEXT,
                   tile_colors, strength_color, F, FONT, BG, HEADER_BG, CARD,
                   TEXT, MUTED, GREEN, GREEN_HOVER, DANGER, DANGER_HOVER,
                   INPUT_BG, BORDER, CARD_HOVER, ON_ACCENT, HAIRLINE, CARD_LINE)
from password_generator import estimate_strength


#: How often the main thread collects garbage while the window is open.
GC_EVERY_MS = 2000


def collect_on_main_thread(root, every_ms=GC_EVERY_MS):
    """
    Run Python's cycle collector on the Tk thread only, for as long as
    ``root`` lives.

    Automatic collection runs in whichever thread happens to allocate. When
    that is a worker thread and the garbage holds a Tk font (old CTkFonts are
    garbage after every redraw), the font's ``__del__`` sends ``font delete``
    to Tk from that thread, and that call waits for the main thread. If the
    main thread is itself waiting for the worker -- ``Thread.start()`` waits
    for the new thread to begin, and the new thread collects while beginning
    -- both wait forever: the window shows "Not responding" for good. Seen
    on Sync in 3 of 4 runs of the Lab recovery flow (19 Nov 2026).

    Plain reference counting still frees most objects at once, in any
    thread; only cycles wait for the next collection here. Automatic
    collection is switched back on when ``root`` is destroyed, so a test
    that builds a window does not leave the process without it.
    """
    gc.disable()

    def collect():
        try:
            if root.winfo_exists():
                gc.collect()
                root.after(every_ms, collect)
        except tk.TclError:
            pass                        # the window went away in between

    def restore(event):
        if event.widget is root:
            # Collect what piled up HERE first: switched back on with Tk
            # garbage still waiting, the next automatic collection may run
            # in a worker thread and crash Tcl (seen in the test suite).
            gc.collect()
            gc.enable()

    root.bind("<Destroy>", restore, add="+")
    root.after(every_ms, collect)

#: Side padding inside every dialog.
PAD = SP.dialog

#: Segments in a strength meter -- the details card and the dialogs alike.
STRENGTH_SEGMENTS = 5


class Tooltip:
    """Lightweight hover tooltip that works on any tk/ctk widget."""

    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.tip = None
        widget.bind("<Enter>", self._show, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _show(self, _=None):
        if self.tip or not self.text:
            return
        x = self.widget.winfo_rootx() + self.widget.winfo_width() // 2
        y = self.widget.winfo_rooty() - 30
        self.tip = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)
        tw.wm_geometry(f"+{x}+{y}")
        tw.attributes("-topmost", True)
        lbl = tk.Label(tw, text=self.text, bg=TOOLTIP_BG, fg=TOOLTIP_TEXT,
                       padx=SP.s, pady=SP.xs, font=(FONT, T.tooltip_pt), bd=0)
        lbl.pack()

    def _hide(self, _=None):
        if self.tip:
            self.tip.destroy()
            self.tip = None


# ---------------------------------------------------------------------------
# Buttons
# ---------------------------------------------------------------------------
def ghost_button(parent, text, command, width=120, danger=False):
    return ctk.CTkButton(
        parent, text=text, command=command, width=width, height=40,
        corner_radius=R.button, fg_color="transparent", border_width=1,
        border_color=BORDER, hover_color=CARD_HOVER,
        text_color=DANGER if danger else TEXT, font=F(T.label, "bold"),
    )


def accent_button(parent, text, command, width=140):
    return ctk.CTkButton(
        parent, text=text, command=command, width=width, height=40,
        corner_radius=R.button, fg_color=GREEN, hover_color=GREEN_HOVER,
        text_color=ON_ACCENT, font=F(T.label, "bold"),
    )


def danger_button(parent, text, command, width=130):
    return ctk.CTkButton(
        parent, text=text, command=command, width=width, height=40,
        corner_radius=R.button, fg_color=DANGER, hover_color=DANGER_HOVER,
        text_color=ON_DANGER, font=F(T.label, "bold"),
    )


def even_width(widget, holder):
    """
    Fill ``holder`` (a frame of the widget's height, with nothing else in
    it) with ``widget``, an even number of pixels wide. Smoothed corners are
    drawn for even sizes only; at an odd width a bright button shows a
    one-pixel step down its right edge.

    The widget is placed, not packed: its width must not feed back into
    the layout that decides the holder's.
    """
    def fit(event):
        try:
            # winfo sizes are physical pixels; CTk wants its own points.
            scale = widget._get_widget_scaling()
        except Exception:
            scale = 1
        want = (event.width // 2 * 2) / scale
        if abs(widget.cget("width") - want) > 0.01:
            widget.configure(width=want)
    widget.place(x=0, y=0)
    holder.bind("<Configure>", fit, add="+")


def small_button(parent, text, command, accent=False, danger=False, width=72):
    """The compact button of list rows (archive) -- same as the details card's."""
    return ctk.CTkButton(
        parent, text=text, command=command, width=width, height=34,
        corner_radius=R.button,
        fg_color=GREEN if accent else "transparent",
        hover_color=GREEN_HOVER if accent else CARD_HOVER,
        border_width=0 if accent else 1, border_color=BORDER,
        text_color=ON_ACCENT if accent else (DANGER if danger else TEXT),
        font=F(T.small, "bold"))


# ---------------------------------------------------------------------------
# Form parts
# ---------------------------------------------------------------------------
def field_label(parent, text, optional=False, pack=True):
    """
    A field's name, in bold (5.3.0), with a quiet "(optional)" after it.
    Packed under what came before unless ``pack`` is False (the caller
    places it). Returns the label, or the frame holding both words.
    """
    if not optional:
        lbl = ctk.CTkLabel(parent, text=text, anchor="w", height=20,
                           font=F(T.label, "bold"), text_color=TEXT)
    else:
        lbl = ctk.CTkFrame(parent, fg_color="transparent")
        ctk.CTkLabel(lbl, text=text, anchor="w", height=20,
                     font=F(T.label, "bold"), text_color=TEXT).pack(side="left")
        ctk.CTkLabel(lbl, text="(optional)", anchor="w", height=20,
                     font=F(T.label), text_color=MUTED).pack(
            side="left", padx=(SP.xs, 0))
    if pack:
        lbl.pack(anchor="w", pady=(SP.l, SP.s))
    return lbl


def entry(parent, show=None, placeholder="", height=44, font=None):
    return ctk.CTkEntry(parent, height=height, corner_radius=R.inner,
                        fg_color=CARD, border_width=1, border_color=BORDER,
                        show=show, font=font or F(T.body),
                        placeholder_text=placeholder)


def field(parent, label, show=None, placeholder="", optional=False):
    field_label(parent, label, optional=optional)
    e = entry(parent, show=show, placeholder=placeholder)
    e.pack(fill="x")
    return e


def note(parent, text, width, color=MUTED, size=T.small, pady=(0, 0)):
    """A paragraph that wraps at ``width`` (the space it has, in points)."""
    lbl = ctk.CTkLabel(parent, text=text, font=F(size), text_color=color,
                       wraplength=width, justify="left", anchor="w")
    lbl.pack(anchor="w", fill="x", pady=pady)
    return lbl


def error_label(parent, width):
    lbl = ctk.CTkLabel(parent, text="", font=F(T.small), text_color=DANGER,
                       wraplength=width, justify="left", anchor="w")
    lbl.pack(anchor="w", fill="x", pady=(SP.m, 0))
    return lbl


def check(parent, text, width, checked=False):
    """
    A checkbox whose text wraps. CTkCheckBox draws its text on one line, so a
    long one ran off the side of the dialog; here the text is a label beside
    the box, and clicking it ticks the box all the same.
    """
    row = ctk.CTkFrame(parent, fg_color="transparent")
    row.pack(fill="x", pady=(SP.l, 0))
    box = ctk.CTkCheckBox(row, text="", width=24, checkbox_width=22,
                          checkbox_height=22, fg_color=GREEN,
                          hover_color=GREEN_HOVER, border_color=MUTED)
    box.pack(side="left", anchor="n")
    lbl = ctk.CTkLabel(row, text=text, font=F(T.small), text_color=TEXT,
                       wraplength=width - 34, justify="left", anchor="w",
                       cursor="hand2")
    lbl.pack(side="left", fill="x", padx=(SP.s, 0))
    lbl.bind("<Button-1>", lambda e: box.toggle())
    if checked:
        box.select()
    return box


def strength_widget(parent):
    """
    The 5-segment strength meter of the details card, live.
    Returns (frame, label, update(password)).
    """
    box = ctk.CTkFrame(parent, fg_color="transparent")
    box.pack(fill="x", pady=(SP.m, 0))
    segments = []
    for _ in range(STRENGTH_SEGMENTS):
        seg = ctk.CTkFrame(box, width=10, height=6, corner_radius=R.meter,
                           fg_color=BORDER)
        seg.pack(side="left", fill="x", expand=True, padx=(0, SP.xs))
        segments.append(seg)
    label = ctk.CTkLabel(box, text="", width=64, anchor="e",
                         font=F(T.small, "bold"), text_color=MUTED)
    label.pack(side="left", padx=(SP.s, 0))

    def update(password):
        name, frac = estimate_strength(password)
        color = strength_color(name)
        lit = max(round(frac * STRENGTH_SEGMENTS), 1) if password else 0
        for n, seg in enumerate(segments):
            seg.configure(fg_color=color if n < lit else BORDER)
        label.configure(text=name if password else "", text_color=color)

    update("")
    return box, label, update


# ---------------------------------------------------------------------------
# Dialog layout
# ---------------------------------------------------------------------------
def _rule(parent):
    ctk.CTkFrame(parent, height=1, corner_radius=0,
                 fg_color=BORDER).pack(fill="x")


def avatar(parent, name, size=40):
    """A person's initial on a round pastel tile, the colour fixed by the
    name."""
    bg, ink, _ = tile_colors(name)
    # A frame of a fixed size with the letter placed in it: a label with
    # rounded corners grows sideways and the circle becomes an oval.
    disc = ctk.CTkFrame(parent, width=size, height=size,
                        corner_radius=size // 2, fg_color=bg)
    disc.pack_propagate(False)
    disc.grid_propagate(False)
    ctk.CTkLabel(disc, text=(name[:1].upper() or "?"), fg_color="transparent",
                 text_color=ink, font=F(size * 2 // 5, "bold")).place(
        relx=0.5, rely=0.5, anchor="center")
    return disc


def dialog_shell(top, title, subtitle="", tile=None, danger=False,
                 scroll=False, fit_exact=True, band=None):
    """
    Header band, body and footer bar for a dialog -- the top bar and the
    details card of the main window, in small.

    ``tile``      (letter, tile colour, letter colour): the site tile, as in
                  the list and the details card.
    ``scroll``    the body scrolls (long lists, Settings); the header and the
                  buttons stay put.
    ``fit_exact`` the window takes the height its content needs, so short
                  dialogs lose their empty middle. Scrolling ones keep theirs.
    ``band``      the header's colour, for a dialog about one thing that has
                  a tile (a vault, an entry): the band of its tile colours.

    Returns a namespace: ``body`` (build into it), ``buttons`` (the footer
    row), ``heading`` and ``tile`` (to change them live), ``text_width``
    (what a paragraph in the body can wrap at).
    """
    width = getattr(top, "pm_width", 460)
    top.pm_fit_exact = fit_exact and not scroll

    foot = ctk.CTkFrame(top, fg_color=HEADER_BG, corner_radius=0)
    foot.pack(side="bottom", fill="x")
    _rule(foot)
    buttons = ctk.CTkFrame(foot, fg_color="transparent")
    buttons.pack(fill="x", padx=PAD, pady=SP.l)

    head = ctk.CTkFrame(top, fg_color=band or HEADER_BG, corner_radius=0)
    head.pack(side="top", fill="x")
    inner = ctk.CTkFrame(head, fg_color="transparent")
    inner.pack(fill="x", padx=PAD, pady=(SP.xl, SP.xl))
    text_width = width - 2 * PAD
    tile_label = None
    if tile:
        letter, bg, ink = tile
        tile_label = ctk.CTkLabel(inner, text=letter, width=48, height=48,
                                  corner_radius=R.row, fg_color=bg,
                                  text_color=ink, font=F(T.glyph_m, "bold"))
        tile_label.pack(side="left", padx=(0, SP.l))
        text_width -= 64
    words = ctk.CTkFrame(inner, fg_color="transparent")
    words.pack(side="left", fill="x", expand=True)
    heading = ctk.CTkLabel(words, text=title, font=F(T.heading, "bold"),
                           text_color=DANGER if danger else TEXT, anchor="w",
                           justify="left", wraplength=text_width)
    heading.pack(anchor="w")
    if subtitle:
        ctk.CTkLabel(words, text=subtitle, font=F(T.small),
                     text_color=TEXT if band else MUTED,
                     anchor="w", justify="left",
                     wraplength=text_width).pack(anchor="w", pady=(SP.xs, 0))
    if not band:
        _rule(head)

    if scroll:
        body = ctk.CTkScrollableFrame(top, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=(PAD - SP.s, SP.s), pady=(SP.s, SP.s))
        body_width = width - 2 * PAD - 24
    else:
        body = ctk.CTkFrame(top, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=PAD, pady=(SP.s, SP.xxl))
        body_width = width - 2 * PAD
    return SimpleNamespace(body=body, buttons=buttons, heading=heading,
                           tile=tile_label, text_width=body_width)


def section(parent, title, danger=False, first=False):
    """A titled card, like the details card's sections."""
    ctk.CTkLabel(parent, text=title, font=F(T.small, "bold"),
                 text_color=DANGER if danger else MUTED,
                 anchor="w").pack(anchor="w", pady=(SP.m if first else SP.xxl, SP.s))
    # A card needs no outline on the window colour; a dangerous one keeps
    # its red line.
    card = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=R.card,
                        border_width=1 if danger else 0, border_color=DANGER)
    card.pack(fill="x")
    return card


def setting_row(card, title, hint="", hint_width=240, first=False):
    """
    One row of a section card: what it is on the left (with a hint under
    it), the control on the right. Returns the frame for the control.

    On the Settings page (a card made by :func:`page_card`) the rows are
    the page's: the title bold and larger, the hint at reading size, a
    hairline between rows (5.3.0).
    """
    page = getattr(card, "page_rows", False)
    if not first:
        ctk.CTkFrame(card, height=1, corner_radius=0,
                     fg_color=CARD_LINE if page else BORDER).pack(
            fill="x", padx=SP.hair if page else SP.l)
    row = ctk.CTkFrame(card, fg_color="transparent")
    row.pack(fill="x", padx=SP.xl if page else SP.l, pady=SP.l)
    row.grid_columnconfigure(0, weight=1)
    text = ctk.CTkFrame(row, fg_color="transparent")
    text.grid(row=0, column=0, sticky="w")
    ctk.CTkLabel(text, text=title, font=F(T.lead if page else T.label, "bold"),
                 text_color=TEXT, anchor="w", justify="left",
                 wraplength=hint_width).pack(anchor="w")
    if hint:
        ctk.CTkLabel(text, text=hint, font=F(T.label if page else T.small),
                     text_color=MUTED, wraplength=hint_width, justify="left",
                     anchor="w").pack(anchor="w", pady=(SP.xs if page else SP.hair, 0))
    # 1 x 1 until a control is put in it: an empty CTkFrame is 200 x 200,
    # which squeezed the hint (cutting off a long path) and made the row tall.
    right = ctk.CTkFrame(row, fg_color="transparent", width=1, height=1)
    right.grid(row=0, column=1, sticky="e", padx=(SP.m, 0))
    return right


def page_card(parent):
    """A card of rows on the Settings page: a line around it, a hairline
    between its rows (setting_row)."""
    card = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=R.row,
                        border_width=1, border_color=BORDER)
    card.page_rows = True
    return card


def option_menu(parent, values, command, width=140):
    return ctk.CTkOptionMenu(
        parent, width=width, height=34, corner_radius=R.button, values=values,
        fg_color=INPUT_BG, button_color=BORDER, button_hover_color=CARD_HOVER,
        text_color=TEXT, font=F(T.small), dropdown_fg_color=CARD,
        dropdown_hover_color=CARD_HOVER, dropdown_text_color=TEXT,
        command=command)


# ---------------------------------------------------------------------------
# Modal plumbing
# ---------------------------------------------------------------------------
def fit_modal(root, top):
    """
    Size a modal to its content. The hardcoded sizes are only a starting
    point -- the height needed varies with Windows display scaling and font
    metrics, which used to cut off the bottom button row on scaled displays.

    A dialog that is too short always grows. One built with
    ``dialog_shell(fit_exact=True)`` also shrinks, so a short form does not
    sit in a tall, mostly empty window.
    """
    top.update_idletasks()
    cur_w, cur_h = top.winfo_width(), top.winfo_height()
    need = dialog_height(top.winfo_reqheight(), cur_h,
                         getattr(top, "pm_fit_exact", False),
                         top.winfo_screenheight())
    x = root.winfo_rootx() + (root.winfo_width() - cur_w) // 2
    y = root.winfo_rooty() + (root.winfo_height() - need) // 2
    x, y = on_screen(x, y, cur_w, need, top.winfo_screenwidth(),
                     top.winfo_screenheight())
    # Raw tkinter geometry: winfo_* values are physical pixels, and CTk's
    # geometry() would scale them a second time on high-DPI displays.
    tk.Toplevel.geometry(top, f"{cur_w}x{need}+{x}+{y}")


#: Room kept below a dialog for the taskbar and the window's frame.
SCREEN_MARGIN = 64


def dialog_height(need, current, fit_exact, screen_h):
    """
    The height a dialog gets: what its content needs (a fit_exact one also
    shrinks to it, the others keep their starting height), but never more
    than the screen minus SCREEN_MARGIN. Moving alone could not save a
    dialog taller than the screen: its button bar stayed below the bottom
    edge (the entry form on a 1280x800 screen, 4.5.0). The button bar is
    packed first, so a capped window squeezes the body, never the buttons.
    """
    if need < current and not fit_exact:
        need = current                  # keeps its size, but is still placed
    return max(1, min(need, screen_h - SCREEN_MARGIN))


def on_screen(x, y, width, height, screen_w, screen_h):
    """
    Move a window of this size so it is on the screen: centred over the main
    window, a tall dialog went off the bottom when the main window sat low,
    and its buttons could not be reached.
    """
    x = max(0, min(x, screen_w - width))
    y = max(0, min(y, screen_h - SCREEN_MARGIN - height))
    return x, y


def safe_grab(root, top, icon_path=None):
    try:
        if icon_path:
            top.iconbitmap(icon_path)
    except Exception:
        pass
    try:
        fit_modal(root, top)
    except Exception:
        pass
    try:
        top.grab_set()
        top.focus()
    except Exception:
        pass


def modal(root, title, w, h, icon_path=None):
    top = ctk.CTkToplevel(root, fg_color=BG)
    top.title(title)
    top.resizable(False, False)
    top.pm_width = w
    root.update_idletasks()
    x = root.winfo_rootx() + (root.winfo_width() - w) // 2
    y = root.winfo_rooty() + (root.winfo_height() - h) // 2
    top.geometry(f"{w}x{h}+{max(x, 0)}+{max(y, 0)}")
    top.transient(root)
    # CTkToplevel needs a beat before it can grab / take an icon.
    top.after(120, lambda: safe_grab(root, top, icon_path))
    return top


#: The yes/no box's width, and its buttons' when their words fit in them.
CONFIRM_WIDTH = 440
CONFIRM_CANCEL_WIDTH, CONFIRM_OK_WIDTH = 120, 130


def button_width(text, least):
    """A footer button wide enough for ``text`` (bold label font, with room
    for its rounded ends), never narrower than ``least``."""
    return max(least, F(T.label, "bold").measure(text) + 2 * SP.xl)


def confirm(root, title, message, danger=True, icon_path=None,
            ok_text=None, cancel_text=None):
    """
    The yes/no box: Cancel at the left, Delete (``danger``) or Confirm at
    the right. ``ok_text`` / ``cancel_text`` name the buttons instead (e.g.
    "Open the download page" / "Later", SEC-43); a longer name widens its
    button, never the box.
    """
    top = modal(root, title, CONFIRM_WIDTH, 240, icon_path)
    result = {"ok": False}
    shell = dialog_shell(top, title)
    note(shell.body, message, shell.text_width, color=TEXT, size=T.label,
         pady=(SP.l, 0))

    def ok():
        result["ok"] = True
        top.destroy()

    cancel_text = cancel_text or "Cancel"
    ghost_button(shell.buttons, cancel_text, top.destroy,
                 width=button_width(cancel_text, CONFIRM_CANCEL_WIDTH)
                 ).pack(side="left")
    if danger:
        ok_text = ok_text or "Delete"
        ok_button = danger_button(shell.buttons, ok_text, ok,
                                  width=button_width(ok_text, 130))
    else:
        ok_text = ok_text or "Confirm"
        ok_button = accent_button(shell.buttons, ok_text, ok,
                                  width=button_width(ok_text,
                                                     CONFIRM_OK_WIDTH))
    ok_button.pack(side="right")
    top.pm_buttons = (cancel_text, ok_text)        # for the smoke test
    top.bind("<Return>", lambda e: ok())
    top.bind("<Escape>", lambda e: top.destroy())
    root.wait_window(top)
    return result["ok"]


# ---------------------------------------------------------------------------
# A toast and a list row: the main window's, here so the Lab gallery shows
# the real ones
# ---------------------------------------------------------------------------
#: A toast's height (a main button's), and its gap above the bottom edge.
TOAST_HEIGHT = 40
TOAST_GAP = SP.xl
TOAST_COLOURS = {"info": GREEN, "error": DANGER, "warn": WARN}


def toast_pill(parent, message, kind="info", on_card=False, room=0):
    """
    The pill of a toast: green (info), amber (warn) or red (error). Its
    corners are drawn on the card's colour when it sits on one, else on the
    window's. Placing it and taking it away is the caller's. A message wider
    than ``room`` (pixels, when given) wraps instead of being cut off.
    """
    pill = ctk.CTkLabel(
        parent, text=f"   {message}   ", height=TOAST_HEIGHT,
        corner_radius=R.inner, fg_color=TOAST_COLOURS.get(kind, GREEN),
        bg_color=CARD if on_card else BG,
        text_color=ON_DANGER if kind == "error" else ON_ACCENT,
        font=F(T.label, "bold"))
    # Smoothed corners are drawn right at even widths only; the text
    # decides this one, so round it up (see even_width).
    pill.update_idletasks()
    width = pill.winfo_reqwidth()
    if 0 < room < width:
        scale = pill._get_widget_scaling()
        pill.configure(text=message, wraplength=max(60, room / scale - 2 * (SP.xl + R.inner)),
                       padx=SP.l, pady=SP.s)
        pill.update_idletasks()
        width = pill.winfo_reqwidth()
    if width % 2:
        pill.configure(width=(width + 1) / pill._get_widget_scaling())
    return pill


#: An entry's row when it is not the selected one: the window's colour.
#: Rows are a list with a hairline under each, not cards (5.3.0).
ROW_BG = BG


def set_where_shown(row, shown):
    """Show or hide the vault's dot and name on a row of :func:`entry_row`."""
    if shown:
        row.dot.grid(row=1, column=0, sticky="e", padx=(0, SP.xs + SP.hair))
        row.where_label.grid(row=1, column=1, sticky="e")
    else:
        row.dot.grid_remove()
        row.where_label.grid_remove()


def entry_row(parent, site, subtitle, when, where="", selected=False,
              on_click=None, show_where=True, dot=None):
    """
    One entry in the main window's list: the site in bold, the line under
    it, and on the right when it changed (and, with several vaults showing,
    the vault's dot and name). A hairline closes it at the bottom. The
    texts come ready to show; the caller places the row. A click anywhere
    on it calls on_click().

    ``row.where_label`` is the vault's name, shown only with ``where`` and
    ``show_where``; ``row.dot`` its colour (``dot``). The list keeps a few
    rows and shows other entries in them with :func:`fill_entry_row`
    instead of building new ones.
    """
    row = ctk.CTkFrame(parent, corner_radius=0,
                       fg_color=SELECTED if selected else ROW_BG)
    row.grid_columnconfigure(0, weight=1)
    # A row given more height than it asks for keeps its parts centred.
    row.grid_rowconfigure(0, weight=1)
    info = ctk.CTkFrame(row, fg_color="transparent")
    info.grid(row=0, column=0, sticky="ew", padx=(SP.l, SP.s), pady=SP.s)
    row.name = ctk.CTkLabel(info, text=site, anchor="w", height=20,
                            font=F(T.lead, "bold"), text_color=TEXT)
    row.name.pack(anchor="w", fill="x")
    row.line = ctk.CTkLabel(info, text=subtitle, anchor="w", height=18,
                            font=F(T.label), text_color=MUTED)
    row.line.pack(anchor="w", fill="x")
    side = ctk.CTkFrame(row, fg_color="transparent")
    side.grid(row=0, column=1, sticky="e", padx=(SP.s, SP.l))
    row.stamp = ctk.CTkLabel(side, text=when, font=F(T.small), height=18,
                             text_color=MUTED)
    row.stamp.grid(row=0, column=0, columnspan=2, sticky="e")
    row.dot = ctk.CTkFrame(side, width=8, height=8, corner_radius=R.dot,
                           fg_color=dot or MUTED)
    row.where_label = ctk.CTkLabel(side, text=where, font=F(T.small),
                                   text_color=MUTED, height=18)
    show_where = bool(where and show_where)
    set_where_shown(row, show_where)
    row.rule = ctk.CTkFrame(row, height=1, corner_radius=0, fg_color=HAIRLINE)
    row.rule.grid(row=1, column=0, columnspan=2, sticky="ew")
    row.selected = selected
    row.shown = (site, subtitle, when, where, show_where, dot)
    if on_click:
        for w in (row, info, row.name, row.line, side, row.stamp, row.dot,
                  row.where_label, row.rule):
            w.bind("<Button-1>", lambda e=None: on_click())
    return row


def fill_entry_row(row, site, subtitle, when, where="", show_where=True,
                   selected=None, dot=None):
    """
    Show another entry (or a changed one) in a row made by
    :func:`entry_row`. Only what differs from what the row shows now is
    changed: each change redraws a part of the row (a few ms), so a row
    that shows the same thing costs nothing. ``selected`` None leaves the
    row's colour as it is.
    """
    shown = (site, subtitle, when, where, bool(where and show_where), dot)
    old = row.shown
    if old[0] != site:
        row.name.configure(text=site)
    if old[1] != subtitle:
        row.line.configure(text=subtitle)
    if old[2] != when:
        row.stamp.configure(text=when)
    if old[3] != where:
        row.where_label.configure(text=where)
    if old[5] != dot:
        row.dot.configure(fg_color=dot or MUTED)
    if old[4] != shown[4]:
        set_where_shown(row, shown[4])
    row.shown = shown
    if selected is not None and selected != row.selected:
        row.configure(fg_color=SELECTED if selected else ROW_BG)
        row.selected = selected
