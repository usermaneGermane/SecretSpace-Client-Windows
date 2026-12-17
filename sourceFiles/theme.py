"""
Palette, fonts and asset lookup.

Everything visual that more than one module needs lives here, so the colours
are defined in exactly one place.

Every colour is a ``(light, dark)`` pair. CustomTkinter widgets take the pair
as it is and follow the appearance mode by themselves; a plain Tk widget or a
Pillow drawing needs one colour, which :func:`pick` chooses.
"""

import os
import sys

import customtkinter as ctk

#: What Settings offers. "system" follows Windows / the desktop.
APPEARANCES = ("system", "light", "dark")

ctk.set_appearance_mode("system")
ctk.set_default_color_theme("green")

# Rounded corners are drawn the way CustomTkinter prefers here: out of
# smoothed font glyphs. Until 3.0.0-alpha.4 polygons were forced instead,
# which are quicker (about 7 ms per account row, measured on CustomTkinter
# 6.0) but not smoothed at all -- every corner showed its pixel steps.

#                 light       dark
BG = ("#EDF0F4", "#15161A")              # the window itself
HEADER_BG = ("#E6EAEF", "#1A1C21")       # top bar, history panel
CARD = ("#FFFFFF", "#1F2127")            # cards and panels on top of BG
CARD_HOVER = ("#E9EDF2", "#2A2D36")
SELECTED = ("#DDF1E6", "#1F3128")        # the selected row in the account list
INPUT_BG = ("#F4F6F9", "#191B20")
BORDER = ("#DCE1E8", "#2E313A")
TEXT = ("#16181D", "#F0F1F4")
MUTED = ("#586170", "#A2A8B3")
GREEN = ("#0D7644", "#56E39F")       # light: 4.5:1 on HEADER_BG too
GREEN_HOVER = ("#0B6239", "#3FCB87")
# A selected choice in a segmented button, with TEXT on it (the button has
# one text colour for its chosen and its other segments).
CHOICE = ("#B6E3C9", "#24603F")
DANGER = ("#BC342E", "#F2766E")       # also text: 4.5:1 on every surface
DANGER_HOVER = ("#9E2A24", "#FF938A")  # a red button under the pointer
ON_ACCENT = ("#FFFFFF", "#05230F")       # text drawn on top of the green accent
ON_DANGER = ("#FFFFFF", "#2A0603")       # text drawn on top of DANGER
WARN = ("#8A5300", "#F2B955")
# A warning's box (the AI approval window, 5.3.1): WARN on WARN_BG is 5.9:1
# light and 8.8:1 dark; WARN_LINE is its outline, not text.
WARN_BG = ("#FFF6E5", "#2A2318")
WARN_LINE = ("#F0D9A8", "#5A4520")
# Lines, not text: between the rows of the entry list (on BG), and between
# the rows inside a card (on CARD).
HAIRLINE = ("#E1E5EA", "#22252B")
CARD_LINE = ("#E9EDF2", "#2A2D36")
# A tooltip: dark in both modes, like the system's own (a plain Tk
# window: these are single colours, not pairs).
TOOLTIP_BG = "#16181D"
TOOLTIP_TEXT = "#F0F1F4"

class T:
    """
    Type: every size text is written in, by its role (DESIGN-LOOK.md). A
    screen says F(T.body), never F(14), so the scale is changed here.
    """
    display = 36    # the unlock screen's title, the one big line of the app
    title = 28      # a screen's one title: an open entry's name, a Settings section
    heading = 19    # a dialog's heading, an empty list's message, the brand
    lead = 15       # what is typed in a field; a name heading a card
    body = 14       # text to read; a row's name
    label = 13      # buttons, a second line, notes in a dialog
    small = 12      # field captions, small buttons, the line under a name
    caption = 11    # times, counts, the small print
    code = 20       # a 2FA code or a fingerprint, in MONO, to be read aloud
    # Letters drawn as a picture - a tile's initial, the + of Add - sized by
    # the tile they sit in rather than by the text around them.
    glyph_s = 16    # a 32-50 px tile or circle
    glyph_m = 22    # a 46-48 px tile, the + button
    glyph_l = 30    # a 60-64 px tile
    tooltip_pt = 9  # a plain Tk tooltip: in points, not CustomTkinter's units


class SP:
    """Space: steps of 4 (DESIGN-LOOK.md); 2 only between a list's rows."""
    hair = 2
    xs = 4
    s = 8
    m = 12
    l = 16          # noqa: E741  (one letter, like the others)
    xl = 20
    xxl = 24
    dialog = 28     # a dialog's side margin
    page = 40       # around the login card
    empty = 80      # above an empty list's message


class R:
    """Corner radius, by what is rounded (DESIGN-LOOK.md)."""
    meter = 3       # a 6 px high meter segment: fully round ends
    dot = 4         # an 8 px vault dot: a circle
    small = 8       # a 30-32 px high button
    button = 10     # buttons
    inner = 12      # fields, tiles, panels inside a card
    row = 14        # a list row, a card in a dialog
    card = 16
    band = 18       # an entry's coloured band, inside the 20 of its card
    panel = 20      # the details card
    dialog = 24     # the login card


# How strong a password is, by the name estimate_strength gives it.
STRENGTH = {
    "Weak": DANGER,
    "Fair": WARN,
    "Good": ("#1F8A55", "#67C090"),
    "Strong": GREEN,
}

# A vault's colour: the dot beside its name in the side bar and on each
# entry's row (5.3.0). Graphics beside a name, never text: 3 to 1 on the
# window, a card and a selected row in both modes. The personal vault has
# the first; every other one keeps one of the rest, by its id.
VAULT_DOTS = [
    ("#0D7644", "#56E39F"),
    ("#2F6FD6", "#7FB2FF"),
    ("#7650D8", "#B79CFF"),
    ("#A86400", "#F2B955"),
    ("#C2416F", "#F28BB0"),
    ("#10808A", "#5FD3D0"),
]

#: The app's typeface, bundled beside the program (SIL Open Font License,
#: Manrope-OFL.txt). FONT falls back when the files are missing.
FONT_FILES = ("Manrope-Regular.ttf", "Manrope-Bold.ttf")
#: Values (a username, a vault's name) are semi-bold: Tk knows two weights
#: of a family, so the 600 weight is a family of its own (5.3.0). Made from
#: the same variable font as the other two (Manrope 4.505).
SEMIBOLD_FILE = "Manrope-SemiBold.ttf"
SEMIBOLD_FAMILY = "Manrope SemiBold"
FALLBACK_FONT = "Segoe UI"
MONO = "Consolas"

# Per-site tile colours: (tile, letter, header band). A pastel tile with a
# dark letter in both modes; only the band behind an open entry differs.
TILE_PALETTE = [
    ("#D5F2DD", "#0E4023", ("#E2F6E8", "#1D3527")),
    ("#FFE0C2", "#5C2E05", ("#FFEBD8", "#3D2C1B")),
    ("#E7DBFF", "#35206B", ("#EFE7FF", "#2B2547")),
    ("#FFD9E0", "#641328", ("#FFE6EA", "#3F2228")),
    ("#CFE3FF", "#12305E", ("#DCE9FF", "#22324D")),
    ("#D6EEF2", "#0C3F49", ("#E3F4F7", "#1C3338")),
]


def asset_candidates(name):
    """Possible locations for a bundled asset: a PyInstaller bundle, the
    script directory (also the program folder of a Nuitka build), the
    current dir, and the legacy dist/ folder."""
    paths = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        paths.append(os.path.join(meipass, name))
    paths.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), name))
    paths.append(name)
    paths.append(os.path.join("dist", name))
    return paths


def _load_fonts():
    """Make the bundled typeface known to Tk. True when every file loaded."""
    for name in FONT_FILES:
        path = next((p for p in asset_candidates(name) if os.path.isfile(p)),
                    None)
        try:
            if path is None or not ctk.FontManager.load_font(path):
                return False
        except Exception:
            return False
    return True


FONT = "Manrope" if _load_fonts() else FALLBACK_FONT


def _load_semibold():
    """The semi-bold family's name, or None when it cannot be loaded."""
    if FONT != "Manrope":
        return None
    path = next((p for p in asset_candidates(SEMIBOLD_FILE)
                 if os.path.isfile(p)), None)
    try:
        if path is not None and ctk.FontManager.load_font(path):
            return SEMIBOLD_FAMILY
    except Exception:
        pass
    return None


SEMIBOLD = _load_semibold()

#: The weights a screen asks for: names "bold" (700), values "semibold"
#: (600), everything else "normal". There is no heavier one.
WEIGHTS = ("normal", "semibold", "bold")


def F(size, weight="normal"):
    """Shorthand for a themed font. ``weight``: one of WEIGHTS."""
    if weight == "semibold":
        if SEMIBOLD:
            return ctk.CTkFont(family=SEMIBOLD, size=size)
        weight = "bold"                 # no semi-bold file: the nearest
    return ctk.CTkFont(family=FONT, size=size, weight=weight)


def is_dark():
    return ctk.get_appearance_mode() == "Dark"


def pick(color):
    """One colour out of a ``(light, dark)`` pair, for what is not a
    CustomTkinter widget. A plain colour is returned as it is."""
    if isinstance(color, (tuple, list)):
        return color[1] if is_dark() else color[0]
    return color


def apply_appearance(mode):
    """Switch to "system", "light" or "dark"; anything else means system."""
    ctk.set_appearance_mode(mode if mode in APPEARANCES else "system")


def strength_color(name):
    """The colour of a strength's name and its meter, in both modes."""
    return STRENGTH.get(name, MUTED)


def vault_dot(vault_id, personal=False):
    """A vault's colour (VAULT_DOTS): the first for the personal vault,
    else one of the others, fixed by the id."""
    if personal or not vault_id:
        return VAULT_DOTS[0]
    n = sum(ord(c) for c in str(vault_id))
    return VAULT_DOTS[1 + n % (len(VAULT_DOTS) - 1)]


def tile_colors(s):
    """Stable per-site (tile, letter, band) colours."""
    if not s:
        return TILE_PALETTE[0]
    return TILE_PALETTE[sum(ord(c) for c in s) % len(TILE_PALETTE)]
