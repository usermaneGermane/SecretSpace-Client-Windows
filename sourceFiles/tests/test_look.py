"""
The look: smoothed corners, the colours and their contrast, the type, and
the parts of the main window (5.3.0: the owner's mockups A -- a dense entry
list without letter tiles, vault dots, no drawing behind the unlock screen).
"""
import pytest

pytest.importorskip("customtkinter")
pytest.importorskip("PIL")

import gui
import theme  # noqa: F401  (importing it applies the drawing settings)
from theme import BG, GREEN, pick


def _rgb(colour):
    colour = pick(colour)             # the pair's colour for the mode in use
    return tuple(int(colour[i:i + 2], 16) for i in (1, 3, 5))


def _near(pixel, colour, slack=8):
    """Scaling down overshoots a pure colour by a shade or two."""
    return all(abs(a - b) <= slack for a, b in zip(pixel, _rgb(colour)))


def test_corners_are_not_forced_to_polygons():
    from customtkinter.windows.widgets.core_rendering import DrawEngine
    assert DrawEngine.preferred_drawing_method != "polygon_shapes"


def test_the_unlock_screen_draws_nothing_behind_it():
    """5.3.0: no circles, key or padlock painted behind the form (the
    review's "floating shapes"); the accounts are the screen's picture."""
    assert not hasattr(gui, "backdrop_picture")
    assert not hasattr(gui, "backdrop_image")
    assert not [n for n in vars(theme) if n.startswith("DECOR_")]
    import inspect
    source = inspect.getsource(gui.PasswordManagerGUI.show_login_screen)
    assert "Canvas" not in source and "Welcome back" not in source
    assert "Unlock SecretSpace" in source


# ---- light and dark ---------------------------------------------------------
PAIRS = ("BG", "HEADER_BG", "CARD", "CARD_HOVER", "SELECTED", "INPUT_BG",
         "BORDER", "TEXT", "MUTED", "GREEN", "GREEN_HOVER", "CHOICE",
         "DANGER", "DANGER_HOVER", "ON_ACCENT", "ON_DANGER", "WARN",
         "HAIRLINE", "CARD_LINE")


@pytest.fixture
def mode():
    """Set an appearance for one test, and put the old one back."""
    import customtkinter as ctk
    before = ctk.get_appearance_mode()
    yield theme.apply_appearance
    ctk.set_appearance_mode(before)


@pytest.mark.parametrize("name", PAIRS)
def test_every_colour_is_a_light_and_dark_pair(name):
    light, dark = getattr(theme, name)
    for colour in (light, dark):
        assert len(colour) == 7 and colour.startswith("#")
        int(colour[1:], 16)


def test_pick_follows_the_mode(mode):
    mode("light")
    assert pick(theme.BG) == theme.BG[0] and not theme.is_dark()
    mode("dark")
    assert pick(theme.BG) == theme.BG[1] and theme.is_dark()
    assert pick("#123456") == "#123456"          # a plain colour stays


def test_an_unknown_appearance_means_system(mode):
    import customtkinter as ctk
    mode("purple")
    assert ctk.get_appearance_mode() in ("Light", "Dark")


def _luminance(colour):
    def lin(v):
        v /= 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = (int(colour[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def _contrast(a, b):
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


#: Every colour text is drawn in, and every surface it is drawn on: a window,
#: a bar, a card, a row under the pointer or selected, a field, and the
#: header band of an open entry or vault (one per tile colour). Any text
#: colour may land on any surface, so every pair is checked, not a list of
#: the pairs in use today.
INKS = ("TEXT", "MUTED", "GREEN", "DANGER", "WARN")
SURFACES = ("BG", "HEADER_BG", "CARD", "CARD_HOVER", "SELECTED", "INPUT_BG")
BANDS = [band for _, _, band in theme.TILE_PALETTE]

#: Text on a filled button, a chosen segment or a toast, and the fills it
#: sits on, under the pointer too.
FILLS = [("ON_ACCENT", "GREEN"), ("ON_ACCENT", "GREEN_HOVER"),
         ("ON_ACCENT", "WARN"), ("ON_DANGER", "DANGER"),
         ("ON_DANGER", "DANGER_HOVER"), ("TEXT", "CHOICE")]


@pytest.mark.parametrize("i", [0, 1])
@pytest.mark.parametrize("ground", SURFACES + tuple(f"band{n}" for n in range(len(BANDS))))
@pytest.mark.parametrize("ink", INKS)
def test_text_is_readable_on_every_surface(ink, ground, i):
    """WCAG AA for body text: 4.5 to 1, in light (0) and dark (1)."""
    surface = (BANDS[int(ground[4:])] if ground.startswith("band")
               else getattr(theme, ground))
    assert _contrast(getattr(theme, ink)[i], surface[i]) >= 4.5


@pytest.mark.parametrize("i", [0, 1])
@pytest.mark.parametrize("ink,fill", FILLS)
def test_text_is_readable_on_its_fill(ink, fill, i):
    assert _contrast(getattr(theme, ink)[i], getattr(theme, fill)[i]) >= 4.5


def test_a_chosen_segment_stands_out_from_the_others():
    """Not text, so 1.2 is enough to see which one is chosen; and the two
    must not be the same colour, as they were for a while in 3.x."""
    for i in (0, 1):
        assert _contrast(theme.CHOICE[i], theme.INPUT_BG[i]) >= 1.2


@pytest.mark.parametrize("i", [0, 1])
@pytest.mark.parametrize("ground", ["BG", "CARD", "SELECTED", "CARD_HOVER"])
@pytest.mark.parametrize("n", range(len(theme.VAULT_DOTS)))
def test_a_vault_dot_shows_on_every_ground(n, ground, i):
    """A dot beside a vault's name: a graphic, not text, so 3 to 1 (WCAG
    1.4.11), on the side bar, a row, the selected row and one under the
    pointer, in light and dark."""
    assert _contrast(theme.VAULT_DOTS[n][i], getattr(theme, ground)[i]) >= 3


def test_vault_dots_are_fixed_by_the_vault():
    personal = theme.vault_dot("4c7f7ed9", personal=True)
    assert personal == theme.VAULT_DOTS[0]
    work = theme.vault_dot("a1b2c3d4e5f6")
    assert work == theme.vault_dot("a1b2c3d4e5f6") != personal
    assert work in theme.VAULT_DOTS


@pytest.mark.parametrize("i", [0, 1])
@pytest.mark.parametrize("line,ground", [("HAIRLINE", "BG"),
                                         ("CARD_LINE", "CARD")])
def test_the_hairlines_are_seen_but_quiet(line, ground, i):
    """A line between rows: there, but far below text contrast."""
    ratio = _contrast(getattr(theme, line)[i], getattr(theme, ground)[i])
    assert 1.03 <= ratio < 3


def test_tooltip_text_is_readable():
    assert _contrast(theme.TOOLTIP_TEXT, theme.TOOLTIP_BG) >= 4.5


# ---- colours come from theme.py only -----------------------------------------
import os                                                         # noqa: E402
import re                                                         # noqa: E402

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
#: A hex colour, or a Tk colour name, as a string in the code.
_TYPED = re.compile(
    r"""["']#[0-9A-Fa-f]{3}(?:[0-9A-Fa-f]{3})?["']"""
    r"""|\w*(?:color|fg|bg|outline)\s*=\s*["'](?!transparent)[A-Za-z]+\d*["']""")


def typed_colours(text):
    return [m.group(0) for m in _TYPED.finditer(text)]


def test_the_pattern_finds_what_it_should():
    assert typed_colours('x = "#16181D"; y = "#fff"') == ['"#16181D"', '"#fff"']
    assert typed_colours('text_color="white", fg="gray20"') == [
        'text_color="white"', 'fg="gray20"']
    assert typed_colours('fg_color="transparent", text="#1 in the list"') == []


@pytest.mark.parametrize("name", sorted(
    n for n in os.listdir(_HERE) if n.endswith(".py") and n != "theme.py"))
def test_no_colour_is_typed_outside_theme(name):
    """A screen takes its colours from theme.py, so that one change there
    reaches every screen, in both modes, and the contrast tests above
    cover what is on screen."""
    with open(os.path.join(_HERE, name), encoding="utf-8") as f:
        assert typed_colours(f.read()) == []


def test_tile_letters_are_readable():
    for tile, letter, band in theme.TILE_PALETTE:
        assert _contrast(tile, letter) >= 4.5
        assert len(band) == 2


def test_the_bundled_font_is_used():
    """The files are in the checkout, so the fallback must not be in use."""
    import os
    here = os.path.dirname(os.path.abspath(theme.__file__))
    assert all(os.path.isfile(os.path.join(here, f)) for f in theme.FONT_FILES)
    assert theme.FONT == "Manrope"
    assert os.path.isfile(os.path.join(here, theme.SEMIBOLD_FILE))
    assert theme.SEMIBOLD == theme.SEMIBOLD_FAMILY


def test_the_semibold_family_is_known_to_tk(window):
    """Values are semi-bold (600): a family of its own, loaded beside the
    other two, so F(..., "semibold") is not quietly the regular weight."""
    import tkinter.font
    text = "bank.example a.smith"

    def made(**kw):
        return tkinter.font.Font(root=window, size=-theme.T.lead, **kw)
    semi = made(family=theme.SEMIBOLD_FAMILY)
    # Tk gives a missing family's nearest instead, so ask what it used:
    # Windows names the file's own family, fontconfig (Linux) its
    # typographic one, "Manrope".
    assert semi.actual("family") in (theme.SEMIBOLD_FAMILY, theme.FONT)
    regular, bold = made(family=theme.FONT), made(family=theme.FONT,
                                                  weight="bold")
    # ... and the width proves the weight: between regular and bold.
    assert regular.measure(text) < semi.measure(text) < bold.measure(text)
    font = theme.F(theme.T.body, "semibold")
    assert font.cget("family") == theme.SEMIBOLD_FAMILY
    assert font.cget("weight") == "normal"
    assert theme.F(theme.T.body, "bold").cget("weight") == "bold"


_WEIGHT = re.compile(r"""\bF\([^()]*?,\s*["'](\w+)["']\)""")


@pytest.mark.parametrize("name", sorted(
    n for n in os.listdir(_HERE) if n.endswith(".py") and n != "theme.py"))
def test_only_the_three_weights_are_asked_for(name):
    """Names bold (700), values semi-bold (600), the rest regular: no other
    weight anywhere (5.3.0; there is no 800)."""
    with open(os.path.join(_HERE, name), encoding="utf-8") as f:
        text = f.read()
    assert set(_WEIGHT.findall(text)) <= set(theme.WEIGHTS)
    assert "extrabold" not in text.lower() and "weight=800" not in text


# ---- the vault list at the left of the main window --------------------------
@pytest.fixture(scope="module")
def window():
    """One Tk window for the module: Tk does not like a second one."""
    import customtkinter as ctk
    try:
        root = ctk.CTk()
    except Exception:                      # no display (a bare CI runner)
        pytest.skip("no display")
    root.withdraw()
    yield root
    root.destroy()
    # Collect what the window left behind here, in the thread Tk lives in.
    # Fonts and images delete themselves through Tk; collected later from
    # another thread (a test server's, say) each waits a second for a main
    # loop that no test runs, and the request being served times out.
    import gc
    gc.collect()


@pytest.fixture
def nav(window):
    picked = []
    return gui.VaultNav(window, picked.append), picked


def test_vault_nav_speaks_like_the_menu_it_replaced(nav):
    menu, picked = nav
    menu.configure(values=["All vaults", "Personal", "Work"],
                   notes={"All vaults": "5", "Personal": "3", "Work": "2"})
    menu.set("All vaults")
    assert menu.cget("values") == ["All vaults", "Personal", "Work"]
    assert menu.get() == "All vaults" and picked == []      # set() only shows
    menu._dropdown_callback("Work")                          # a click
    assert menu.get() == "Work" and picked == ["Work"]
    assert menu.winfo_exists()


def test_vault_nav_marks_the_picked_row_only(nav):
    menu, _ = nav
    menu.configure(values=["Personal", "Work"], notes={})
    menu.set("Work")
    marked = [label for label, row in menu._rows.items()
              if row.cget("fg_color") == theme.SELECTED]
    assert marked == ["Work"]
    # Picked: green and bold; the others semi-bold in the text colour.
    work, personal = menu._rows["Work"], menu._rows["Personal"]
    assert work.name.cget("text_color") == theme.GREEN
    assert work.name.cget("font").cget("weight") == "bold"
    assert personal.name.cget("text_color") == theme.TEXT
    assert personal.name.cget("font").cget("family") == theme.SEMIBOLD


def test_vault_nav_has_dots_not_letter_tiles(nav):
    """5.3.0: a vault is its colour's dot and its name; "All vaults" has
    no dot. No row shows a letter on a tile any more."""
    import customtkinter as ctk
    menu, _ = nav
    dots = {"Personal": theme.VAULT_DOTS[0], "Work": theme.VAULT_DOTS[2]}
    menu.configure(values=["All vaults", "Personal", "Work"],
                   notes={"All vaults": "5", "Personal": "3", "Work": "2"},
                   dots=dots)
    for label, row in menu._rows.items():
        texts = [w.cget("text") for w in walk(row)
                 if isinstance(w, ctk.CTkLabel)]
        assert texts == [label, {"All vaults": "5", "Personal": "3",
                                 "Work": "2"}[label]]
        marks = [w for w in walk(row) if isinstance(w, ctk.CTkFrame)]
        if label == "All vaults":
            assert marks == []
        else:
            assert [m.cget("fg_color") for m in marks] == [dots[label]]


def test_vault_nav_keeps_its_rows_when_nothing_changed(nav):
    menu, _ = nav
    menu.configure(values=["Personal", "Work"], notes={"Work": "2"})
    before = dict(menu._rows)
    menu.configure(values=["Personal", "Work"], notes={"Work": "2"})
    assert menu._rows == before                              # not rebuilt
    menu.configure(values=["Personal", "Work"], notes={"Work": "3"})
    assert menu._rows != before                              # a count changed


@pytest.mark.parametrize("name", ["Weak", "Fair", "Good", "Strong"])
@pytest.mark.parametrize("i", [0, 1])
def test_strength_colours_show_on_a_card_in_both_modes(name, i):
    """A meter and its word, not body text: 3 to 1 is the bar for those."""
    assert _contrast(theme.strength_color(name)[i], theme.CARD[i]) >= 3
    assert theme.strength_color("") == theme.MUTED


# ---- icons -------------------------------------------------------------------
import icons                                                     # noqa: E402


@pytest.mark.parametrize("name", sorted(icons.SHAPES))
def test_every_icon_draws_something_inside_its_square(name):
    picture = icons.picture(name, "#16181D", 36)
    assert picture.size == (36, 36) and picture.mode == "RGBA"
    alpha = picture.getchannel("A")
    box = alpha.getbbox()
    assert box is not None                                  # not empty
    assert box[2] - box[0] >= 14 and box[3] - box[1] >= 10   # not a speck
    edge = [alpha.getpixel((x, y)) for x in range(36) for y in (0, 35)]
    edge += [alpha.getpixel((x, y)) for y in range(36) for x in (0, 35)]
    assert max(edge) < 64                                   # not cut off


def test_an_icon_is_drawn_in_the_colour_asked_for():
    picture = icons.picture("lock", "#FF0000", 36)
    r, g, b, alpha = picture.split()
    assert alpha.getextrema()[1] == 255                     # something solid
    # Red is full and the rest is nothing wherever the stroke is solid.
    solid = alpha.point(lambda v: 255 if v == 255 else 0)
    for channel, wanted in ((r, 255), (g, 0), (b, 0)):
        seen = {channel.getpixel(xy) for xy in
                ((x, y) for x in range(36) for y in range(36))
                if solid.getpixel(xy)}
        assert seen == {wanted}


def test_icons_follow_the_mode_and_are_made_once(window):
    one = icons.icon("sync", 16)
    assert one is icons.icon("sync", 16)                    # cached
    assert one is not icons.icon("sync", 18)
    light, dark = one.cget("light_image"), one.cget("dark_image")
    assert light.size == dark.size == (32, 32)              # kept at 2x
    assert light.tobytes() != dark.tobytes()


def test_an_unknown_icon_is_an_error():
    with pytest.raises(KeyError):
        icons.picture("no-such-icon", "#000000", 24)


# ---- type, space and radius come from theme.py's scales ---------------------
_BARE = {
    "a font size": re.compile(r"\bF\(\d|family=MONO, size=\d|text_width(?:, color=TEXT)?, size=\d"),
    "a padding": re.compile(r"\bi?pad[xy]=\(?[^)\n]*?\b[1-9]\d*\b"),
    "a corner radius": re.compile(r"corner_radius=[1-9]"),
}


def test_the_scale_patterns_find_what_they_should():
    assert _BARE["a font size"].search("font=F(14)")
    assert _BARE["a font size"].search("ctk.CTkFont(family=MONO, size=15)")
    assert _BARE["a padding"].search("pack(padx=(SP.l, 6))")
    assert _BARE["a padding"].search("grid(pady=10)")
    assert _BARE["a corner radius"].search("corner_radius=12")
    assert not _BARE["a padding"].search("pack(padx=SP.l, pady=(0, SP.s))")
    assert not _BARE["a corner radius"].search("corner_radius=0")


@pytest.mark.parametrize("name", sorted(
    n for n in os.listdir(_HERE) if n.endswith(".py") and n != "theme.py"))
def test_sizes_come_from_the_scales(name):
    """F(T.body), padx=SP.l, corner_radius=R.row: never a bare number (0
    excepted), so a size is changed in theme.py and nowhere else."""
    with open(os.path.join(_HERE, name), encoding="utf-8") as f:
        text = f.read()
    found = {what: [m.group(0) for m in pattern.finditer(text)]
             for what, pattern in _BARE.items()}
    assert found == {what: [] for what in _BARE}


def test_space_is_in_steps_of_four():
    values = {k: v for k, v in vars(theme.SP).items() if not k.startswith("_")}
    assert values.pop("hair") == 2          # only between a list's rows
    assert all(v % 4 == 0 for v in values.values()), values


def test_the_type_scale_is_the_designs():
    T = theme.T
    assert (T.display, T.title, T.heading, T.caption) == (36, 28, 19, 11)
    assert 14 <= T.body <= T.lead <= 15 and 12 <= T.small <= T.label <= 13


# ---- the toast and the list row (widgets.py) ---------------------------------
@pytest.mark.parametrize("kind,fill,ink", [("info", "GREEN", "ON_ACCENT"),
                                           ("warn", "WARN", "ON_ACCENT"),
                                           ("error", "DANGER", "ON_DANGER")])
def test_a_toast_is_coloured_by_its_kind(window, kind, fill, ink):
    import widgets
    pill = widgets.toast_pill(window, "Saved", kind)
    assert pill.cget("fg_color") == getattr(theme, fill)
    assert pill.cget("text_color") == getattr(theme, ink)
    assert pill.cget("bg_color") == theme.BG
    assert widgets.toast_pill(window, "x", kind, on_card=True).cget("bg_color") == theme.CARD


@pytest.mark.parametrize("text", ["Copied", "Password copied", "A longer message!"])
def test_a_toast_is_an_even_number_of_pixels_wide(window, text):
    """At an odd width CustomTkinter draws a step into the rounded end."""
    import widgets
    pill = widgets.toast_pill(window, text)
    pill.update_idletasks()
    assert pill.winfo_reqwidth() % 2 == 0


@pytest.mark.parametrize("room", [300, 501])
def test_a_long_toast_wraps_into_the_room_it_has(window, room):
    import widgets
    text = "Nothing was changed there, and here is a long reason why. " * 3
    one = widgets.toast_pill(window, text)
    pill = widgets.toast_pill(window, text, room=room)
    pill.update_idletasks()
    assert one.winfo_reqwidth() > room >= pill.winfo_reqwidth()
    assert pill.winfo_reqwidth() % 2 == 0
    assert pill.winfo_reqheight() > one.winfo_reqheight()
    assert pill.cget("text") == text


def test_a_short_toast_does_not_change_for_the_room(window):
    import widgets
    assert widgets.toast_pill(window, "Copied", room=500).winfo_reqwidth()         == widgets.toast_pill(window, "Copied").winfo_reqwidth()


def test_an_entry_row_shows_its_texts_and_answers_a_click(window):
    import customtkinter as ctk
    import widgets
    dot = theme.VAULT_DOTS[1]
    row = widgets.entry_row(window, "GitHub", "alex  ·  note", "09:20",
                            where="Work", selected=True,
                            on_click=lambda: None, dot=dot)
    texts = [w.cget("text") for w in walk(row) if isinstance(w, ctk.CTkLabel)]
    assert texts == ["GitHub", "alex  ·  note", "09:20", "Work"]
    assert row.cget("fg_color") == theme.SELECTED
    assert row.dot.cget("fg_color") == dot
    # The test window is not on screen, so Tk delivers no clicks to it:
    # check that every part of the row, the vault's name included, has one.
    labels = [w for w in walk(row) if isinstance(w, ctk.CTkLabel)]
    assert all(w._label.bind("<Button-1>") for w in labels)
    assert row._canvas.bind("<Button-1>")
    plain = widgets.entry_row(window, "", "—", "")
    assert plain.cget("fg_color") == widgets.ROW_BG == theme.BG


def test_an_entry_row_has_no_letter_tile(window):
    """5.3.0: no pastel letter tile; the name is bold and larger than the
    line under it, which is quiet; a hairline closes the row."""
    import customtkinter as ctk
    import widgets
    row = widgets.entry_row(window, "bank.example", "a.smith", "07:29",
                            where="Personal", dot=theme.VAULT_DOTS[0])
    assert not hasattr(row, "tile")
    labels = [w for w in walk(row) if isinstance(w, ctk.CTkLabel)]
    assert not [w for w in labels if len(w.cget("text")) == 1]
    tiles = {bg for bg, _, _ in theme.TILE_PALETTE}
    assert not [w for w in walk(row) if isinstance(w, (ctk.CTkFrame, ctk.CTkLabel))
                and w.cget("fg_color") in tiles]
    name, line = row.name.cget("font"), row.line.cget("font")
    assert name.cget("weight") == "bold" and line.cget("weight") == "normal"
    assert name.cget("size") > line.cget("size") and name.cget("size") > theme.T.body
    assert row.line.cget("text_color") == theme.MUTED
    assert row.rule.cget("fg_color") == theme.HAIRLINE and row.rule.cget("height") == 1
    assert row.cget("corner_radius") == 0              # a list, not cards


def test_a_row_shown_again_takes_its_vaults_dot(window):
    import widgets
    row = widgets.entry_row(window, "a", "b", "c", where="Personal",
                            dot=theme.VAULT_DOTS[0])
    widgets.fill_entry_row(row, "a", "b", "c", where="Work",
                           dot=theme.VAULT_DOTS[3])
    assert row.dot.cget("fg_color") == theme.VAULT_DOTS[3]
    widgets.fill_entry_row(row, "a", "b", "c", where="Work", show_where=False,
                           dot=theme.VAULT_DOTS[3])
    assert not row.dot.winfo_manager() and not row.where_label.winfo_manager()


def walk(widget):
    for child in widget.winfo_children():
        yield child
        yield from walk(child)


# ---- the Vaults window: a vault's short id (5.1.1) -------------------------
class _VaultsApp:
    """Just what a row of the Vaults window asks of the app."""

    def __init__(self, account):
        self.account, self.copied = account, []
        self.vaults = {v: {"accounts": []} for v in account.vault_ids()}

    def vault_name(self, vault_id):
        return self.account.vault_file(vault_id).name

    def _copy(self, text, message, sensitive=False):
        self.copied.append(text)


def _row_labels(window, app, vault_id):
    import customtkinter as ctk
    import vaults_ui
    frame = ctk.CTkFrame(window)
    vaults_ui._vault_row(app, frame, 0, vault_id, lambda *a, **k: None)
    return [w for w in walk(frame) if isinstance(w, ctk.CTkLabel)]


def test_a_vault_on_a_server_shows_its_short_id_quietly(window, tmp_path,
                                                        monkeypatch):
    import account_crypto
    import accounts
    monkeypatch.setenv("SECRETSPACE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(account_crypto, "ARGON2_MEMORY_KIB", 64)
    monkeypatch.setattr(account_crypto, "ARGON2_PASSES", 1)
    account = accounts.prepare_account("alice", "pw-for-the-look").save()
    work = account.create_vault("Work")
    local = account.create_vault("Local")
    account.info = dict(account.info, server={"url": "https://sync.example",
                                              "ca_file": ""})
    account.mark_vault(work.hex, on_server=True)
    app = _VaultsApp(account)
    for vault_id in (account.personal_id, work.hex):
        ids = [w for w in _row_labels(window, app, vault_id)
               if w.cget("text").startswith("Vault ID")]
        assert [w.cget("text") for w in ids] == [f"Vault ID  {vault_id[:8]}"]
        assert ids[0].cget("text_color") == theme.MUTED
        # Not on screen, so Tk delivers no click: check there is one to get.
        assert ids[0]._label.bind("<Button-1>")
    assert not [w for w in _row_labels(window, app, local.hex)
                if w.cget("text").startswith("Vault ID")]
