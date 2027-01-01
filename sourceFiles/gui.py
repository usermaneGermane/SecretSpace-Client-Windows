"""
SecretSpace - a modern desktop password manager.

Only the presentation layer lives here, and only the application shell: the
login screen, the account list with its details pane and the session
lifecycle. The palette lives in theme.py, reusable widgets in widgets.py and
the modal dialogs in dialogs.py.

The vault is still encrypted exactly as before with AES-GCM + PBKDF2 (see
crypto_utils.py / vault.py); this file never touches the cipher, it just talks
to load_vault / save_vault.
"""

import copy
import hashlib
import json
import os
import time
import tkinter as tk  # noqa: F401  (the tests reach Tk through it)
from types import SimpleNamespace

import customtkinter as ctk

import account_lock
import ai_ui
import browser_ui
import accounts
import appconfig
import auto_sync
import changelog
import clipboard
import conversion_ui
import dialogs
import hello
import hello_ui
import history_ui
import lockout
import moves
import sync_client
import sync_ui
import vault
import account_sync
import account_sync_ui
import vaults_ui
import recovery_ui
import sync
import totp
import update_check
import weblink
import win_notify
from theme import (T, SP, R, F, BG, CARD, CARD_HOVER, SELECTED, INPUT_BG,
                   BORDER, TEXT, MUTED, GREEN, GREEN_HOVER, DANGER,
                   ON_ACCENT, WARN, MONO, CARD_LINE, apply_appearance,
                   strength_color, vault_dot, asset_candidates)
from widgets import (toast_pill, TOAST_GAP, Tooltip, ghost_button, accent_button, field,
                     collect_on_main_thread,
                     strength_widget, modal, fit_modal, safe_grab, confirm,
                     STRENGTH_SEGMENTS)
from password_generator import estimate_strength
from account_crypto import CryptoError
from vault import (active_accounts, archive_account, sort_accounts,
                   SORT_ORDERS, auto_purge_archive, archive_purge_days,
                   window_title)
from version import version_string
from entry_list import EntryList

CLIPBOARD_CLEAR_MS = 30_000     # auto-clear copied passwords after 30s
IDLE_POLL_MS = 15_000           # how often the auto-lock timer checks in
REVEAL_MS = 10_000              # a shown password hides itself again

SEARCH_DEBOUNCE_MS = 150        # wait for a pause in typing before filtering

LOGIN_TILES_PER_ROW = 3
#: The unlock screen's column, and the height of an account's card.
LOGIN_WIDTH = 520
LOGIN_TILE_HEIGHT = 132

HELLO_TEXT = "Unlock with Windows Hello"

#: The main window's columns (points): the side bar, and the narrowest the
#: list and the open entry get. Extra width goes 1 : 3 to the two.
SIDE_WIDTH = 232
#: The Settings page's section list, and the widest a setting's help gets.
SETTINGS_NAV_WIDTH = 260
SETTINGS_HINT_MAX = 680
LIST_MIN_WIDTH = 300
DETAIL_MIN_WIDTH = 380

#: The vault filter's entry that shows every vault of the account.
ALL_VAULTS = "All vaults"

#: What the Sort menu shows for each of vault.SORT_ORDERS.
SORT_LABELS = {
    "modified_desc": "Recently changed",
    "modified_asc": "Oldest changed",
    "name_asc": "Name A → Z",
    "name_desc": "Name Z → A",
}


def _clip(text, limit):
    """Shorten ``text`` for a fixed-width spot; Tk labels never truncate."""
    text = text or ""
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _initials(name):
    """Two letters for a vault avatar: 'alex.morgan' -> 'AM'."""
    parts = [p for p in name.replace("_", ".").replace("-", ".")
             .replace(" ", ".").split(".") if p]
    if len(parts) >= 2:
        return (parts[0][0] + parts[1][0]).upper()
    return (name[:2] or "?").upper()


#: The toast after the details card's address is copied.
ADDRESS_COPIED = "Address copied"
#: The tooltip of an ssh://, sftp:// or rdp:// address on the details card.
COPY_ONLY_TIP = ("Copy it into your SSH, SFTP or remote-desktop app; "
                 "SecretSpace never opens these addresses")


#: The narrowest the open entry's name may get beside its buttons before
#: they go under it (points): the mockup's min-width of the title.
HEADER_MIN_TITLE = 240


def header_layout(width, title_width, actions_width, gap,
                  min_title=HEADER_MIN_TITLE):
    """
    Where the open entry's buttons go, and how wide its name may be (all in
    pixels): ``("beside", room)`` when the name keeps at least
    ``min_title`` (or all it needs) at the left of the buttons, else
    ``("below", width)``: the buttons go under the name, and the name wraps
    at the full width. Nothing is cut off at any width (5.3.0).
    """
    room = width - actions_width - gap
    if room >= min(title_width, min_title):
        return "beside", max(1, room)
    return "below", max(1, width)


def synced_text(stamp, now=None):
    """The account's line in the side bar: "Synced 07:31" today, "Synced
    12 Dec" before, "Not synced yet" without a time (seconds since the
    epoch, local time)."""
    if not stamp:
        return "Not synced yet"
    moment = time.localtime(stamp)
    today = time.localtime(now if now is not None else time.time())
    if moment[:3] == today[:3]:
        return "Synced " + time.strftime("%H:%M", moment)
    if moment.tm_year == today.tm_year:
        return f"Synced {moment.tm_mday} {time.strftime('%b', moment)}"
    return "Synced " + time.strftime("%b %Y", moment)


def last_synced(username):
    """When this account's vaults were last brought in step with its server
    on this PC: the newest of their sync bases (written by every sync that
    changed something), in seconds since the epoch. None if there is none.
    Only file times are read, before or after the unlock alike."""
    folder = os.path.join(accounts.account_dir(username), accounts.VAULTS_DIR)
    try:
        names = os.listdir(folder)
    except OSError:
        return None
    times = []
    for name in names:
        if name.endswith(vault.BASE_SUFFIX):
            try:
                times.append(os.path.getmtime(os.path.join(folder, name)))
            except OSError:
                pass
    return max(times) if times else None


#: The width of a label in the open entry's field panel (points).
FIELD_LABEL_WIDTH = 96


def _fit_value(row, value):
    """
    Let a value in a field row wrap at the room it has: the row's width
    less everything else in it, so a long username or address shows whole
    rather than running under the buttons.
    """
    if not hasattr(row, "grid_slaves"):          # (a test's stand-in)
        return

    def fit(event):
        try:
            scale = value._get_widget_scaling()
            others = sum(w.winfo_reqwidth() for w in row.grid_slaves()
                         if w is not value)
            room = max(60, int((event.width - others) / scale) - 2 * SP.l)
            if value.cget("wraplength") != room:
                value.configure(wraplength=room)
        except Exception:
            pass                          # gone meanwhile
    row.bind("<Configure>", fit, add="+")


def _fit_text(card, label, inset):
    """A paragraph in a card wraps at the card's width less ``inset``."""
    def fit(event):
        try:
            room = max(80, int(event.width / label._get_widget_scaling())
                       - inset - SP.xs)
            if label.cget("wraplength") != room:
                label.configure(wraplength=room)
        except Exception:
            pass
    card.bind("<Configure>", fit, add="+")


class VaultNav:
    """
    The vaults down the left side of the main window: one row each, with its
    colour's dot, its name and how many entries it has. It answers to the
    few calls an option menu takes (``configure(values=)``,
    ``cget("values")``, ``get``, ``set``), which is what the rest of the
    window speaks.
    """

    def __init__(self, parent, command):
        self.frame = ctk.CTkFrame(parent, fg_color="transparent")
        self.frame.grid_columnconfigure(0, weight=1)
        self._command = command
        self._values, self._notes, self._dots, self._current = [], {}, {}, None
        self._rows = {}

    def winfo_exists(self):
        return self.frame.winfo_exists()

    def cget(self, key):
        if key != "values":
            raise ValueError(key)
        return list(self._values)

    def get(self):
        return self._current

    def configure(self, values=None, notes=None, dots=None):
        """``notes``: what stands at the right of each row (a count);
        ``dots``: each vault's colour (the "All vaults" row has none)."""
        values = self._values if values is None else list(values)
        notes = self._notes if notes is None else dict(notes)
        dots = self._dots if dots is None else dict(dots)
        if values == self._values and notes == self._notes and \
                dots == self._dots and self._rows:
            return
        self._values, self._notes, self._dots = values, notes, dots
        for child in self.frame.winfo_children():
            child.destroy()
        self._rows = {}
        for i, label in enumerate(values):
            self._rows[label] = self._row(i, label)
        self._paint()

    def set(self, label):
        self._current = label
        self._paint()

    def _dropdown_callback(self, label):
        self.set(label)
        self._command(label)

    def _paint(self):
        """The picked row: the selected colour, its name bold and green.
        Only a row whose state changes is drawn again."""
        for label, row in self._rows.items():
            picked = label == self._current
            if row.picked == picked:
                continue
            row.picked = picked
            row.configure(fg_color=SELECTED if picked else "transparent")
            row.name.configure(text_color=GREEN if picked else TEXT,
                               font=F(T.body, "bold" if picked else "semibold"))
            row.note.configure(text_color=GREEN if picked else MUTED)

    def _row(self, index, label):
        row = ctk.CTkFrame(self.frame, fg_color="transparent",
                           corner_radius=R.small, height=36)
        row.grid(row=index, column=0, sticky="ew", pady=SP.hair)
        row.grid_columnconfigure(1, weight=1)
        row.picked = None
        parts = [row]
        dot = self._dots.get(label)
        if dot is not None:
            mark = ctk.CTkFrame(row, width=8, height=8, corner_radius=R.dot,
                                fg_color=dot)
            mark.grid(row=0, column=0, padx=(SP.m, 0))
            parts.append(mark)
        row.name = ctk.CTkLabel(row, text=_clip(label, 18), anchor="w",
                                height=20, font=F(T.body, "semibold"),
                                text_color=TEXT)
        row.name.grid(row=0, column=1, sticky="w",
                      padx=(SP.s if dot is not None else SP.m, 0), pady=SP.s)
        row.note = ctk.CTkLabel(row, text=self._notes.get(label, ""),
                                height=20, font=F(T.label), text_color=MUTED)
        row.note.grid(row=0, column=2, padx=(SP.s, SP.m))
        parts += [row.name, row.note]
        if len(label) > 18:
            Tooltip(row.name, label)
        for w in parts:
            w.bind("<Button-1>",
                   lambda e, label=label: self._dropdown_callback(label))
        return row


class PasswordManagerGUI:
    def __init__(self, root):
        self.root = root
        # Garbage with Tk fonts in it must be freed on this thread, or a
        # worker thread can deadlock the window (widgets.collect_on_main_thread).
        collect_on_main_thread(root)
        self.root.title(window_title())
        self.root.geometry("1320x800")
        # Narrow enough for a 1024 px screen: the open entry's header wraps
        # rather than cutting its name off (5.3.0).
        self.root.minsize(960, 600)
        self.root.configure(fg_color=BG)

        # Every vault of the open account, by id, as account.vault_ids()
        # orders them. ``self.vault`` (a property) is the one new entries go
        # to: the vault picked in the filter, or the personal one.
        self.vaults = {}
        self._saved = {}                # vault id -> its content when last saved
        self._written = {}              # ... and a copy of it (_with_disk)
        self.auto_sync = auto_sync.AutoSync(self)
        self.vault_filter = None        # None = all vaults
        self._entry_vault = {}          # listed entry id -> its vault's id
        self.vault_menu = None
        self.master_password = None
        self.current_user = None
        # The unlocked 3.0 account (accounts.Account): its keys, its files.
        self.account = None

        self.search_query = ""
        self.sort_order = appconfig.sort_order()
        self._search_job = None
        # The list of entries (entry_list.EntryList): a few rows, reused for
        # the entries scrolled to.
        self.entry_list = None
        # The entry whose history is unfolded in the details pane.
        self._history_open = None
        self._toast_job = None
        self._toast = None
        self.icon_path = None
        self._clip_job = None
        self._clip_text = None
        self._idle_job = None
        self._lockout_job = None
        # When the open account last synced in this session (the side bar's
        # "Synced 07:31"), and that line itself.
        self._synced_at = None
        self.sync_status = None
        # What the details pane shows (refresh_after_sync).
        self._shown = None
        # The main window's columns, hidden (not destroyed) while Settings
        # shows as a page in their place; the page itself.
        self.main_shell = None
        self.settings_page = None
        self._last_activity = time.monotonic()
        self._autolock_seconds = appconfig.DEFAULT_AUTOLOCK_MINUTES * 60
        self._syncing = False
        # Counts unlocks and locks, so a sync that finishes after its
        # vault was locked can tell (sync_ui._still_open).
        self._session = 0
        # The entry shown in the details pane, by id, so it survives the list
        # being rebuilt after an edit, a revert or a sync.
        self._selected_id = None
        self._reveal_job = None
        # The ticking 2FA code, while one is shown.
        self._totp_job = None
        self._login_user = ""
        self.search_entry = None

        self._load_branding()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        # Bound once for the life of the app: binding these in
        # show_main_window() would stack another handler on every unlock.
        for seq in ("<Any-KeyPress>", "<Any-Button>", "<MouseWheel>"):
            self.root.bind_all(seq, self._mark_activity, add="+")
        self.root.bind("<Control-f>", self._focus_search)
        self.show_login_screen()

    # ------------------------------------------------------------------
    # The open account's vaults
    # ------------------------------------------------------------------
    @property
    def active_vault_id(self):
        """The vault new entries go to: the one picked in the filter, else
        the personal one."""
        if self.account is None:
            return None
        # A vault this account may only read cannot take a new entry.
        if self.vault_filter in self.vaults and \
                self.account.can_write(self.vault_filter):
            return self.vault_filter
        personal = self.account.personal_id
        if not self.account.can_write(personal):
            # Changed by a newer SecretSpace: another vault, if one can.
            return next((v for v in self.vaults
                         if self.account.can_write(v)), personal)
        return personal

    def entry_writable(self, entry_id):
        """May the open account change this entry (it is not in a vault
        shared with it for reading only)?"""
        if self.account is None:
            return False
        return self.account.can_write(self._entry_vault.get(entry_id)
                                      or self._vault_id_of(entry_id))

    def _vault_id_of(self, entry_id):
        for vault_id, data in self.vaults.items():
            if any(a.get("id") == entry_id for a in data["accounts"]):
                return vault_id
        return None

    def read_only_notice(self, entry_id=None):
        self.toast(self.read_only_reason(entry_id), "warn")

    def read_only_reason(self, entry_id=None, vault_id=None):
        """Why a vault (or an entry's) cannot be changed here."""
        home = vault_id or self._entry_vault.get(entry_id)             or self._vault_id_of(entry_id)
        if self.account is not None and home and \
                self.account.needs_newer_app(home):
            return ("This vault was changed by a newer SecretSpace: update to "
                    f"{self.account.newer_app_text(home)} to change it")
        return "This vault is shared with you for reading only"

    @property
    def vault(self):
        return self.vaults.get(self.active_vault_id) if self.vaults else None

    @vault.setter
    def vault(self, data):
        if data is None:                # locking: nothing stays in memory
            self.vaults, self._saved, self._written = {}, {}, {}
            self.vault_filter = None
            self._entry_vault = {}
        else:
            self.vaults[self.active_vault_id] = data

    @staticmethod
    def _content_mark(data):
        return hashlib.sha256(json.dumps(data, sort_keys=True, default=str)
                              .encode("utf-8")).hexdigest()

    def load_vaults(self):
        """
        Bring ``self.vaults`` in line with the account's list: read vaults
        that are new (made here, or arrived with a sync), forget ones that
        are gone, keep the rest as they are in memory. Returns the names of
        vaults whose file could not be read.
        """
        if self.account is None:
            return []
        unreadable, current = [], {}
        for vault_id in self.account.vault_ids():
            if vault_id in self.vaults:
                current[vault_id] = self.vaults[vault_id]
                continue
            file = self.account.vault_file(vault_id)
            if not file.has_file:
                # Known from the server, its entries not fetched yet: the
                # sync that listed it fills it in.
                current[vault_id] = {"accounts": []}
                continue
            try:
                current[vault_id] = file.load()
                self._note_written(vault_id, current[vault_id])
            except Exception:
                unreadable.append(file.name)
        self.vaults = current
        self._saved = {v: m for v, m in self._saved.items() if v in current}
        self._written = {v: d for v, d in self._written.items() if v in current}
        if self.vault_filter not in self.vaults:
            self.vault_filter = None
        return unreadable

    def _note_written(self, vault_id, data):
        """``data`` is what the vault's file holds now."""
        self._saved[vault_id] = self._content_mark(data)
        self._written[vault_id] = copy.deepcopy(data)

    def _with_disk(self, vault_id, on_disk):
        """
        The open vault with what a sync wrote into its file since this window
        last read or wrote it (the sync works on its own thread): whichever
        of the two comes second takes the other's changes in, so neither an
        edit nor the merge is lost (sync.fold).
        """
        data = self.vaults[vault_id]
        mark, before = self._content_mark(on_disk), self._saved.get(vault_id)
        if mark == before:
            return data                 # nobody else wrote it
        if self._content_mark(data) in (before, mark):
            return on_disk              # nothing changed here meanwhile
        return sync.fold(self._written.get(vault_id) or {"accounts": []},
                         data, on_disk)

    def set_vault_data(self, vault_id, data, saved=False):
        """Replace a vault's data. ``saved``: a sync wrote it. Then it is the
        file that counts, which also holds what was saved while the sync
        asked the server, and a change of this window's that is not in the
        file yet is kept (_with_disk)."""
        if not saved or vault_id not in self.vaults:
            self.vaults[vault_id] = data
            if saved:
                self._note_written(vault_id, data)
            return
        with self.account.lock:
            try:
                on_disk = self.account.vault_file(vault_id).load()
            except Exception:
                on_disk = data          # unreadable: what the sync returned
            self.vaults[vault_id] = self._with_disk(vault_id, on_disk)
            self._note_written(vault_id, on_disk)
        if self._content_mark(self.vaults[vault_id]) != self._saved[vault_id]:
            self._save()

    def scope_ids(self):
        """The vaults the list shows: the picked one, or all of them."""
        if self.vault_filter in self.vaults:
            return [self.vault_filter]
        return list(self.vaults)

    def scope_vaults(self):
        return [self.vaults[v] for v in self.scope_ids()]

    def scope_data(self):
        """Every entry in view as one vault-shaped dict (the export)."""
        return {"accounts": [a for data in self.scope_vaults()
                             for a in data["accounts"]]}

    def vault_name(self, vault_id):
        if self.account is None or vault_id == self.account.personal_id:
            return accounts.PERSONAL_NAME
        return self.account.vault_record(vault_id).get("name", "")

    def vault_holding(self, entry_id):
        """The data of the vault that holds this entry (the active one if
        none does)."""
        for data in self.vaults.values():
            if any(a.get("id") == entry_id for a in data["accounts"]):
                return data
        return self.vault

    def vault_phrase(self, vault_id=None):
        """“your vault”, or the vault by name once there are several."""
        if len(self.vaults) < 2:
            return "your vault"
        return f"the vault “{self.vault_name(vault_id or self.active_vault_id)}”"

    # ------------------------------------------------------------------
    # Branding (window icon + logo) - all optional / best effort
    # ------------------------------------------------------------------
    def _load_branding(self):
        for p in asset_candidates("SecretSpace-logo.ico"):
            if os.path.exists(p):
                try:
                    self.root.iconbitmap(p)
                    self.icon_path = p
                    break
                except Exception:
                    pass

        self.logo_image = self.logo_small = None
        for p in asset_candidates("SecretSpace-logo.png"):
            if os.path.exists(p):
                try:
                    from PIL import Image, ImageChops
                    img = Image.open(p).convert("RGBA")
                    # The PNG has a near-black square behind the shield; let
                    # the card show through it instead (channel ops, so it
                    # costs nothing at startup).
                    r, g, b, a = img.split()
                    lit = ImageChops.lighter(ImageChops.lighter(r, g), b)
                    img.putalpha(ImageChops.multiply(
                        a, lit.point(lambda v: 0 if v < 24 else 255)))
                    self.logo_image = ctk.CTkImage(light_image=img,
                                                   dark_image=img, size=(60, 60))
                    self.logo_small = ctk.CTkImage(light_image=img,
                                                   dark_image=img, size=(24, 24))
                    break
                except Exception:
                    pass

    def _logo(self, parent, small=False):
        """The logo image, or a green lettered square if it is missing."""
        image = self.logo_small if small else self.logo_image
        if image is not None:
            return ctk.CTkLabel(parent, image=image, text="")
        size = 24 if small else 60
        return ctk.CTkLabel(parent, text="P", width=size, height=size,
                            corner_radius=size // 3, fg_color=GREEN,
                            text_color=ON_ACCENT,
                            font=F(T.glyph_s if small else 28, "bold"))

    @staticmethod
    def _circle(parent, text, size, bg, ink, font):
        """
        A round avatar. A CTkLabel cannot be one: it pads its text by its
        corner radius, so a radius of half the size turns it into a pill.
        Returns (frame, label) so callers can bind clicks on both.
        """
        disc = ctk.CTkFrame(parent, width=size, height=size,
                            corner_radius=size // 2, fg_color=bg)
        disc.pack_propagate(False)
        label = ctk.CTkLabel(disc, text=text, fg_color="transparent",
                             text_color=ink, font=font)
        label.place(relx=0.5, rely=0.5, anchor="center")
        return disc, label

    # ------------------------------------------------------------------
    # Small shared helpers
    # ------------------------------------------------------------------
    def _clear(self):
        self._cancel_reveal()
        if self._search_job:
            self.root.after_cancel(self._search_job)
            self._search_job = None
        for w in self.root.winfo_children():
            w.destroy()
        self._toast = None
        self.entry_list = None
        self.search_entry = None
        self.vault_menu = None
        self.sync_status = None
        self.main_shell = self.settings_page = None

    # ------------------------------------------------------------------
    # Thin wrappers over widgets.py, so dialog code reads the same as before
    # ------------------------------------------------------------------
    def _ghost_button(self, parent, text, command, width=120, danger=False):
        return ghost_button(parent, text, command, width, danger)

    def _accent_button(self, parent, text, command, width=140):
        return accent_button(parent, text, command, width)

    def _modal(self, title, w, h):
        return modal(self.root, title, w, h, self.icon_path)

    def _safe_grab(self, top):
        safe_grab(self.root, top, self.icon_path)

    def _fit_modal(self, top):
        fit_modal(self.root, top)

    def toast(self, message, kind="info"):
        """Small auto-dismissing status pill at the bottom of the window."""
        if self._toast is not None:
            self._toast.destroy()
        if self._toast_job:
            self.root.after_cancel(self._toast_job)
        # Over the open entry when one shows, else at the bottom of the
        # window. Both are the window's colour (5.3.0: no card behind the
        # entry), so its corners are drawn on that.
        host = getattr(self, "detail", None)
        on_card = host is not None and host.winfo_exists() and host.winfo_ismapped()
        room = (host if on_card else self.root).winfo_width() - 2 * TOAST_GAP
        self._toast = toast_pill(self.root, message, kind, False, room)
        self._toast.place(in_=host if on_card else self.root,
                          relx=0.5, rely=1.0, anchor="s", y=-TOAST_GAP)
        # A long message stays long enough to be read.
        self._toast_job = self.root.after(max(2400, 55 * len(message)),
                                          self._hide_toast)

    def _hide_toast(self):
        if self._toast is not None:
            self._toast.destroy()
            self._toast = None

    def _save(self, rekey=False, by_user=True):
        """
        Write every vault that changed since it was last written, noting in
        each who changed what (changelog). A vault this account may only
        read is never written: should a change to one get this far, it is
        undone from the file.

        A sync may have written the file meanwhile: what it brought is taken
        in first (_with_disk). ``by_user``: the user changed something, so
        "Sync after every change" has something to do (auto_sync).
        """
        try:
            refused, newer, written = [], [], False
            for vault_id, data in list(self.vaults.items()):
                if self._saved.get(vault_id) == self._content_mark(data):
                    continue
                with self.account.lock:
                    file = self.account.vault_file(vault_id)
                    if not file.can_write:
                        self.vaults[vault_id] = (file.load() if file.has_file
                                                 else {"accounts": []})
                        self._note_written(vault_id, self.vaults[vault_id])
                        (newer if self.account.needs_newer_app(vault_id)
                         else refused).append(file.name)
                        continue
                    before = {"accounts": []}
                    if file.has_file:
                        try:
                            before = file.load()
                        except Exception:
                            before = None       # damaged: written anew below
                    if before is not None and file.has_file:
                        data = self.vaults[vault_id] = self._with_disk(
                            vault_id, before)
                    self._note_changes(file, data, before)
                    file.save(data)
                    self._note_written(vault_id, data)
                    written = True
            if written and by_user:
                self.auto_sync.changed()
            if refused:
                # After the caller's own message, so this is the one read.
                self.root.after(60, lambda: (
                    self.refresh_account_list(),
                    self.toast("“" + "”, “".join(refused) + "” is shared with "
                               "you for reading only — nothing was changed "
                               "there", "warn")))
            if newer:
                self.root.after(60, lambda: (
                    self.refresh_account_list(),
                    self.toast("“" + "”, “".join(newer) + "” was changed by a "
                               "newer SecretSpace — nothing was changed there. "
                               "Update SecretSpace to change it", "warn")))
            return not refused and not newer
        except Exception as e:
            self.toast(f"Save failed: {e}", "error")
            return False

    def finish_moves(self):
        """
        Delete the originals of moved entries whose copy has arrived (moves).
        Returns the vaults that changed.
        """
        arrived = moves.arrived_in(self.account, self.vaults)
        changed = [v for v, data in self.vaults.items()
                   if self.account.can_write(v) and moves.settle(data, arrived)]
        if changed:
            self._save(by_user=False)
        return changed

    def _note_changes(self, file, data, before):
        """Add to ``data``'s change log what differs from the vault as it was
        last written. Never stops a save: a log line is worth less than the
        change it describes."""
        try:
            changelog.record(data, before, self.account.username,
                             self.account.keyset, file.hex, file.fmt)
        except Exception:
            pass

    def _copy(self, text, message, sensitive=False):
        if not text:
            self.toast("Nothing to copy", "warn")
            return
        try:
            (clipboard.copy_secret if sensitive else clipboard.copy)(text)
        except Exception:
            self.toast("Could not access clipboard", "error")
            return
        if sensitive:
            # Auto-clear so a copied password can't be pasted hours later.
            self.toast(f"{message} · clears in {CLIPBOARD_CLEAR_MS // 1000}s")
            # NB: this clears the live clipboard only. copy_secret marks the
            # text so that Windows' clipboard history (Win+V) and cloud sync
            # do not take it; another clipboard manager may ignore that.
            if self._clip_job:
                self.root.after_cancel(self._clip_job)
            self._clip_text = text
            self._clip_job = self.root.after(
                CLIPBOARD_CLEAR_MS, lambda: self._clear_clipboard(text))
        else:
            self.toast(message)

    def _clear_clipboard(self, expected, quiet=False):
        """Clear the clipboard if it still holds the password we put there."""
        self._clip_job = None
        self._clip_text = None
        try:
            if clipboard.paste() == expected:
                clipboard.copy("")
                if not quiet:
                    self.toast("Clipboard cleared")
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Idle auto-lock
    # ------------------------------------------------------------------
    def _mark_activity(self, _=None):
        """Any keystroke or click counts as the user still being here."""
        self._last_activity = time.monotonic()

    def _start_idle_timer(self):
        """
        Begin polling for inactivity. Polling a timestamp every few seconds is
        cheaper than rescheduling an `after` job on every mouse move, and it
        keeps working if a modal dialog is holding the grab.
        """
        self._cancel_idle_timer()
        self._mark_activity()
        # Cached here rather than read from disk on every poll; settings_dialog
        # calls this again whenever the value changes.
        self._autolock_seconds = appconfig.autolock_minutes() * 60
        self._idle_job = self.root.after(IDLE_POLL_MS, self._idle_check)

    def _cancel_idle_timer(self):
        if self._idle_job:
            try:
                self.root.after_cancel(self._idle_job)
            except Exception:
                pass
            self._idle_job = None

    def _idle_check(self):
        self._idle_job = None
        if not self.current_user:
            return
        limit = self._autolock_seconds
        if limit and (time.monotonic() - self._last_activity) >= limit:
            self.lock_vault(auto=True)
            return
        self._idle_job = self.root.after(IDLE_POLL_MS, self._idle_check)

    # ==================================================================
    # Login screen
    # ==================================================================
    def show_login_screen(self):
        self._cancel_lockout_timer()
        self._clear()

        # 5.3.0: the plain window, with the accounts as its one picture --
        # no drawn circles, key or padlock, no card around the form.
        page = ctk.CTkFrame(self.root, fg_color=BG, corner_radius=0)
        page.place(relx=0, rely=0, relwidth=1, relheight=1)
        pad = ctk.CTkFrame(page, fg_color="transparent")
        pad.place(relx=0.5, rely=0.5, anchor="center")
        # The column's width: everything below fills it.
        ctk.CTkFrame(pad, width=LOGIN_WIDTH, height=1,
                     fg_color="transparent").pack()

        brand = ctk.CTkFrame(pad, fg_color="transparent")
        brand.pack(fill="x")
        self._logo(brand, small=True).pack(side="left")
        ctk.CTkLabel(brand, text="SecretSpace", font=F(T.lead, "bold"),
                     text_color=TEXT).pack(side="left", padx=(SP.s, 0))
        ctk.CTkLabel(pad, text="Unlock SecretSpace", font=F(T.display, "bold"),
                     text_color=TEXT, anchor="w").pack(fill="x",
                                                       pady=(SP.xxl, 0))

        users = accounts.list_accounts()
        last = appconfig.load_config().get("last_username", "")
        self._login_user = last if last in users else (users[0] if users else "")
        self._login_tiles = ctk.CTkFrame(pad, fg_color="transparent")
        self._login_tiles.pack(fill="x", pady=(SP.xxl, 0))
        self._draw_login_tiles(users)

        self._pw_label = ctk.CTkLabel(
            pad, text=self._password_label(), font=F(T.label, "semibold"),
            text_color=MUTED, anchor="w")
        self._pw_label.pack(fill="x", pady=(SP.xxl, SP.s))
        pw_row = ctk.CTkFrame(pad, fg_color="transparent")
        pw_row.pack(fill="x")
        pw_row.grid_columnconfigure(0, weight=1)
        self.password_entry = ctk.CTkEntry(
            pw_row, height=48, corner_radius=R.inner, fg_color=INPUT_BG,
            show="•", border_color=BORDER, font=F(T.lead),
            placeholder_text="Master password")
        self.password_entry.grid(row=0, column=0, sticky="ew")
        reveal_btn = ctk.CTkButton(
            pw_row, text="Show", width=72, height=48, corner_radius=R.inner,
            fg_color="transparent", border_width=1, border_color=BORDER,
            hover_color=CARD_HOVER, text_color=TEXT, font=F(T.label))
        reveal_btn.grid(row=0, column=1, padx=(SP.s, 0))

        def toggle_pw():
            if self.password_entry.cget("show"):
                self.password_entry.configure(show="")
                reveal_btn.configure(text="Hide")
            else:
                self.password_entry.configure(show="•")
                reveal_btn.configure(text="Show")
        reveal_btn.configure(command=toggle_pw)

        self.login_error = ctk.CTkLabel(pad, text="", font=F(T.small),
                                        text_color=DANGER, height=20,
                                        wraplength=LOGIN_WIDTH)
        self.login_error.pack(fill="x", pady=(SP.s, SP.s))
        # Only after a wrong password, for an account on a server.
        self.elsewhere_button = ctk.CTkButton(
            pad, text="Changed it on another device?", width=10, height=28,
            command=lambda: account_sync_ui.new_password_dialog(
                self, self._login_user), fg_color="transparent",
            hover_color=CARD_HOVER, text_color=GREEN, font=F(T.body))

        self.unlock_button = self._accent_button(
            pad, self._unlock_text(), self.unlock_vault, width=LOGIN_WIDTH)
        self.unlock_button.configure(height=52, corner_radius=R.inner,
                                     font=F(T.lead, "bold"))
        self.unlock_button.pack(fill="x", pady=(0, SP.l))
        self.hello_button = self._ghost_button(
            pad, HELLO_TEXT, self.unlock_with_hello, width=LOGIN_WIDTH)
        self.hello_button.configure(height=44)
        self._show_hello()

        foot = ctk.CTkFrame(pad, fg_color="transparent")
        foot.pack(fill="x")
        ctk.CTkButton(foot, text="Forgot your master password?",
                      command=lambda: recovery_ui.recover_dialog(
                          self, self._login_user or ""),
                      width=10, height=28, fg_color="transparent",
                      hover_color=CARD_HOVER, text_color=GREEN,
                      font=F(T.body)).pack(side="left")
        ctk.CTkLabel(foot, text=version_string(), font=F(T.body),
                     text_color=MUTED).pack(side="right")

        self.password_entry.bind("<Return>", lambda e: self.unlock_vault())
        self.password_entry.focus()
        # A penalty earned before the app was closed is still in force.
        if self._login_user and lockout.remaining(self._login_user):
            self._begin_lockout(self._login_user,
                                lockout.remaining(self._login_user))

    def _password_label(self):
        return ("Master password for " + _clip(self._login_user, 28)
                if self._login_user else "Master password")

    def _draw_login_tiles(self, users):
        """One card per account on this PC, plus one to add another."""
        for w in self._login_tiles.winfo_children():
            w.destroy()
        for c in range(LOGIN_TILES_PER_ROW):
            self._login_tiles.grid_columnconfigure(c, weight=1, uniform="tile")
        names = list(users) + [None]
        if not users:
            ctk.CTkLabel(self._login_tiles,
                         text="There is no SecretSpace account on this PC "
                              "yet. Add one: a new account, or one you use "
                              "on another device. 2.x vaults come in "
                              "through Import once it is open.",
                         font=F(T.label), text_color=MUTED, anchor="w",
                         justify="left", wraplength=LOGIN_WIDTH).grid(
                row=0, column=0, columnspan=LOGIN_TILES_PER_ROW, sticky="w",
                pady=(0, SP.m))
        first = 1 if not users else 0
        for i, name in enumerate(names):
            tile = self._login_tile(name)
            tile.grid(row=first + i // LOGIN_TILES_PER_ROW,
                      column=i % LOGIN_TILES_PER_ROW, sticky="ew",
                      padx=(0 if i % LOGIN_TILES_PER_ROW == 0 else SP.s, 0),
                      pady=(0 if i < LOGIN_TILES_PER_ROW else SP.m, 0))

    @staticmethod
    def account_status(username):
        """The line under an account on the unlock screen: "Synced 07:31"
        (or "On a server" before its first sync here), or "This PC only".
        From account.json and file times: nothing is decrypted."""
        try:
            server = accounts._read_any_info(username).get("server")
        except Exception:
            return ""
        if not (isinstance(server, dict) and server.get("url")):
            return "This PC only"
        stamp = last_synced(username)
        return synced_text(stamp) if stamp else "On a server"

    def _login_tile(self, name):
        picked = name is not None and name == self._login_user
        if name is None:
            tile = ctk.CTkFrame(self._login_tiles, width=150,
                                height=LOGIN_TILE_HEIGHT,
                                corner_radius=R.row, border_width=1,
                                border_color=BORDER, fg_color="transparent")
            tile.pack_propagate(False)
            top = None                  # its words at the bottom, as the others'
            caption = ctk.CTkLabel(tile, text="Add account", height=22,
                                   font=F(T.lead, "bold"), text_color=TEXT,
                                   anchor="w")
            line = ctk.CTkLabel(tile, text="New, or from a server", height=18,
                                font=F(T.label), text_color=MUTED, anchor="w")
            command = self.add_account_choice
        else:
            tile = ctk.CTkFrame(self._login_tiles, width=150,
                                height=LOGIN_TILE_HEIGHT,
                                corner_radius=R.row,
                                border_width=2 if picked else 1,
                                border_color=GREEN if picked else BORDER,
                                fg_color=SELECTED if picked else CARD)
            tile.pack_propagate(False)
            top = ctk.CTkLabel(tile, text=_initials(name), width=40, height=40,
                               corner_radius=R.button,
                               fg_color=GREEN if picked else CARD_HOVER,
                               text_color=ON_ACCENT if picked else TEXT,
                               font=F(T.label, "bold"))
            caption = ctk.CTkLabel(tile, text=_clip(name, 14), height=22,
                                   font=F(T.lead, "bold"), text_color=TEXT,
                                   anchor="w")
            line = ctk.CTkLabel(tile, text=self.account_status(name),
                                height=18, font=F(T.label), text_color=MUTED,
                                anchor="w")
            command = lambda: self._pick_login_user(name)
        if top is not None:
            top.pack(anchor="nw", padx=SP.l, pady=(SP.l, 0))
        line.pack(side="bottom", fill="x", padx=SP.l, pady=(0, SP.l))
        caption.pack(side="bottom", fill="x", padx=SP.l)
        tile.caption = caption
        for w in (tile, top, caption, line):
            if w is not None:
                w.bind("<Button-1>", lambda e: command())
        if name is not None and len(name) > 14:
            Tooltip(tile, name)
        return tile

    def add_account_choice(self):
        """The Add account card: a new account, or one from a server."""
        dialogs.add_account_choice(self)

    def _pick_login_user(self, name):
        self._login_user = name
        self._draw_login_tiles(accounts.list_accounts())
        self._pw_label.configure(text=self._password_label())
        self._show_hello()
        self.elsewhere_button.pack_forget()
        self._cancel_lockout_timer()
        wait = lockout.remaining(name)
        if wait:
            self._begin_lockout(name, wait)
        else:
            self.unlock_button.configure(state="normal",
                                         text=self._unlock_text())
            self._login_error("")
        self.password_entry.focus()

    def _show_hello(self):
        """The Hello button, only where it can open the picked account."""
        self.hello_button.pack_forget()
        if hello.can_unlock(self._login_user):
            self.hello_button.pack(fill="x", pady=(0, SP.l),
                                   after=self.unlock_button)

    def _offer_elsewhere(self, username):
        """A wrong master password may be the one from before: it was
        changed on another device, and this PC has not heard of it."""
        self.elsewhere_button.pack_forget()
        if accounts.server_of(username):
            self.elsewhere_button.pack(pady=(0, SP.s), after=self.login_error)

    def forget_hello(self, username):
        hello.forget(username)

    def hello_setting(self, parent, hint):
        hello_ui.setting(self, parent, hint)

    def _unlock_text(self):
        # The account is named above the field ("Master password for ...").
        return "Unlock"

    def _begin_lockout(self, username, seconds):
        """Disable unlocking and tick down the remaining wait."""
        self._cancel_lockout_timer()

        def tick():
            left = lockout.remaining(username)
            if left <= 0:
                self._lockout_job = None
                try:
                    self.unlock_button.configure(state="normal",
                                                 text=self._unlock_text())
                    self._login_error("")
                except Exception:
                    pass
                return
            try:
                self.unlock_button.configure(state="disabled",
                                             text=f"Locked ({left}s)")
                self._login_error(
                    f"Too many attempts. Try again in {left} second(s).")
            except Exception:
                self._lockout_job = None
                return
            self._lockout_job = self.root.after(1000, tick)

        tick()

    def _cancel_lockout_timer(self):
        if self._lockout_job:
            try:
                self.root.after_cancel(self._lockout_job)
            except Exception:
                pass
            self._lockout_job = None

    def _login_error(self, msg):
        self.login_error.configure(text=msg)

    # What keeps other programs from writing to the open account
    # (account_lock), and whether this window is one of its holders.
    _hold = None
    _holding = False

    # Answers AI agents while the account is open (ai_ui).
    ai_guard = None
    # Answers the browsers (browser_ui): made at the first unlock, kept
    # while the app runs -- also locked, when a request asks to unlock.
    browser_guard = None

    def _close_ai(self):
        guard, self.ai_guard = self.ai_guard, None
        if guard is not None:
            guard.close()

    def _hold_account(self, username):
        """Hold the account until it is locked. False: it is open in another
        window, or the command line is working in it."""
        hold = self._hold
        if hold is not None and hold.username == username and (
                self._holding or hold.retain()):
            self._holding = True        # (a sync from before still had it)
            return True
        self._release_account()
        try:
            self._hold = account_lock.take(username, wait=3)
        except account_lock.Busy:
            return False
        self._holding = True
        return True

    def _release_account(self):
        # A sync that is still running keeps its own hold until it is done.
        if self._holding:
            self._holding = False
            self._hold.release()

    # One Hello window at a time.
    _hello_asking = False

    def unlock_with_hello(self):
        username = self._login_user
        if self._hello_asking or not hello.can_unlock(username):
            return
        wait = lockout.remaining(username)
        if wait:
            self._begin_lockout(username, wait)
            return
        session, button = self._session, self.hello_button
        self._hello_asking = True
        self._login_error("")
        button.configure(state="disabled", text="Waiting for Windows Hello…")

        def current():
            """Still at the login screen it was pressed on?"""
            self._hello_asking = False
            if not button.winfo_exists():
                return False
            button.configure(state="normal", text=HELLO_TEXT)
            return (self.account is None and self._session == session
                    and self._login_user == username)

        def done(password):
            if current():
                self.unlock_vault(password=password)

        def failed(error):
            if current() and not isinstance(error, hello.Cancelled):
                self._login_error(
                    (str(error) if isinstance(error, hello.Failed) else
                     "Windows Hello did not work.") +
                    " Your master password opens the account.")

        window = hello.window_of(button)
        sync_ui._in_background(
            self, lambda: hello.password_for(username, window), done, failed)

    def unlock_vault(self, secret_key_text=None, password=None):
        username = self._login_user
        if username and not self._hold_account(username):
            self._login_error("This account is in use: open in another "
                              "SecretSpace window, or by the command line.")
            return
        self._unlock_vault(secret_key_text, password)
        if self.account is None:
            self._release_account()

    def _unlock_vault(self, secret_key_text=None, password=None):
        # ``password``: the one Windows Hello gave back.
        username = self._login_user
        master_password = password or self.password_entry.get()
        if not username:
            self._login_error("Create an account first.")
            return
        if not master_password:
            self._login_error("Enter the master password.")
            return

        wait = lockout.remaining(username)
        if wait:
            self._begin_lockout(username, wait)
            return
        # Load first and only switch screens once it has succeeded. Doing the
        # two together meant a failure inside show_main_window() was caught by
        # the handler below, which then wrote to a login widget that
        # show_main_window()'s _clear() had already destroyed.
        converted = False
        try:
            try:
                try:
                    account = accounts.unlock(username, master_password,
                                              secret_key_text)
                except accounts.SealedInfoDamaged:
                    # The password was right. Said here, and only the user
                    # may go on without the contacts and vault names.
                    if not dialogs.ask_forget_sealed(self, username):
                        return
                    account = accounts.unlock(username, master_password,
                                              secret_key_text,
                                              forget_sealed=True)
            except accounts.NeedsConversion:
                # An account from SecretSpace 3: the password was right. It
                # is converted to the current format, if the user agrees --
                # this version does not use it as it is.
                if not conversion_ui.ask_conversion(self, username):
                    return
                account = accounts.convert(username, master_password,
                                           secret_key_text)
                converted = True
            loaded = account.load_vault()
        except accounts.SecretKeyNeeded:
            # A new PC, or another Windows user: the Secret Key is asked for
            # once, from the Emergency Kit, then kept on this device.
            typed = dialogs.ask_secret_key(self, username)
            if typed:
                self.unlock_vault(secret_key_text=typed, password=password)
            return
        except FileNotFoundError:
            self._login_error("No account found with that name.")
            return
        except ValueError as e:
            msg = str(e)
            if not (isinstance(e, CryptoError)
                    and msg.startswith("Wrong master password")):
                self._login_error(msg)    # a real file problem, not a typo
                return
            if password and not secret_key_text:
                # Changed since the lock; nobody mistyped anything.
                hello.forget(username)
                self._show_hello()
                self._login_error("The master password was changed. Enter "
                                  "the new one.")
                return
            self._offer_elsewhere(username)
            wait = lockout.record_failure(username)
            if wait:
                self._begin_lockout(username, wait)
            else:
                left = lockout.FREE_ATTEMPTS - lockout.failures(username)
                self._login_error(("Incorrect master password or Secret Key."
                                   if secret_key_text else
                                   "Incorrect master password.") +
                                  (f" {left} attempt(s) before a delay."
                                   if left else ""))
            return
        except Exception as e:
            self._login_error(str(e))
            return

        lockout.reset(username)
        self.open_account(account, loaded, master_password)
        if converted:
            self.toast("Account converted to the new format")
            # The recovery copy opens only with the 12 words: ask for them
            # once, now that the account is open.
            self.root.after(700, lambda: conversion_ui.offer_recovery_conversion(self))
        elif secret_key_text:
            self.toast("Secret Key saved on this PC — it won't be asked "
                       "for again here")

    def open_account(self, account, loaded, master_password):
        """After an unlock or a new account: the main window."""
        if not self._hold_account(account.username):
            self.toast("This account is in use: open in another SecretSpace "
                       "window, or by the command line", "error")
            return
        hello.forget(account.username)
        self._session += 1
        self.account = account
        self._synced_at = None
        self.vaults, self._saved, self._written = {}, {}, {}
        self.vault_filter = None
        self.vaults[account.personal_id] = loaded
        self._note_written(account.personal_id, loaded)
        unreadable = self.load_vaults()             # and every other one
        self.master_password = master_password
        self.current_user = account.username
        appconfig.save_config(last_username=account.username)

        # Archived entries past the keep-for limit (Settings), in every vault
        # this account may change.
        purged = sum(auto_purge_archive(data)
                     for vault_id, data in self.vaults.items()
                     if account.can_write(vault_id))
        if purged:
            self._save()
        self.finish_moves()

        self.show_main_window()
        self._close_ai()
        self.ai_guard = ai_ui.Guard(self)
        self.ai_guard.refresh()
        if self.browser_guard is None:
            self.browser_guard = browser_ui.Guard(self)
        self.browser_guard.opened()
        newer = [v for v in self.vaults if account.needs_newer_app(v)]
        if newer:
            self.toast("Read only here: “" + "”, “".join(
                self.vault_name(v) for v in newer) + "” — update to " +
                account.newer_app_text(newer[0]) + " to change it", "warn")
        if unreadable:
            self.toast("Could not read the vault “" + "”, “".join(unreadable) +
                       "” on this PC — sync to fetch it again", "error")
        if purged:
            self.toast(f"Deleted {purged} archived "
                       f"entr{'y' if purged == 1 else 'ies'} older than "
                       f"{archive_purge_days(self.vault)} days", "warn")
        self._sync_after_unlock()

    def _sync_after_unlock(self):
        """
        Settings -> Sync -> "Sync when I unlock", off by default; without
        it, the membership check alone (always). Started a
        moment after the main window is up, so the window draws first; a
        server that cannot be reached is a warning, not an error -- the vault
        is open and usable either way.
        """
        account = getattr(self, "account", None)
        if not (account_sync.sync_on_unlock(account) if account
                else sync_client.sync_on_unlock(self.vault)):
            waiting = getattr(self, "auto_sync", None)
            if waiting is not None:
                waiting.unlocked()      # "Sync after every change"
            if account is not None and account.server:
                # Always, setting or not (owner, 2026-11-30): a vault this
                # account was removed from goes now, not at the next Sync.
                session = self._session
                self.root.after(400, lambda: self._session == session
                                and account_sync_ui.check_membership(self))
            return
        session = self._session

        def go():
            if self._session == session and self.vault is not None:
                self.sync_now(offline_hint="Not synced — the server can't be "
                                           "reached. Press Sync once you "
                                           "are connected.")

        self.root.after(400, go)


    # ==================================================================
    # Main window
    # ==================================================================
    def _nav_button(self, parent, text, command):
        """A quiet item of the side bar: its name only."""
        return ctk.CTkButton(
            parent, text=text, command=command, height=34, corner_radius=R.small,
            fg_color="transparent", hover_color=CARD_HOVER, anchor="w",
            text_color=MUTED, font=F(T.body))

    @staticmethod
    def _rule(parent):
        """A one-pixel line between the main window's columns."""
        return ctk.CTkFrame(parent, width=1, height=1, corner_radius=0,
                            fg_color=BORDER)

    def show_main_window(self):
        self._clear()
        self.root.grid_columnconfigure(0, weight=1)
        self.root.grid_rowconfigure(1, weight=1)

        # Three columns, edge to edge, a line between them: the vaults, the
        # entries of the one picked, and the selected entry (5.3.0).
        shell = ctk.CTkFrame(self.root, fg_color=BG, corner_radius=0)
        shell.grid(row=1, column=0, sticky="nsew")
        self.main_shell = shell
        shell.grid_rowconfigure(0, weight=1)
        shell.grid_columnconfigure(2, weight=1, minsize=LIST_MIN_WIDTH)
        shell.grid_columnconfigure(4, weight=3, minsize=DETAIL_MIN_WIDTH)
        self._rule(shell).grid(row=0, column=1, sticky="ns")
        self._rule(shell).grid(row=0, column=3, sticky="ns")

        # ---- side bar ----
        side = ctk.CTkFrame(shell, fg_color="transparent", width=SIDE_WIDTH,
                            corner_radius=0)
        side.grid(row=0, column=0, sticky="ns")
        side.pack_propagate(False)

        brand = ctk.CTkFrame(side, fg_color="transparent")
        brand.pack(fill="x", padx=SP.xl, pady=(SP.xl, SP.l))
        self._logo(brand, small=True).pack(side="left")
        ctk.CTkLabel(brand, text="SecretSpace", font=F(T.heading, "bold"),
                     text_color=TEXT).pack(side="left", padx=(SP.s, 0))

        # Which vault the list shows. New entries go to the one picked.
        self.vault_menu = VaultNav(side, self._on_vault_pick)
        self.vault_menu.frame.pack(fill="x", padx=SP.m)
        manage = self._nav_button(side, "Manage vaults…", self.vaults_dialog)
        manage.pack(fill="x", padx=SP.m, pady=(SP.xs, 0))
        Tooltip(manage, "Add, rename, share or delete vaults")

        # Bottom up: the account and Lock, then the places you go
        # occasionally, as quiet words.
        lock = ctk.CTkButton(
            side, text="Lock", command=self.lock_vault, height=36,
            corner_radius=R.small, fg_color="transparent", border_width=1,
            border_color=BORDER, hover_color=CARD_HOVER, text_color=TEXT,
            font=F(T.label))
        lock.pack(side="bottom", fill="x", padx=SP.xl, pady=(SP.xs, SP.xl))
        Tooltip(lock, "Lock the account and sign out")
        me = ctk.CTkFrame(side, fg_color="transparent")
        me.pack(side="bottom", fill="x", padx=SP.m)
        me.grid_columnconfigure(0, weight=1)
        name = ctk.CTkLabel(me, text=_clip(self.current_user, 14), height=24,
                            font=F(T.body, "bold"), text_color=TEXT, anchor="w")
        name.grid(row=0, column=0, sticky="w", padx=(SP.s, 0), pady=SP.s)
        Tooltip(name, "The account you unlocked. Lock to switch to another.")
        self.sync_status = ctk.CTkButton(
            me, text=self._sync_status_text(), command=self.sync_now, width=10,
            height=28, corner_radius=R.small, fg_color="transparent",
            hover_color=CARD_HOVER, text_color=MUTED, font=F(T.label))
        self.sync_status.grid(row=0, column=1, sticky="e")
        Tooltip(self.sync_status, "Sync this account with its server now "
                                  "(Settings → Sync and server)")
        self._rule(side).pack(side="bottom", fill="x", padx=SP.m,
                              pady=(SP.s, 0))

        gear = self._nav_button(side, "Settings", self.settings_dialog)
        gear.pack(side="bottom", fill="x", padx=SP.m)
        imp = self._nav_button(side, "Import", self.import_dialog)
        imp.pack(side="bottom", fill="x", padx=SP.m)
        Tooltip(imp, "Import a 2.x vault, or a CSV or JSON file")
        gen = self._nav_button(side, "Password generator",
                               self.generator_dialog)
        gen.pack(side="bottom", fill="x", padx=SP.m)
        Tooltip(gen, "Make a strong password")
        # The archive: somewhere you go occasionally; its count tells you
        # there is something in it.
        self.archive_btn = self._nav_button(side, "Archive",
                                            self.archive_dialog)
        self.archive_btn.pack(side="bottom", fill="x", padx=SP.m)
        Tooltip(self.archive_btn, "Entries you removed, kept so they can be "
                                  "restored")

        # ---- the entries ----
        left = ctk.CTkFrame(shell, fg_color="transparent", corner_radius=0,
                            width=LIST_MIN_WIDTH)
        left.grid(row=0, column=2, sticky="nsew")
        left.grid_rowconfigure(2, weight=1)
        left.grid_columnconfigure(0, weight=1)

        top = ctk.CTkFrame(left, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=SP.l, pady=(SP.xl, SP.m))
        top.grid_columnconfigure(0, weight=1)
        self.search_entry = ctk.CTkEntry(
            top, height=40, corner_radius=R.button, fg_color=INPUT_BG,
            border_width=1, border_color=BORDER, font=F(T.body),
            placeholder_text="Search   (Ctrl+F)")
        self.search_entry.grid(row=0, column=0, sticky="ew")
        self.search_entry.bind("<KeyRelease>", self._on_search)
        add = ctk.CTkButton(
            top, text="Add", command=self.add_account_dialog, width=64,
            height=40, corner_radius=R.button, fg_color=GREEN,
            hover_color=GREEN_HOVER, text_color=ON_ACCENT,
            font=F(T.body, "bold"))
        add.grid(row=0, column=1, padx=(SP.s, 0))
        Tooltip(add, "Add an entry")

        info = ctk.CTkFrame(left, fg_color="transparent")
        info.grid(row=1, column=0, sticky="ew", padx=SP.l, pady=(0, SP.xs))
        self.all_chip = ctk.CTkLabel(info, text="", font=F(T.label),
                                     text_color=MUTED, height=24)
        self.all_chip.pack(side="left")
        sort_menu = ctk.CTkOptionMenu(
            info, width=150, height=26, corner_radius=R.small,
            values=[SORT_LABELS[o] for o in SORT_ORDERS],
            fg_color=BG, button_color=BG,
            button_hover_color=CARD_HOVER, text_color=MUTED, font=F(T.label),
            dropdown_fg_color=CARD, dropdown_hover_color=CARD_HOVER,
            dropdown_text_color=TEXT, anchor="e", command=self._on_sort)
        sort_menu.set(SORT_LABELS[self.sort_order])
        sort_menu.pack(side="right")

        # A dense list: rows edge to edge with a hairline under each. Only
        # the rows on screen are built (entry_list).
        self.entry_list = EntryList(left, self._row_view, self._select,
                                    on_type=self._type_to_search)
        self.entry_list.frame.grid(row=2, column=0, sticky="nsew")

        # The open entry, straight on the window colour. It asks for no
        # width of its own: its column decides, and its header wraps.
        self.detail = ctk.CTkFrame(shell, fg_color=BG, corner_radius=0,
                                   width=DETAIL_MIN_WIDTH)
        self.detail.grid(row=0, column=4, sticky="nsew")
        self.detail.pack_propagate(False)

        self.refresh_account_list()
        self._start_idle_timer()

    # ------------------------------------------------------------------
    # The account's sync line in the side bar
    # ------------------------------------------------------------------
    def _sync_status_text(self):
        account = getattr(self, "account", None)
        if account is None or not account.server:
            return "This PC only"
        if self.auto_sync.status:
            return self.auto_sync.status
        return synced_text(self._synced_at or last_synced(account.username))

    def sync_finished(self, kind):
        """Called by every sync at its end (sync_ui._finish): one that went
        through moves the side bar's "Synced" time on."""
        if kind == "info":
            self._synced_at = time.time()
        self.show_sync_status()

    def show_sync_status(self):
        if self.sync_status is not None and self.sync_status.winfo_exists():
            text = self._sync_status_text()
            self.sync_status.configure(text=text,
                                       height=40 if "\n" in text else 28)

    def _type_to_search(self, char):
        """A letter typed in the list goes on in the search box."""
        if self.search_entry is not None and self.search_entry.winfo_exists():
            self.search_entry.focus()
            self.search_entry.insert("end", char)
            self._on_search()

    def _focus_search(self, _=None):
        if self.search_entry is not None and self.search_entry.winfo_exists():
            self.search_entry.focus()
            return "break"

    def _on_search(self, _=None):
        # Every keystroke lands here, so filter once typing pauses rather
        # than re-gridding the whole list per letter.
        if self._search_job:
            self.root.after_cancel(self._search_job)
        self._search_job = self.root.after(SEARCH_DEBOUNCE_MS,
                                           self._apply_search)

    def _apply_search(self):
        self._search_job = None
        query = self.search_entry.get()
        if query != self.search_query:
            self.search_query = query
            self.refresh_account_list()

    def _on_sort(self, label):
        for order, text in SORT_LABELS.items():
            if text == label:
                self.sort_order = order
                appconfig.save_config(sort_order=order)
                break
        self.refresh_account_list()

    def _on_vault_pick(self, label):
        picked = None
        for vault_id in self.vaults:
            if self.vault_name(vault_id) == label:
                picked = vault_id
        self.vault_filter = None if label == ALL_VAULTS else picked
        self.refresh_account_list(top=True)

    def _refresh_vault_menu(self):
        if self.vault_menu is None or not self.vault_menu.winfo_exists():
            return
        names = [self.vault_name(v) for v in self.vaults]
        notes, everything = {}, 0
        for vault_id, name in zip(self.vaults, names):
            count = len(active_accounts(self.vaults[vault_id]))
            everything += count
            notes[name] = (f"shared · {count}"
                           if self.account.is_shared(vault_id) else str(count))
        notes[ALL_VAULTS] = str(everything)
        dots = {name: self.vault_colour(v) for v, name in zip(self.vaults, names)}
        # One vault needs no "all of them".
        self.vault_menu.configure(
            values=names if len(names) < 2 else [ALL_VAULTS] + names,
            notes=notes, dots=dots)
        self.vault_menu.set(self.vault_name(self.vault_filter)
                            if self.vault_filter in self.vaults
                            else (ALL_VAULTS if len(names) > 1 else names[0]))

    def vault_colour(self, vault_id):
        """The vault's dot colour (theme.vault_dot)."""
        personal = vault_id == getattr(self.account, "personal_id", None)
        return vault_dot(vault_id, personal=personal)

    def _row_label(self, acc):
        """The vault's name on a row -- only where rows of several vaults
        are mixed."""
        if self.vault_filter in self.vaults or len(self.vaults) < 2:
            return ""
        return self.vault_name(self._entry_vault.get(acc["id"]))

    def _row_shared(self, acc):
        """Is anyone else in this entry's vault?"""
        return self.account.is_shared(self._entry_vault.get(acc["id"]))

    def _row_where(self, acc):
        """The vault's name a row holds (shown or not): there is one only
        when the account has several vaults."""
        if len(self.vaults) < 2:
            return ""
        return self.vault_name(self._entry_vault.get(acc["id"]))

    def refresh_after_sync(self):
        """After a sync, which nobody may have asked for: the open entry is
        drawn again only when it changed, so a password shown stays shown
        and the pane stays where it was scrolled to."""
        self.refresh_account_list(keep_detail=True)

    def _detail_mark(self):
        """Everything the details pane shows, to compare."""
        acc = self._selected_entry()
        if acc is None:
            return None
        home = self._entry_vault.get(acc["id"])
        return self._content_mark([
            acc, self.vault_name(home), len(self.vaults),
            self.account.is_shared(home), self.account.can_write(home)])

    def refresh_account_list(self, top=False, keep_detail=False):
        """List the entries again (after a change, a search, a sort, a
        vault picked). Builds no row: the list's rows show whatever entries
        are on screen. ``top``: start at the top (another vault).
        ``keep_detail``: see refresh_after_sync."""
        self._refresh_vault_menu()

        accounts, stored = [], 0
        self._entry_vault = {}
        scope = self.scope_ids()
        for vault_id in scope:
            data = self.vaults[vault_id]
            stored += len(data["accounts"])
            for a in active_accounts(data):
                accounts.append(a)
                self._entry_vault[a["id"]] = vault_id
        total = len(accounts)
        archived = stored - total
        q = self.search_query.strip().lower()
        if q:
            accounts = [a for a in accounts
                        if q in a["site"].lower() or q in a["username"].lower()
                        or q in a.get("url", "").lower()]
        accounts = sort_accounts(accounts, self.sort_order)

        self.all_chip.configure(
            text=f"{total} entr{'y' if total == 1 else 'ies'}")
        self.archive_btn.configure(text=f"Archive  {archived}" if archived
                                   else "Archive")

        # Keep the selected entry while it is still listed; otherwise show
        # the first one, so the details pane is never stale.
        if self._selected_id not in {a["id"] for a in accounts}:
            self._selected_id = accounts[0]["id"] if accounts else None

        if not keep_detail or self._shown is None \
                or self._shown != self._detail_mark():
            self._show_detail()
        if not accounts:
            self.entry_list.show_empty(
                lambda parent: self._empty_state(parent, filtered=bool(q)))
        else:
            self.entry_list.set_items(accounts, self._selected_id, top=top)

    def _empty_state(self, parent, filtered):
        """The box an empty list shows (the list places it)."""
        box = ctk.CTkFrame(parent, fg_color="transparent")
        if filtered:
            ctk.CTkLabel(box, text="No matching accounts", font=F(T.heading, "bold"),
                         text_color=TEXT).pack()
            ctk.CTkLabel(box, text="Try a different search term.", font=F(T.label),
                         text_color=MUTED).pack(pady=(SP.xs, 0))
        else:
            ctk.CTkLabel(box, text="Your vault is empty", font=F(T.heading, "bold"),
                         text_color=TEXT).pack()
            ctk.CTkLabel(box, text="Add your first login to get started.",
                         font=F(T.label), text_color=MUTED).pack(pady=(SP.xs, SP.l))
            self._ghost_button(box, "Import from file",
                               self.import_dialog, width=170).pack()
        return box

    def _row_view(self, acc):
        """What an entry's row shows: (site, the line under it, when it
        changed, its vault's name, whether that name is shown, the vault's
        dot colour)."""
        subtitle = acc["username"] or "—"
        extras = [name for name, key in (("2FA", "totp"), ("note", "notes"))
                  if acc.get(key)]
        if self._row_shared(acc):
            extras.insert(0, "shared")
        subtitle = _clip(subtitle, 30 if not extras else 22)
        if extras:
            subtitle += "  ·  " + " · ".join(extras)
        where = self._row_where(acc)
        return (_clip(acc["site"], 30), subtitle,
                history_ui.short_when(acc.get("updated_at", "")),
                _clip(where, 16) if where else "", bool(self._row_label(acc)),
                self.vault_colour(self._entry_vault.get(acc["id"])))

    def _select(self, eid):
        self._selected_id = eid
        # Only the rows whose colour changes are painted again.
        if self.entry_list is not None:
            self.entry_list.select(eid)
        self._show_detail()

    # ------------------------------------------------------------------
    # Details pane
    # ------------------------------------------------------------------
    def _selected_entry(self):
        if self._selected_id is None or self.vault is None:
            return None
        for data in self.scope_vaults():
            for acc in active_accounts(data):
                if acc["id"] == self._selected_id:
                    return acc
        return None

    def _cancel_totp(self):
        if self._totp_job:
            try:
                self.root.after_cancel(self._totp_job)
            except Exception:
                pass
            self._totp_job = None

    def _cancel_reveal(self):
        # A shown 2FA code goes with it: leaving the entry hides the code,
        # and the next look asks for the master password again.
        self._cancel_totp()
        if self._reveal_job:
            try:
                self.root.after_cancel(self._reveal_job)
            except Exception:
                pass
            self._reveal_job = None

    def _show_detail(self):
        self._cancel_reveal()
        self._header_relayout = None
        for w in self.detail.winfo_children():
            w.destroy()
        acc = self._selected_entry()
        self._shown = self._detail_mark()
        if acc is None:
            box = ctk.CTkFrame(self.detail, fg_color="transparent")
            box.place(relx=0.5, rely=0.5, anchor="center")
            ctk.CTkLabel(box, text="Nothing selected", font=F(T.heading, "bold"),
                         text_color=TEXT).pack()
            ctk.CTkLabel(box, text="Pick an entry on the left, or add one.",
                         font=F(T.label), text_color=MUTED).pack(pady=(SP.xs, 0))
            return

        self._detail_header(acc)

        body = ctk.CTkScrollableFrame(self.detail, fg_color=BG,
                                      corner_radius=0)
        body.pack(fill="both", expand=True, padx=(SP.l, SP.xs),
                  pady=(0, SP.l))

        # The fields in one panel, a row each: label, value, its buttons.
        panel = ctk.CTkFrame(body, fg_color=CARD, corner_radius=R.row,
                             border_width=1, border_color=BORDER)
        panel.pack(fill="x", padx=(SP.m, SP.m), pady=(SP.xs, 0))
        panel.rows = 0
        self._username_box(panel, acc)
        # An entry may have no password (SEC-44): then no Password row,
        # as there is no Address row without an address, and no Strength.
        if acc.get("password"):
            self._password_box(panel, acc)
        if acc.get("url"):
            self._web_box(panel, acc)
        if acc.get("totp"):
            self._totp_box(panel, acc)
        if acc.get("password"):
            self._strength_row(panel, acc["password"])

        # Notes and History, side by side; an unfolded history takes the
        # whole width under them.
        lower = ctk.CTkFrame(body, fg_color="transparent")
        lower.pack(fill="x", padx=(SP.m, SP.m), pady=(SP.l, SP.l))
        lower.grid_columnconfigure((0, 1), weight=1, uniform="lower")
        notes = self._card(lower, "Notes")
        notes.grid(row=0, column=0, sticky="nsew", padx=(0, SP.s))
        text = ctk.CTkLabel(notes, text=acc.get("notes") or "No notes.",
                            font=F(T.body),
                            text_color=TEXT if acc.get("notes") else MUTED,
                            wraplength=240, justify="left", anchor="w")
        text.pack(anchor="w", fill="x", padx=SP.l, pady=(0, SP.l))
        _fit_text(notes, text, 2 * SP.l)

        count = len(acc.get("history") or [])
        history = self._card(lower, "History")
        history.grid(row=0, column=1, sticky="nsew", padx=(SP.s, 0))
        self._history_section(history, acc, count, lower, notes)

    def _card(self, parent, title):
        """A panel of the open entry with its heading in bold."""
        card = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=R.row,
                            border_width=1, border_color=BORDER)
        ctk.CTkLabel(card, text=title, font=F(T.body, "bold"), height=22,
                     text_color=TEXT, anchor="w").pack(
            anchor="w", fill="x", padx=SP.l, pady=(SP.l, SP.xs))
        return card

    def _header_button(self, parent, text, command, accent=False):
        return ctk.CTkButton(
            parent, text=text, command=command, width=10, height=38,
            corner_radius=R.button,
            fg_color=GREEN if accent else "transparent",
            hover_color=GREEN_HOVER if accent else CARD_HOVER,
            border_width=0 if accent else 1, border_color=BORDER,
            text_color=ON_ACCENT if accent else TEXT,
            font=F(T.body, "bold" if accent else "normal"))

    def _meta_line(self, acc):
        """The one quiet line under the name: "Personal · changed today
        07:29" (the vault only when there are several)."""
        home = self._entry_vault.get(acc["id"])
        parts = []
        if len(self.vaults) > 1:
            parts.append(_clip(self.vault_name(home), 28))
        changed = acc.get("updated_at")
        if changed:
            when = "changed " + history_ui.changed_when(changed)
            # In a vault other people are in, a change has a name.
            if acc.get("updated_by") and self.account.is_shared(home):
                when += " by " + _clip(acc["updated_by"], 24)
            parts.append(when)
        if self.account.is_shared(home):
            parts.append("shared")
        line = " · ".join(parts)
        return line[:1].upper() + line[1:]

    def _detail_header(self, acc):
        """
        The name in bold, one quiet line under it, and the buttons: Edit and
        Archive (Copy password moved into the Password row, SEC-38). At the
        right of the name while it has room, else under it -- the name wraps
        and is never cut off (5.3.0).
        """
        head = ctk.CTkFrame(self.detail, fg_color="transparent")
        head.pack(fill="x", padx=SP.dialog, pady=(SP.dialog, SP.xl))
        head.grid_columnconfigure(0, weight=1)
        title_font = F(T.title, "bold")
        title = ctk.CTkLabel(head, text=acc["site"], font=title_font,
                             text_color=TEXT, anchor="w", justify="left")
        title.grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(head, text=self._meta_line(acc), font=F(T.body),
                     text_color=MUTED, anchor="w", justify="left",
                     height=22).grid(row=1, column=0, sticky="w",
                                     pady=(SP.xs, 0))
        actions = ctk.CTkFrame(head, fg_color="transparent")
        if self.entry_writable(acc["id"]):
            self._header_button(actions, "Edit",
                                lambda: self.account_dialog(acc)).pack(
                side="left", padx=(0, SP.s))
            arch = self._header_button(actions, "Archive",
                                       lambda: self._archive_account(acc))
            arch.pack(side="left")
            Tooltip(arch, "Move to archive — restorable, and it still syncs "
                          "the removal to your other PCs")
        else:
            only = ctk.CTkLabel(actions, text="Read only", font=F(T.label),
                                text_color=MUTED, fg_color=CARD,
                                corner_radius=R.small, width=92, height=38)
            only.pack(side="left")
            Tooltip(only, self.read_only_reason(acc["id"]) +
                    ": you can see and copy")
        # The name's width on one line, in pixels (the font is unscaled).
        natural = title_font.measure(acc["site"])
        state = {"where": None, "wrap": None}

        def relayout(width=None):
            """Lay the header out for ``width`` pixels (its own, by default)."""
            if not title.winfo_exists():
                return
            width = width or head.winfo_width()
            if width <= 1:
                return
            scale = title._get_widget_scaling()
            where, room = header_layout(
                width, natural * scale, actions.winfo_reqwidth(),
                round(SP.l * scale), round(HEADER_MIN_TITLE * scale))
            if where != state["where"]:
                state["where"] = where
                actions.grid_forget()
                if where == "beside":
                    actions.grid(row=0, column=1, rowspan=2, sticky="ne",
                                 padx=(SP.l, 0))
                else:
                    actions.grid(row=2, column=0, columnspan=2, sticky="w",
                                 pady=(SP.m, 0))
            wrap = max(40, int(room / scale))
            if wrap != state["wrap"]:
                state["wrap"] = wrap
                title.configure(wraplength=wrap)

        actions.grid(row=0, column=1, rowspan=2, sticky="ne", padx=(SP.l, 0))
        state["where"] = "beside"
        head.bind("<Configure>", lambda e: relayout(e.width), add="+")
        # For the tests: a withdrawn window is never given a width.
        self._header_relayout = relayout
        self._header_actions = actions
        self._header_title = title

    def _history_section(self, card, acc, count, lower, notes):
        """
        The earlier versions, folded: each is a row of labels and buttons
        (~25 widgets), so ten of them made opening an entry slow. They are
        built when asked for, and stay open for this entry until another is
        picked (a Revert or a Clear rebuilds the pane with them open). Open,
        the History card takes the whole width under Notes.
        """
        if not count:
            self._history_open = None
            text = ctk.CTkLabel(card, text="No earlier versions yet. Each edit "
                                           "keeps the one it replaces.",
                                font=F(T.body), text_color=MUTED,
                                wraplength=240, justify="left", anchor="w")
            text.pack(anchor="w", fill="x", padx=SP.l, pady=(0, SP.l))
            _fit_text(card, text, 2 * SP.l)
            return

        def show():
            self._history_open = acc["id"]
            for w in folded:
                w.destroy()
            notes.grid_configure(columnspan=2, padx=0)
            card.grid_configure(row=1, column=0, columnspan=2, padx=0,
                                pady=(SP.l, 0))
            history_ui.panel(self, card, acc, bare=True).pack(
                fill="x", padx=SP.s, pady=(0, SP.m))

        folded = []
        if self._history_open == acc["id"]:
            return show()
        self._history_open = None
        line = ctk.CTkLabel(
            card, text=f"{count} earlier version{'s' if count != 1 else ''}, "
                       f"newest first. The last {vault.HISTORY_LIMIT} are kept.",
            font=F(T.body), text_color=MUTED, wraplength=240, justify="left",
            anchor="w")
        line.pack(anchor="w", fill="x", padx=SP.l)
        _fit_text(card, line, 2 * SP.l)
        button = self._small_button(card, f"Show history ({count})", show,
                                    width=150)
        button.pack(anchor="w", padx=SP.l, pady=(SP.m, SP.l))
        folded += [line, button]

    def _field_box(self, panel, label):
        """
        One row of the open entry's field panel, under a line when it is
        not the first: its label (quiet) in column 0. The value goes in
        column 1, a note in 2, the buttons from 3 on.
        """
        if panel.rows:
            ctk.CTkFrame(panel, height=1, corner_radius=0,
                         fg_color=CARD_LINE).pack(fill="x", padx=SP.hair)
        panel.rows += 1
        row = ctk.CTkFrame(panel, fg_color="transparent")
        row.pack(fill="x", padx=SP.l, pady=SP.m)
        row.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(row, text=label, width=FIELD_LABEL_WIDTH, height=32,
                     anchor="w", font=F(T.label), text_color=MUTED).grid(
            row=0, column=0, sticky="w")
        return row

    def _small_button(self, parent, text, command, accent=False, width=60):
        return ctk.CTkButton(
            parent, text=text, command=command, width=width, height=32,
            corner_radius=R.small,
            fg_color=GREEN if accent else "transparent",
            hover_color=GREEN_HOVER if accent else CARD_HOVER,
            border_width=0 if accent else 1, border_color=BORDER,
            text_color=ON_ACCENT if accent else TEXT,
            font=F(T.label, "bold" if accent else "normal"))

    def _web_box(self, parent, acc):
        """The address: an http/https one opens in the default browser
        (Open, or a click on it); only those ever open (weblink.py). An
        ssh://, sftp:// or rdp:// address is shown in full, with Copy
        only."""
        box = self._field_box(parent, "Address")
        address = acc.get("url", "")
        link = weblink.openable(address)
        text = _clip(weblink.display(address), 60)
        shown = ctk.CTkLabel(box, text=text, text_color=TEXT, anchor="w",
                             justify="left", font=F(T.lead, "semibold"),
                             **({"cursor": "hand2"} if link else {}))
        if link:
            shown.bind("<Button-1>", lambda e: self._open_link(address))
            Tooltip(shown, "Open " + _clip(link, 60) + " in your browser")
        else:
            # ssh://, sftp:// or rdp://, or written by an older or another
            # program: shown, never opened.
            Tooltip(shown, COPY_ONLY_TIP if weblink.copy_only(address)
                    else "Not a web link (only http:// and https:// open)")
        shown.grid(row=0, column=1, sticky="w", padx=(SP.l, SP.s))
        _fit_value(box, shown)
        copy_url = self._small_button(
            box, "Copy", lambda: self._copy(address, ADDRESS_COPIED))
        copy_url.grid(row=0, column=3, padx=(SP.xs, 0))
        Tooltip(copy_url, "Copy address")
        if link:
            go = self._small_button(box, "Open",
                                    lambda: self._open_link(address))
            go.grid(row=0, column=4, padx=(SP.xs, 0))
            Tooltip(go, "Open " + _clip(link, 60) + " in your browser")
        return box

    def _open_link(self, address):
        if not weblink.open_in_browser(address):
            self.toast("Could not open that address", "warn")

    def _username_box(self, parent, acc):
        box = self._field_box(parent, "Username")
        value = ctk.CTkLabel(box, text=_clip(acc["username"] or "—", 60),
                             font=F(T.lead, "semibold"), text_color=TEXT,
                             anchor="w", justify="left")
        value.grid(row=0, column=1, sticky="w", padx=(SP.l, SP.s))
        _fit_value(box, value)
        copy_user = self._small_button(
            box, "Copy", lambda: self._copy(acc["username"], "Username copied"))
        copy_user.grid(row=0, column=3, padx=(SP.xs, 0))
        Tooltip(copy_user, "Copy username")
        return box

    def _password_box(self, parent, acc):
        """The password, hidden: Copy copies it (cleared after a while),
        Show shows it for a while. Copy then Show, like the Address row's
        Copy then Open (SEC-38: it used to be the header's green button)."""
        box = self._field_box(parent, "Password")
        pwd = ctk.CTkLabel(box, text="•" * 12, anchor="w", justify="left",
                           font=ctk.CTkFont(family=MONO, size=T.lead),
                           text_color=TEXT)
        pwd.grid(row=0, column=1, sticky="w", padx=(SP.l, SP.s))
        _fit_value(box, pwd)

        def toggle():
            self._cancel_reveal()
            if show.cget("text") == "Hide":
                pwd.configure(text="•" * 12)
                show.configure(text="Show")
            else:
                pwd.configure(text=_clip(acc["password"], 64) or "—")
                show.configure(text="Hide")
                self._reveal_job = self.root.after(REVEAL_MS, toggle)

        copy_pw = self._small_button(
            box, "Copy", lambda: self._copy(acc["password"], "Password copied",
                                            sensitive=True))
        copy_pw.grid(row=0, column=3, padx=(SP.xs, 0))
        Tooltip(copy_pw, "Copy password — cleared after "
                         f"{CLIPBOARD_CLEAR_MS // 1000}s, and kept out of "
                         "Windows' clipboard history (Win+V)")
        show = self._small_button(box, "Show", toggle)
        show.grid(row=0, column=4, padx=(SP.xs, 0))
        Tooltip(show, "Show / hide password")
        return box

    def _totp_box(self, parent, acc):
        """
        The entry's 2FA code: hidden until asked for, and every Show asks
        for the master password (owner, 2026-11-06). Once shown it ticks
        over with the period until the entry is left or the vault locks.
        """
        box = self._field_box(parent, "2FA code")
        problem = totp.check(acc.get("totp", ""))
        if problem:
            note = ctk.CTkLabel(box, text="No codes from this secret: " + problem,
                                font=F(T.label), text_color=WARN,
                                wraplength=300, justify="left", anchor="w")
            note.grid(row=0, column=1, columnspan=3, sticky="w",
                      padx=(SP.l, 0))
            _fit_value(box, note)
            return box

        params = totp.parse(acc["totp"])
        masked = totp.spaced("•" * params.digits)
        shown = ctk.CTkLabel(box, text=masked, anchor="w",
                             font=ctk.CTkFont(family=MONO, size=T.lead,
                                              weight="bold"),
                             text_color=TEXT)
        shown.grid(row=0, column=1, sticky="w", padx=(SP.l, SP.s))
        status = ctk.CTkLabel(box, text="", font=F(T.small), text_color=MUTED,
                              width=36)
        status.grid(row=0, column=2, padx=(0, SP.s))

        def tick():
            now = time.time()
            left = totp.seconds_left(params, now)
            shown.configure(text=totp.spaced(totp.code(params, now)))
            status.configure(text=f"{left} s",
                             text_color=MUTED if left > 5 else WARN)
            # Wake just after the next whole second, so the count is exact.
            self._totp_job = self.root.after(
                max(1, 1000 - int((now % 1) * 1000)), tick)

        def hide():
            self._cancel_totp()
            shown.configure(text=masked)
            status.configure(text="", text_color=MUTED)
            show.configure(text="Show")
            copy.grid_forget()

        def toggle():
            if show.cget("text") == "Hide":
                return hide()
            if not dialogs.ask_master_password(
                    self, "Show 2FA code",
                    f"Enter your master password to see the code for "
                    f"“{_clip(acc['site'], 40)}”. SecretSpace asks every time.",
                    action="Show code"):
                return
            if not shown.winfo_exists():
                return                      # the entry changed meanwhile
            show.configure(text="Hide")
            copy.grid(row=0, column=4, padx=(SP.xs, 0))
            tick()

        def copy_code():
            if self._totp_job is not None:          # only while shown
                self._copy(totp.code(params), "2FA code copied",
                           sensitive=True)

        show = self._small_button(box, "Show", toggle)
        show.grid(row=0, column=3, padx=(SP.xs, 0))
        Tooltip(show, "Asks for your master password each time")
        copy = self._small_button(box, "Copy", copy_code)
        return box

    def _strength_row(self, parent, password):
        name, frac = estimate_strength(password)
        color = strength_color(name)
        row = self._field_box(parent, "Strength")
        meter = ctk.CTkFrame(row, fg_color="transparent", height=6)
        meter.grid(row=0, column=1, columnspan=2, sticky="ew",
                   padx=(SP.l, SP.m))
        lit = round(frac * STRENGTH_SEGMENTS) if password else 0
        lit = max(lit, 1) if password else 0
        for n in range(STRENGTH_SEGMENTS):
            gap = 0 if n == STRENGTH_SEGMENTS - 1 else SP.xs
            ctk.CTkFrame(meter, width=10, height=6, corner_radius=R.meter,
                         fg_color=color if n < lit else BORDER).pack(
                side="left", fill="x", expand=True, padx=(0, gap))
        ctk.CTkLabel(row, text=name, font=F(T.label, "semibold"), height=32,
                     text_color=color).grid(row=0, column=3, sticky="e")

    def _archive_account(self, acc):
        """
        What used to be a delete.

        The entry keeps its password and moves to the archive, which is both
        an undo for the user and the tombstone the sync merge reads -- a hard
        delete would be resurrected by the next sync from the other PC.
        """
        if not self.entry_writable(acc["id"]):
            return self.read_only_notice(acc["id"])
        if not self._confirm(
                "Move to archive",
                f"Move the saved login for “{acc['site']}” to the archive?\n\n"
                "It leaves this list but stays in your vault, and you can "
                "restore it at any time.", danger=False):
            return
        archive_account(self.vault_holding(acc["id"]), acc["id"])
        self._save()
        self.refresh_account_list()
        self.toast("Moved to archive")

    # ==================================================================
    # Reusable widgets
    # ==================================================================
    def _field(self, parent, label, show=None, placeholder=""):
        return field(parent, label, show, placeholder)

    def _strength_widget(self, parent):
        return strength_widget(parent)

    def _confirm(self, title, message, danger=True, ok_text=None,
                 cancel_text=None, enter_confirms=True):
        return confirm(self.root, title, message, danger, self.icon_path,
                       ok_text=ok_text, cancel_text=cancel_text,
                       enter_confirms=enter_confirms)

    # ------------------------------------------------------------------
    # Dialogs (implemented in dialogs.py)
    # ------------------------------------------------------------------
    def create_user_dialog(self):
        dialogs.create_user_dialog(self)

    def import_dialog(self):
        dialogs.import_dialog(self)

    def add_account_dialog(self):
        dialogs.account_dialog(self, None)

    def account_dialog(self, acc):
        dialogs.account_dialog(self, acc)

    def generator_dialog(self):
        dialogs.generator_dialog(self)

    def settings_dialog(self):
        dialogs.settings_dialog(self)

    # ------------------------------------------------------------------
    # Settings, as a page in place of the main window's columns (5.3.0)
    # ------------------------------------------------------------------
    def show_settings(self, section=None):
        """Settings as a page: its sections down the left, "← Back to
        entries" above them. The main window's columns are hidden while it
        shows, not rebuilt: the list comes back as it was."""
        if self.account is None or self.main_shell is None or \
                not self.main_shell.winfo_exists():
            return
        names = dialogs.settings_sections(self)
        if self.settings_page is None or not self.settings_page.winfo_exists():
            self._build_settings_page(names)
        self._show_settings_section(section if section in names else names[0])

    def _build_settings_page(self, names):
        self.main_shell.grid_remove()
        page = ctk.CTkFrame(self.root, fg_color=BG, corner_radius=0)
        page.grid(row=1, column=0, sticky="nsew")
        page.grid_rowconfigure(0, weight=1)
        page.grid_columnconfigure(2, weight=1)
        self.settings_page = page
        nav = ctk.CTkFrame(page, fg_color="transparent", width=SETTINGS_NAV_WIDTH,
                           corner_radius=0)
        nav.grid(row=0, column=0, sticky="ns")
        nav.pack_propagate(False)
        self._rule(page).grid(row=0, column=1, sticky="ns")
        back = self._nav_button(nav, "←  Back to entries", self.close_settings)
        back.pack(fill="x", padx=SP.l, pady=(SP.xxl, SP.l))
        page.nav = {}
        for name in names:
            item = ctk.CTkButton(
                nav, text=name, height=40, corner_radius=R.small, anchor="w",
                fg_color="transparent", hover_color=CARD_HOVER,
                text_color=TEXT, font=F(T.body, "semibold"),
                command=lambda n=name: self._show_settings_section(n))
            item.pack(fill="x", padx=SP.l, pady=SP.hair)
            page.nav[name] = item
        ctk.CTkLabel(nav, text=dialogs.long_version_string(), font=F(T.small),
                     text_color=MUTED, anchor="w", justify="left",
                     wraplength=SETTINGS_NAV_WIDTH - 2 * SP.xxl).pack(
            side="bottom", fill="x", padx=SP.xxl, pady=(0, SP.xxl))
        page.main = ctk.CTkScrollableFrame(page, fg_color=BG, corner_radius=0)
        page.main.grid(row=0, column=2, sticky="nsew", padx=(SP.xxl, SP.s),
                       pady=(SP.xs, SP.s))
        page.section = None
        page.ui = SimpleNamespace(after_dialog=self._settings_after_dialog,
                                  reopen=self._settings_reopen,
                                  close=self.close_settings)
        self.root.bind("<Escape>", self._settings_escape)

    def _show_settings_section(self, name):
        page = self.settings_page
        if page is None or not page.winfo_exists():
            return
        page.section = name
        for label, item in page.nav.items():
            picked = label == name
            item.configure(fg_color=SELECTED if picked else "transparent",
                           text_color=GREEN if picked else TEXT,
                           font=F(T.body, "bold" if picked else "semibold"))
        for w in page.main.winfo_children():
            w.destroy()
        inner = ctk.CTkFrame(page.main, fg_color="transparent")
        inner.pack(fill="x", padx=(SP.xl, SP.xxl), pady=(SP.xxl, SP.xxl))
        ctk.CTkLabel(inner, text=name, font=F(T.title, "bold"),
                     text_color=TEXT, anchor="w").pack(anchor="w")
        ctk.CTkLabel(inner, text=f"For the account “{_clip(self.current_user, 40)}” "
                                 "on this PC.", font=F(T.body),
                     text_color=MUTED, anchor="w").pack(
            anchor="w", pady=(SP.xs, SP.xxl))
        body = ctk.CTkFrame(inner, fg_color="transparent")
        body.pack(fill="x")
        dialogs.settings_section(self, page.ui, name, body, self._settings_hint())
        try:
            page.main._parent_canvas.yview_moveto(0)
        except Exception:
            pass

    def _settings_hint(self):
        """How wide a setting's help may be, in points: the page's width
        less the section list, the margins and the control."""
        root = self.root
        scale = getattr(root, "_get_window_scaling", lambda: 1)()
        width = root.winfo_width() / scale if root.winfo_width() > 1 else 1320
        return int(max(240, min(SETTINGS_HINT_MAX, width - SETTINGS_NAV_WIDTH
                                - dialogs.CONTROL_WIDTH - 180)))

    def _settings_reopen(self):
        """Show the section again (what it says may have changed)."""
        page = self.settings_page
        if page is not None and page.winfo_exists() and page.section:
            self.root.after(10, lambda: self._show_settings_section(page.section)
                            if page.winfo_exists() else None)

    def _settings_after_dialog(self, open_it):
        """Open one of a setting's own windows over the page; once it is
        closed, show the section again."""
        before = set(self.root.winfo_children())
        open_it()
        new = [w for w in self.root.winfo_children()
               if w not in before and isinstance(w, ctk.CTkToplevel)]
        if not new:
            return self._settings_reopen()
        for top in new:
            top.bind("<Destroy>", lambda e, t=top: e.widget is t
                     and self._settings_reopen(), add="+")

    def _settings_escape(self, _=None):
        if self.settings_page is not None and self.settings_page.winfo_exists():
            self.close_settings()

    def close_settings(self):
        """Back to the entries, as they were."""
        page, self.settings_page = self.settings_page, None
        if page is not None and page.winfo_exists():
            page.destroy()
        if self.main_shell is not None and self.main_shell.winfo_exists():
            self.main_shell.grid()
            self.refresh_account_list()

    def archive_dialog(self):
        sync_ui.archive_dialog(self)

    def vaults_dialog(self):
        vaults_ui.vaults_dialog(self)

    def sync_settings_dialog(self):
        sync_ui.sync_settings_dialog(self)

    def restore_from_server_dialog(self):
        sync_ui.restore_from_server_dialog(self)

    def sync_now(self, **options):
        if self.account is not None:
            return account_sync_ui.run_sync(self, **options)
        sync_ui.run_sync(self, **options)

    # ==================================================================
    # Session lifecycle
    # ==================================================================
    def lock_vault(self, auto=False):
        self._cancel_idle_timer()
        self._cancel_totp()
        self._close_ai()
        self._session += 1
        if getattr(self, "auto_sync", None) is not None:
            self.auto_sync.locked()
        # Every change is saved as it is made, so this save is only a safety
        # net -- and while a sync runs it would be a hazard: it could land
        # after the sync wrote the merged vault and put the pre-merge copy
        # back on disk, which the next sync would read as edits undoing the
        # other PC's changes.
        if self.master_password and self.current_user and not self._syncing:
            self._save()
        if getattr(self, "account", None) and self.master_password:
            hello.keep(self.account, self.master_password)
            self.account.close()        # a sync still running writes no more
        # A copied password outlives the lock: the usual auto-clear timer
        # keeps running, so it can still be pasted until that fires.
        self.vault = self.master_password = self.current_user = None
        self.account = None
        self._release_account()
        self._selected_id = None
        self.search_query = ""
        self.show_login_screen()
        if auto:
            self.toast("Locked after inactivity", "warn")

    def _on_close(self):
        self._cancel_idle_timer()
        self._cancel_lockout_timer()
        self._close_ai()
        if self.browser_guard is not None:
            self.browser_guard.close()
        try:
            if self.master_password and self.current_user and self.vault is not None:
                self._save()
            if self._clip_text is not None:
                self._clear_clipboard(self._clip_text, quiet=True)
        except Exception:
            pass
        self.root.destroy()


if __name__ == "__main__":
    # First of all, before anything is read: an installed copy's data folder
    # from before the rename gets its current name.
    home = vault.settle_home()
    # Before the first window: the installed app takes its Start menu
    # shortcut's app id, so its taskbar button and its new-version
    # notification belong to that shortcut (SEC-46).
    win_notify.use_app_id()
    apply_appearance(appconfig.appearance())
    root = ctk.CTk()
    app = PasswordManagerGUI(root)
    if home[0]:
        root.after(900, lambda: conversion_ui.home_notice(app, home))
    root.after(3000, lambda: update_check.check_at_start(app))
    root.mainloop()
