"""
"Is there a newer SecretSpace?" - asked of GitHub, only when the user wants.

Settings -> About has *Check now* (a small window that says what it found,
SEC-42), and a switch (off until turned on) to check once each time
SecretSpace starts. A check is one HTTPS request to
api.github.com for this app's newest release; it sends nothing about the
user or their vaults (GitHub sees the PC's address, as any web page would).
Nothing is downloaded or installed: a newer version opens its download page
in the browser, and installing stays the user's choice. At start, news
of a newer version is a Windows notification in the installed app
(win_notify, SEC-46), else the window's small toast.
"""

import json
import re
import ssl
import urllib.error
import urllib.request
import webbrowser
from dataclasses import dataclass

from version import __version__

REPO = "usermaneGermane/SecretSpace-Client-Windows"
API_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
TIMEOUT = 8

_VERSION = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)\.(\d+))?")
_STAGES = {"alpha": 0, "beta": 1, "rc": 2}


@dataclass
class Release:
    version: str          # "4.2.0", without the tag's "v"
    page: str             # the release's page on GitHub


def version_key(text: str):
    """
    A sortable key for '4.2.0' or 'v4.2.0-rc.1', None if it is not one.
    A test version comes before its release: 4.2.0-rc.1 < 4.2.0.
    """
    m = _VERSION.fullmatch(text.strip())
    if not m:
        return None
    major, minor, patch, stage, number = m.groups()
    pre = (_STAGES[stage], int(number)) if stage else (3, 0)
    return (int(major), int(minor), int(patch)) + pre


def is_newer(tag: str, current: str = __version__) -> bool:
    new, have = version_key(tag), version_key(current)
    return new is not None and have is not None and new > have


def latest(opener=urllib.request.urlopen, timeout=TIMEOUT) -> Release:
    """
    The newest published release (GitHub leaves drafts and test versions
    out of 'latest'). Raises OSError or ValueError with a readable message.
    """
    request = urllib.request.Request(API_URL, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "SecretSpace-update-check"})
    try:
        with opener(request, timeout=timeout,
                    context=ssl.create_default_context()) as response:
            data = json.loads(response.read(1_000_000).decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise OSError(f"GitHub answered {e.code}") from None
    except urllib.error.URLError as e:
        raise OSError(f"could not reach GitHub ({e.reason})") from None
    tag = data.get("tag_name") if isinstance(data, dict) else None
    if not isinstance(tag, str) or version_key(tag) is None:
        raise ValueError("GitHub's answer has no version in it")
    page = data.get("html_url")
    if not (isinstance(page, str) and page.startswith("https://github.com/")):
        page = f"https://github.com/{REPO}/releases/latest"
    return Release(tag.strip().lstrip("v"), page)


# ---------------------------------------------------------------------------
# In the app
# ---------------------------------------------------------------------------
#: The Check now window: the width of the other small boxes (widgets.confirm).
CHECK_WIDTH, CHECK_HEIGHT = 440, 220
CHECK_TITLE = "Check for a new version"
CHECKING = "Checking for a new version…"
UP_TO_DATE = "You have the newest version"
UNREACHABLE = "Could not reach github.com"


class CheckWindow:
    """
    Settings -> About -> Check now (SEC-42): a small window in the look of
    the other dialogs. It says "Checking..." while the check runs in the
    background (the window never freezes, Close works meanwhile), then
    "You have the newest version", or "Could not reach github.com" with the
    reason and Try again. A newer version closes it and opens the
    new-version box (offer). Escape closes it; a result that comes after it
    was closed, or after a Try again started another check, is dropped.

    ``fetch`` (GitHub's newest release) and ``run`` (how it runs in the
    background) are the tests' to replace.
    """

    def __init__(self, app, fetch=None, run=None):
        self.app = app
        self._fetch = fetch or (lambda: latest())
        self._run = run or self._in_background
        self.closed = False
        self.state = None
        self._check = 0                 # which check a result belongs to
        self.top = app._modal(CHECK_TITLE, CHECK_WIDTH, CHECK_HEIGHT)
        self.top.bind("<Escape>", lambda e: self.close())
        from widgets import dialog_shell
        self.shell = dialog_shell(self.top, CHECK_TITLE)
        self.check()

    def _in_background(self, work, done, on_error):
        from sync_ui import _in_background      # late: it imports the UI
        _in_background(self.app, work, done, on_error)

    # The states --------------------------------------------------------
    def check(self):
        """Ask GitHub (again): "Checking..." until the answer comes."""
        self._check += 1
        mine = self._check
        self._show("checking", CHECKING, buttons=[("Close", self.close,
                                                   False)])
        self._run(self._fetch,
                  lambda release: self._answer(mine, release),
                  lambda error: self._failed(mine, error))

    def _current(self, mine):
        try:
            alive = self.top.winfo_exists()
        except Exception:                       # noqa: BLE001 - torn down
            alive = False
        return not self.closed and alive and mine == self._check

    def _answer(self, mine, release):
        if not self._current(mine):
            return
        if is_newer(release.version):
            self.close()
            offer(self.app, release)
            return
        self._show("up to date", UP_TO_DATE,
                   detail=f"SecretSpace {__version__}",
                   buttons=[("Close", self.close, True)])

    def _failed(self, mine, error):
        if not self._current(mine):
            return
        self._show("failed", UNREACHABLE, detail=str(error),
                   buttons=[("Close", self.close, False),
                            ("Try again", self.check, True)])

    def close(self):
        self.closed = True
        try:
            if self.top.winfo_exists():
                self.top.destroy()
        except Exception:                       # noqa: BLE001 - torn down
            pass

    # Drawing -----------------------------------------------------------
    def _show(self, state, text, detail="", buttons=()):
        """The body's words and the footer's buttons for ``state``: the
        first button at the left (quiet), an accent one at the right."""
        from theme import TEXT, T, SP
        from widgets import note, ghost_button, accent_button
        self.state = state
        for holder in (self.shell.body, self.shell.buttons):
            for child in holder.winfo_children():
                child.destroy()
        width = self.shell.text_width
        self.message = note(self.shell.body, text, width, color=TEXT,
                            size=T.label, pady=(SP.l, 0))
        self.detail = (note(self.shell.body, detail, width, pady=(SP.s, 0))
                       if detail else None)
        self.buttons = {}
        for label, command, accent in buttons:
            make = accent_button if accent else ghost_button
            button = make(self.shell.buttons, label, command, width=120)
            # A lone button sits at the right, as a box's main one does.
            button.pack(side="right" if accent or len(buttons) == 1
                        else "left")
            self.buttons[label] = button
        self.top.bind("<Return>", lambda e: buttons and buttons[-1][1]())
        try:
            self.app._fit_modal(self.top)
        except Exception:                       # noqa: BLE001 - a frame (tests)
            pass


def check_now(app):
    """Settings -> About -> Check now: a small window that always says what
    it found (SEC-42). check_at_start stays quiet: a Windows
    notification or a toast, only when there is news (SEC-46)."""
    return CheckWindow(app)


def news_text(release):
    """The new-version notification's title and text (SEC-46)."""
    return (f"SecretSpace {release.version} is out",
            f"You have {__version__}. Click to open the download page.")


def check_at_start(app, notifier=None):
    """
    The switch is on: check quietly; say something only if there is news.

    News is a Windows notification in the installed app (SEC-46): bottom
    right, and a click opens the release's download page. It is shown in
    the background, after the check. Where that cannot work, or Windows
    did not take it, the window's own small toast says it instead.
    ``notifier`` (win_notify) is the tests' to replace.
    """
    import appconfig
    if not appconfig.check_updates():
        return
    from sync_ui import _in_background
    if notifier is None:
        import win_notify as notifier

    def work():
        release = latest()
        shown = False
        if is_newer(release.version) and notifier.available():
            title, body = news_text(release)
            shown = notifier.notify(title, body, release.page)
        return release, shown

    def done(result):
        release, shown = result
        if is_newer(release.version) and not shown:
            app.toast(f"SecretSpace {release.version} is out — "
                      "Settings → Updates")

    _in_background(app, work, done, lambda error: None)


#: The new-version box's buttons (SEC-43).
LATER, OPEN_PAGE = "Later", "Open the download page"


def offer(app, release):
    """A newer version: the yes/no box, with Later and Open the download
    page (SEC-43). Only Open opens anything -- the release's page on
    GitHub; nothing is downloaded or installed here."""
    if app._confirm("A new version",
                    f"SecretSpace {release.version} is available. You have "
                    f"{__version__}. Installing it keeps your accounts and "
                    "vaults.", danger=False,
                    ok_text=OPEN_PAGE, cancel_text=LATER):
        webbrowser.open(release.page)
