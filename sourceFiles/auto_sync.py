"""
"Sync after every change" (6.0.1): when a sync starts by itself.

Only the timing lives here. What a sync does is account_sync_ui.run_sync
(``quiet``), and whether anything waits for one is account_sync.unsynced: the
vaults set against what was last agreed with the server, not a flag.

All of it runs on the main thread, on the window's timers. None of it counts
as the user being there: the automatic lock goes by keys and clicks alone.
"""

import tkinter as tk

import account_sync
import account_sync_ui
from account_sync_ui import DONE, STOPPED

#: From the last change to the sync.
WAIT_MS = 3000
#: How often to look again while a dialog is open or another sync runs.
LOOK_AGAIN_MS = 1000
#: How often to try again while the server cannot be reached.
RETRY_MS = 5 * 60 * 1000

#: The side bar's line instead of "Synced 07:31", while something waits.
LATER_TEXT = "Not synced yet,\nwill try again"
WAITING_TEXT = "Not synced yet"


class AutoSync:
    """The open account's automatic sync. One per window, for its life."""

    def __init__(self, app):
        self.app = app
        self._job = None
        self._retrying = False          # the timer is for another try only
        self._status = ""
        self._said = None
        # The server refused the login: nothing starts by itself any more
        # until a sync the user asks for gets past it, or the next unlock.
        self._refused = self._let_in = False

    # -- told by the window ------------------------------------------------------
    def changed(self):
        """The user changed something and it is saved. Also while a sync
        runs: one more then starts after it."""
        if self._may_start():
            self._in(WAIT_MS)

    def unlocked(self):
        """What was changed before the app was closed or locked, and never
        got to the server, goes now, "Sync when I unlock" or not."""
        if self._may_start():
            self._if_unsynced(lambda: self._in(0))

    def locked(self):
        self._cancel()
        self._status, self._said = "", None
        self._refused = self._let_in = False

    def refused(self):
        """The server did not take the login (the password was changed on
        another device, say). Every further try would be one more failed
        login, so there is none by itself."""
        self._cancel()
        self._refused, self._let_in = True, False

    def logged_in(self):
        """A sync got past the login."""
        self._refused, self._let_in = False, self._refused

    def switched(self):
        """The setting was turned on or off."""
        self._cancel()
        if self._may_start():
            self._if_unsynced(lambda: self._in(0))
        elif self._status == LATER_TEXT:
            self._show(WAITING_TEXT)

    def finished(self, outcome, settled=True):
        """Every sync ends here, also one the user asked for: DONE, LATER or
        STOPPED (account_sync_ui). ``settled``: without a warning."""
        if outcome == DONE:
            if settled:
                self._said = None
            if self._retrying:
                self._cancel()
            self._show("")
            if self._let_in and self._job is None and self._may_start():
                # What was changed while nothing started by itself.
                self._if_unsynced(lambda: self._in(WAIT_MS))
            self._let_in = False
        elif outcome == STOPPED:
            self._if_unsynced(lambda: self._show(WAITING_TEXT))
        else:
            self._if_unsynced(self._later)

    def say(self, message):
        """A warning of a sync nobody asked for: once, not after every
        change until it is settled."""
        if message != self._said:
            self._said = message
            self.app.toast(message, "warn")

    @property
    def status(self) -> str:
        """What the side bar says instead of the time, or ""."""
        return self._status

    # -- the timer -----------------------------------------------------------------
    def _enabled(self) -> bool:
        account = getattr(self.app, "account", None)
        return account is not None and account_sync.sync_after_change(account)

    def _may_start(self) -> bool:
        return self._enabled() and not self._refused

    def _later(self):
        if self._may_start():
            self._show(LATER_TEXT)
            if self._job is None:       # a change made meanwhile comes first
                self._in(RETRY_MS)
                self._retrying = True
        else:
            self._show(WAITING_TEXT)

    def _in(self, delay):
        self._cancel()
        self._job = self.app.root.after(delay, self._go)

    def _cancel(self):
        job, self._job, self._retrying = self._job, None, False
        if job is not None:
            try:
                self.app.root.after_cancel(job)
            except Exception:
                pass

    def _go(self):
        self._job, self._retrying = None, False
        if not self._may_start():
            return
        if self.app._syncing or self._dialog_open():
            return self._in(LOOK_AGAIN_MS)
        account_sync_ui.run_sync(self.app, quiet=True)

    def _dialog_open(self) -> bool:
        """Is an entry being edited, or anything else asked or shown in a
        window of its own? (Settings is a page, not a dialog.)"""
        return any(isinstance(w, tk.Toplevel) and w.winfo_exists()
                   for w in self.app.root.winfo_children())

    def _if_unsynced(self, then):
        """``then()`` if something here waits for a sync; compared off the
        main thread, as it reads every vault."""
        app, account = self.app, self.app.account
        if account is None:
            return
        session = app._session

        def done(found):
            if app._session == session and app.account is account \
                    and any(one.for_sync for one in found):
                then()

        account_sync_ui._in_background(
            app, lambda: account_sync.unsynced(account), done,
            on_error=lambda e: None)

    def _show(self, status):
        self._status = status
        self.app.show_sync_status()
