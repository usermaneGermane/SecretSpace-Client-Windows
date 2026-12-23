"""
Entries without a password (SEC-44, 5.3.5): the phones always allowed
them; from 5.3.5 the desktop app saves one too. Everything that reads an
entry's password copes with an empty one: history, the strength meter,
export and import, AI agents and browser autofill.

The edit window and the details pane are in test_passwordless_gui.py, the
command line's ``add --no-password`` in test_cli.py.
"""

import pytest

import ai_access
import importers
import vault
from password_generator import estimate_strength
from test_account_sync import PW, cheap_argon2                  # noqa: F401
# The browser side, through the real helper and pipe (test_browser's).
from test_browser import (Extension, acc, ext, gate, ui,        # noqa: F401
                          vaults)

SITE = "https://shop.example"


def bare(data, site="Shop", username="me"):
    """An entry without a password, as the app now saves one."""
    return vault.add_account(data, site, username, "", url=SITE)


# ---------------------------------------------------------------------------
# The vault and its history
# ---------------------------------------------------------------------------
def test_an_entry_without_a_password_is_a_valid_one():
    data = {"accounts": []}
    entry = bare(data)
    assert vault.validate_vault(data)["accounts"][0]["password"] == ""
    assert entry["password"] == ""


def test_removing_a_password_keeps_the_old_one_in_history():
    data = {"accounts": []}
    entry = vault.add_account(data, "Shop", "me", "old-pw")
    assert vault.update_entry(entry, password="")
    assert entry["password"] == ""
    (rev,) = entry["history"]
    assert rev["password"] == "old-pw" and rev["changed"] == ["password"]
    # Saving again with nothing changed records nothing.
    assert not vault.update_entry(entry, password="")
    assert len(entry["history"]) == 1


def test_adding_a_password_later_records_the_empty_version():
    data = {"accounts": []}
    entry = bare(data)
    assert vault.update_entry(entry, password="new-pw")
    (rev,) = entry["history"]
    assert rev["password"] == "" and rev["changed"] == ["password"]
    # ... and going back to it is an edit like any other.
    assert vault.revert_entry(entry, rev["rid"])
    assert entry["password"] == ""
    # The version gone back to is current now, not history.
    assert [r["password"] for r in entry["history"]] == ["new-pw"]


def test_two_entries_without_a_password_are_not_duplicates():
    # Duplicates go by name and username, never by the (empty) password.
    data = {"accounts": []}
    bare(data, "Shop", "me")
    assert vault.find_duplicate(data, "Forum", "me") is None
    assert vault.find_duplicate(data, "shop", "ME") is not None


def test_no_password_has_no_strength():
    # Not rated Weak: there is nothing to rate.
    assert estimate_strength("") == ("", 0.0)


# ---------------------------------------------------------------------------
# Export and import
# ---------------------------------------------------------------------------
def test_csv_export_and_import_keep_an_entry_without_a_password(tmp_path):
    data = {"accounts": []}
    bare(data, "Shop", "me")
    vault.add_account(data, "Mail", "me@mail", "mail-pw")
    path = str(tmp_path / "export.csv")
    assert vault.export_csv(data, path) == 2
    rows = {a.site: a for a in importers.parse_import_file(path).rows}
    assert rows["Shop"].password == "" and rows["Shop"].username == "me"
    assert rows["Mail"].password == "mail-pw"


def test_json_export_and_import_keep_an_entry_without_a_password(tmp_path):
    data = {"accounts": []}
    entry = bare(data)
    path = str(tmp_path / "export.json")
    assert vault.export_json(data, path) == 1
    rows = importers.parse_import_file(path).rows
    assert [(a.site, a.username, a.password) for a in rows] == \
        [("Shop", "me", "")]
    # The whole-entry import (a 2.x vault) takes it too, once.
    target = {"accounts": []}
    assert vault.import_entries(target, data) == (1, 0)
    assert vault.import_entries(target, data) == (0, 1)
    assert target["accounts"][0]["id"] == entry["id"]


# ---------------------------------------------------------------------------
# AI agents (MCP)
# ---------------------------------------------------------------------------
class Account:
    """What ai_access reads of an account."""

    def __init__(self):
        self.info = {"ai_enabled": True, "ai_vaults": ["v1"]}

    def vault_ids(self):
        return ["v1"]

    def vault_file(self, vault_id):
        class File:
            name = "Personal"
        return File()


def test_ai_agents_see_no_password_field_and_get_a_clear_refusal():
    data = {"accounts": []}
    entry = bare(data)
    account, vaults_ = Account(), {"v1": data}
    (listed,) = ai_access.describe(account, vaults_)
    assert listed["fields"] == ["username", "url"]
    with pytest.raises(ai_access.Refused, match="that entry has no password"):
        ai_access.find_entries(account, vaults_,
                               {"PW": {"entry": entry["id"],
                                       "field": "password"}})
    found = ai_access.find_entries(account, vaults_,
                                   {"USER": {"entry": entry["id"],
                                             "field": "username"}})
    assert ai_access.values_of(found, {"USER": {"field": "username"}}) == \
        {"USER": "me"}


# ---------------------------------------------------------------------------
# Browser autofill
# ---------------------------------------------------------------------------
def test_the_browser_fills_an_entry_without_a_password(ext, ui, acc):
    bare(ui.vaults[acc.personal_id])
    entries = ext.ask({"type": "list", "origin": SITE})["entries"]
    assert [e["name"] for e in entries] == ["Shop"]
    reply = ext.ask({"type": "fill", "origin": SITE, "ref": entries[0]["ref"]})
    assert reply["ok"] and (reply["username"], reply["password"]) == ("me", "")
