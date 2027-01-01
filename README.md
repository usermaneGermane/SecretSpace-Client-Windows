# SecretSpace for Windows

[![Latest release](https://img.shields.io/github/v/release/usermaneGermane/SecretSpace-Client-Windows?label=release)](https://github.com/usermaneGermane/SecretSpace-Client-Windows/releases/latest)
[![Licence](https://img.shields.io/github/license/usermaneGermane/SecretSpace-Client-Windows?label=licence)](LICENSE)
[![tests](https://img.shields.io/github/actions/workflow/status/usermaneGermane/SecretSpace-Client-Windows/tests.yml?branch=main&label=tests)](https://github.com/usermaneGermane/SecretSpace-Client-Windows/actions/workflows/tests.yml)
[![build](https://img.shields.io/github/actions/workflow/status/usermaneGermane/SecretSpace-Client-Windows/build.yml?branch=main&label=build)](https://github.com/usermaneGermane/SecretSpace-Client-Windows/actions/workflows/build.yml)
![Platform: Windows 10 | 11](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-blue)

**SecretSpace is an open-source password manager, and this is its app for
Windows.** Your vaults are encrypted on your own PC and it works offline,
with no online account; if you want your devices in step, or a vault shared
with other people, it syncs through a SecretSpace server you run yourself.
Vault keys are protected with post-quantum encryption, and the same account
opens on Windows, Linux, Android and iPhone.

| | |
|---|---|
| ![The main window, dark, with made-up test data](docs/screenshots/main-dark.png) | ![Browser autofill on a demo page: the SecretSpace list in a login field](docs/images/browser-autofill.png) |

**Install:** download `SecretSpace-Client-Installer.exe` from the
[latest release](https://github.com/usermaneGermane/SecretSpace-Client-Windows/releases/latest) and run it.
Windows 10 or 11 (64-bit), no admin rights needed. More in [Running it](#running-it).

| SecretSpace app | Repository | How you get it |
|---|---|---|
| **Windows** | **SecretSpace-Client-Windows** (this one) | installer from Releases |
| Linux | [SecretSpace-Client-Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux) | apt, or a .deb from Releases |
| Android | [SecretSpace-Android](https://github.com/usermaneGermane/SecretSpace-Android) | APK from Releases |
| iPhone | [SecretSpace-iOS](https://github.com/usermaneGermane/SecretSpace-iOS) | work in progress: build it yourself |
| Browser extension (Chrome, Edge, Brave, Firefox) | [SecretSpace-Browser](https://github.com/usermaneGermane/SecretSpace-Browser) | fills from the Windows or Linux app |
| Sync server for Windows | [SecretSpace-Server-Windows](https://github.com/usermaneGermane/SecretSpace-Server-Windows) | installer from Releases (optional) |
| Sync server for Linux | [SecretSpace-Server-Linux](https://github.com/usermaneGermane/SecretSpace-Server-Linux) | apt, or a .deb from Releases (optional) |

## SecretSpace and other password managers

A rough guide to a few facts side by side (December 2026). They
change, so check each project's own website before you choose.

| | SecretSpace | Bitwarden | KeePassXC | 1Password |
|---|---|---|---|---|
| Open source | yes (GPL-3.0) | yes (GPL-3.0 and AGPL-3.0; some parts under its own licence) | yes (GPL) | no |
| Sync between devices | optional, through a server you run yourself | Bitwarden's cloud, or a server you host yourself | no server: you sync the database file yourself | 1Password's cloud |
| Online account needed | no: the account lives on your device | yes | no | yes |
| Platforms | Windows, Linux, Android, iPhone (in progress), browser extension | Windows, macOS, Linux, Android, iOS, browser extensions, web | Windows, macOS, Linux, browser extension; phones through other KeePass apps | Windows, macOS, Linux, Android, iOS, browser extensions, web |
| Price | free | free plan and paid plans | free | paid subscription |

**Help and contributing:** [questions and ideas (Discussions)](https://github.com/usermaneGermane/SecretSpace-Client-Windows/discussions) · [reporting a security problem](SECURITY.md) · [contributing](CONTRIBUTING.md) · [what changed in each version](CHANGELOG.md).

## In more detail

A desktop password manager for Windows that you run entirely yourself. Your
passwords are in encrypted vaults on your own PC (AES-256-GCM; the key comes
from your master password and a Secret Key, through Argon2id). There is no
online service behind it: it works offline, and if you want several devices
in step, or a vault shared with other people, you run the sync server
yourself, on your own hardware. (The one other address it can contact is
github.com, to see whether a newer version is out — only when you ask it to;
see [Updates](#updates).)

**This README describes SecretSpace 5** (5.3.2): SecretSpace 4 made
[post-quantum only](#secretspace-50-post-quantum-only); in 5.1
[server admin moved to the server's web page](#new-in-51-server-admin-moved-to-the-servers-web-page); in 5.2
[browser autofill](#new-in-520-browser-autofill) (Chrome, Edge, Brave, Firefox);
from 5.2.1 the [Address field](#new-in-521-the-address-field-takes-ssh-sftp-and-rdp)
also takes `ssh://`, `sftp://` and `rdp://` (copy only: never opened, never
autofilled); 5.3.0 has [a new look](#new-in-530-the-new-look), 5.3.1
[a clearer window for AI agents' requests](#new-in-531-a-clearer-ai-approval-window),
and 5.3.2 [a small window for Check now](#new-in-532-check-now-opens-a-small-window).
It has everything
SecretSpace 3 had — accounts, several vaults, sharing, recovery, the look
of 3.1 — in a new file format. Coming from 3.x? Read
[Upgrading from 3.x](#upgrading-from-3x) first: your account is converted
the first time you unlock it. Coming from 2.x? Read
[Upgrading from 2.x](#upgrading-from-2x). The 2.x line — one vault file per
user, last release
[2.13.0](https://github.com/usermaneGermane/SecretSpace-Client-Windows/releases/tag/v2.13.0) —
is finished; its README is on the branch
[`release-2.x`](https://github.com/usermaneGermane/SecretSpace-Client-Windows/tree/release-2.x).

SecretSpace lives in four repositories:

| Repository | What it holds |
|---|---|
| **SecretSpace-Client-Windows** (this one) | the app for Windows, and its installer |
| [SecretSpace-Client-Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux) | the app for Linux — from source or a .deb package |
| [SecretSpace-Server-Windows](https://github.com/usermaneGermane/SecretSpace-Server-Windows) | the sync server for Windows, and its installer |
| [SecretSpace-Server-Linux](https://github.com/usermaneGermane/SecretSpace-Server-Linux) | the sync server for Linux (systemd) |

| Light | Dark |
|---|---|
| ![The main window, light](docs/screenshots/main-light.png) | ![The main window, dark](docs/screenshots/main-dark.png) |
| ![The members of a shared vault](docs/screenshots/members-light.png) | ![The unlock screen](docs/screenshots/login-dark.png) |

*Pictures of SecretSpace 5.3.0 (the members of a shared vault: 4.4) with made-up test data.*

## What SecretSpace is

Since version 3, SecretSpace has **accounts** in place of "one vault file
per user". An
account has a master password, a Secret Key and a recovery phrase, and holds
one or more vaults.

- **Accounts.** *Create an account* asks for a name and a master password,
  then shows your **Emergency Kit** (a *Secret Key*, `A4-XXXXX-…`) and a
  **12-word recovery phrase**, which you type three words of back. Nothing
  is written until that last step.
- **A stronger lock.** The key comes from your master password *and* the
  Secret Key, through Argon2id (64 MiB, memory-hard) instead of PBKDF2. A
  stolen copy of the account folder cannot be opened by guessing the
  password alone on another PC.
- **The Secret Key is typed once per PC.** This PC keeps it, protected by
  Windows (DPAPI) for your Windows user. Copy the account folder to another
  PC and that PC asks for the Secret Key once, from the Emergency Kit.
- **Several vaults in one account.** Besides the *Personal* vault an account
  can have more — *Home*, *Work*, a project — made, renamed and deleted in
  the **Vaults** window. The menu above the list picks which vault is shown
  (*All vaults* shows them together, each row naming its vault, and search
  covers them all); a new entry goes to the vault picked there, or to the
  one chosen in the *Add an entry* window. Every vault has its own key. A
  vault deleted on one device is **kept** on the others, marked and no
  longer synced, until you delete it there too or put it back.
- **Sync through your own server.** *Settings → Sync and server → Set up…* puts the
  account on a SecretSpace Server **6.0.0** or newer, with the server's token
  as the sign-up code; after that every change is synced by itself, and the
  **Sync** button does it at once. Each vault has its own merge and conflict
  questions. On another device,
  *Sign in from a server* on the login screen asks for the address, your
  username and master password and — once per device — the Secret Key. The
  server stores only what it cannot open: no master password, no Secret
  Key, no vault key. More under [Syncing your devices](#syncing-your-devices).
- **Sharing a vault.** An owner adds other accounts of the same server to a
  vault in **Vaults → Members**, as *owner*, *editor* or *reader* (the
  server refuses a reader's upload, and the app shows a reader no Edit or
  Archive). Before the first share the app shows the other person's
  **fingerprint**: they read theirs to you (it is at the top of their
  Members window) and the two must match — that is what keeps a dishonest
  server from slipping in its own key. The vault's key reaches a member only
  wrapped to their public key; the server never holds it. **Remove** takes
  a member out *and* gives the vault a new key in the same step, so they can
  open nothing written afterwards, and their devices delete their copy of
  the vault at their next sync *(4.13)*. What they had already seen they may
  have noted down — and any member can export what they can read. A member can
  **leave**; an owner can change the key on its own.
- **Vault keys are signed.** Every vault key carries a signature of the
  account that made it. The app takes a key only when it is signed by your
  own account, by whoever gave you the key you hold, or by someone whose
  fingerprint you checked, and never an older key. So a dishonest sync
  server, or someone who broke into it, cannot hand the app a key of its
  own making. A new key goes only to members you shared this vault with or
  confirmed on this PC: *Remove* and *Change key* first show the name and
  fingerprint of anyone else, to confirm or remove. An unencrypted `http://`
  address of another machine asks before it is used.
- **The server does not decide about your vaults.** A vault you made or own
  that the server no longer has stays on this PC, marked *Not on the server
  any more*: put it back or delete it, as you like. *Check the members of this
  vault* in **Vaults** means the server names someone you have not confirmed;
  the vault gets no new key until you have looked.
- **Who changed what.** Every save adds lines to the vault's own change log
  — *user1 changed the password of “Mail”* — signed with the author's
  account key, encrypted with the vault and synced with it. **Vaults →
  Activity** shows it to every member; a line whose signature does not
  match its author is marked. In a shared vault an entry and each of its
  earlier versions say who changed them. Owners can also read the **server
  log** there: uploads, members added and removed, key changes, with the
  address they came from. Values are never recorded, and neither is who
  looked at an entry or copied a password.
- **Recovering an account.** *Forgot your master password?* on the login
  screen takes the account name and the 12-word recovery phrase, then a new
  master password. The same keys open again, so every vault and every share
  is still there. You get a **new phrase** (the old one stops working) and,
  when this PC could not keep the old Secret Key (a new PC), a new Emergency
  Kit. On a PC that does not have the account, the account comes from its
  server. An account on a server is changed there first; on your other devices
  enter the new password and choose **Changed it on another device?** *Settings → Security → Recovery phrase → New
  phrase…* replaces a phrase that was lost or seen.
- **Importing a 2.x vault.** *Import* lists the 2.x vaults on this PC (or
  takes a `.vault.enc` file) and copies every entry with its history and
  archive state. The 2.x file is only read; its sync settings stay with it.
- Everything else in the window — entries, archive, history, 2FA codes,
  generator, plain export — works as in 2.x.

**Not yet:** adding someone to a vault before they have an account (they
make the account first, then you share), a company setup (an admin console,
invites, recovery with an admin's approval), moving an entry from one vault
to another. (Moving came in a later version, and so did *Sync when I unlock*
and *Sync after every change*.)
[SecretSpace for Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux)
1.0.0 is the same release for Linux.

## New in 6.0.1: syncs by itself

- **A sync after every change.** Three seconds after you add, edit, archive, restore, delete, move or import something, SecretSpace syncs by itself. It does so quietly: only the *Synced* time moves on. *Settings → Sync and server → Sync after every change*, on until you turn it off, on this PC only.
- **It never asks in the middle of your work.** When the same entry was changed on two devices, the question waits until you press **Sync**. When the server cannot be reached, the status says *Not synced yet, will try again*, and SecretSpace tries again every five minutes and after the next unlock.
- **No edit is lost to a sync.** Something you saved while a sync was running could be overwritten by what the sync brought. That is fixed for every sync, also the one behind the button.
- **Log out of this device** takes the place of *Delete this account* for an account on a server (*Settings → Backup and export*). It syncs first. If something is only on this PC, it says what would be lost before anything is removed. The account stays on your server and on your other devices.
- **Changed your master password on another device?** After a wrong master password the login screen offers **Changed it on another device?**: enter the new one, and SecretSpace gets it from your server. You no longer have to remove the account and sign in again.

The server stays on 6.0.0 and the browser extension on 5.4.0.

## New in 6.0.0: a login for one server only

**Update the server and every device.** SecretSpace 6.0 syncs only with SecretSpace Server 6.0 or newer, and that server takes only apps from 6.0 on. Until both are updated a sync says so and changes nothing. Your vaults open as always.

- **A login is now good for one server only.** The app signs which server it is really connected to, and the server checks that. What this app sends to one server is of no use at another.
- **A new master password and a recovery are signed too**, by your account's own key, which only your devices have.
- **Your account moves by itself** at the first sync with 6.0. There is nothing to type and nothing to choose. The other devices need no new sign-in.
- **SecretSpace does not go back to the old login.** If a server says that it does not know your login any more, the app stops and asks you. That is right only when the server's admin put back a backup from before 6.0; then choose **Register again**. If nobody did, choose **Cancel**.
- **Behind a reverse proxy** the server's admin enters the address you use, once. Until then the app shows what the server says about it.

How it works is under [Logging in to the server](#logging-in-to-the-server-600).

## New in 5.4.0: a security release

A review of the whole of SecretSpace found weak points, and this version fixes them. We know of nobody who used them. **Please update every device and the server.**

- **A sync server can no longer slip a stranger into a shared vault.** A vault's new key now goes only to people you confirmed for that vault on this computer. For a vault you shared before 5.4 SecretSpace asks once, under *Vaults*: **Check the members of this vault**. Compare the fingerprint with each person, or remove them.
- **A sync server can no longer make this app delete your own vaults**, hand back an old key or an old password, or replace your recovery copy with a false one. A vault of yours that disappears from the server stays on this computer, and you choose: put it back, or delete it.
- **AI agents:** the window shows the exact program that will run, and that file is the one that runs. A program in the current folder never takes the place of the one you meant. *Allow* waits until you have seen the end of a long command, and secrets are also taken out of encoded output.
- **Copied secrets stay out of the Windows clipboard history** (Win+V) and out of clipboard sync between devices.
- **Exporting without a password asks for your master password first.**
- **The program folder can be changed only by you** (and administrators), also when you install outside your user profile.
- **Smaller things:** no redirects are followed with your login, answers of a server have a size limit, only you can open the app's local connections, and the releases are built from fixed versions of everything they use.

## New in 5.3.11: the entry list scrolls cleanly, however fast

The whole entry list is now drawn as one picture instead of many small
windows, so a fast scroll no longer leaves pieces of rows behind. A thin line
separates the rows. A vault whose file on this computer is damaged no longer
stops the sync of the others.

## New in 5.3.10: one vault that fails no longer stops the sync

A sync used to end at the first vault with a problem, and the vaults after
it were not synced. Now that vault is left alone, the others are synced, and
SecretSpace says which vault was not synced and why. A sync at unlock and
`secretspace-cli sync` do the same.

## New in 5.3.9: the entry list scrolls cleanly

Turning the mouse wheel quickly or dragging the scrollbar drew pieces of
the rows over each other until the list stood still. It now moves as one
piece. After a change between the light and the dark look, the old colour no
longer shows behind rows that scroll into view.

## New in 5.3.8: autofill, AI agents and names in the account file

- **Autofill** offers a login on its own site and the sites under it, no
  longer on the parent site: one saved for `login.example.com` is not offered
  on `example.com`. Missing one? Shorten the entry's address. Details:
  [browser autofill](#new-in-520-browser-autofill).
- **AI agents:** you are asked before a list of your entries is sent, and
  *Names only* leaves out the usernames and web addresses. Details:
  [AI agents](#new-in-410-ai-agents-mcp).
- **`account.json`** no longer shows vault names, contacts and settings: they
  are encrypted at your next unlock. If that part is damaged, SecretSpace
  says so and asks before it goes on without your checked contacts.
- **No simple way back:** 5.3.6 and older do not open an account that 5.3.8
  has opened. Copy the account folder first if you want to be able to.

## New in 5.3.6: update news as a Windows notification

With *Settings → About → Check when SecretSpace starts* on, news of a
newer version is now a Windows notification: bottom right, above the
clock, and kept in the notification centre. Clicking it opens the
version's download page in the browser; nothing is downloaded or
installed. Where Windows can't show it (a copy that was not installed
with the installer), the window's small message says it, as before.
*Settings → About → Check now* is unchanged.

## New in 5.3.5: entries without a password

An entry can now be saved without a password: only its name is
needed, for a login that uses a passkey, a code by e-mail or another
sign-in, or for a note with a username. The phones (Android, iPhone)
already allowed it. Such an entry has no Password row in its details
(and no Strength), as there is no Address row without an address; on
the command line `add --no-password` saves one. Editing an entry can
remove its password too; the old one is kept in its history.
[SecretSpace for
Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux) 5.3.5 has the same change.

## New in 5.3.4: the extension from Edge Add-ons

Browser autofill also accepts the SecretSpace extension installed from
Microsoft Edge Add-ons (ID `eccjkmopnhafabfccclmionmdfmaelec`).
Nothing else changed. [SecretSpace for
Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux) 5.3.4 has the same change.

## New in 5.3.3: the extension from the Chrome Web Store

Browser autofill also accepts the SecretSpace extension installed from
the Chrome Web Store (ID `nmgbfjeaalhmapaagdhcfhjodihjmohh`), as well as
the one loaded with *Load unpacked* (ID `jkeciohlhokpbbenpjfkdliecelbapfm`).
Nothing else changed. [SecretSpace for
Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux) 5.3.3 has the same change.

## New in 5.3.2: Check now opens a small window

Small changes to the look; the vaults, sync and the cryptography are as in
5.3.1. [SecretSpace for
Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux) 5.3.2 has the same changes.

- **Check now** (*Settings → About*) opens a small window instead of only
  a passing message: *Checking for a new version…* while it asks
  github.com (Close works meanwhile), then *You have the newest version*
  with the version, or *Could not reach github.com* with the reason and
  **Try again**. Esc closes it. A newer version opens the box below. The
  quiet check at start is unchanged.
- **The new-version box** says *SecretSpace 5.x.y is available. You have
  5.x.y. Installing it keeps your accounts and vaults.*, with *Later* at
  the left and **Open the download page** at the right. Nothing is
  downloaded or installed by the app.
- **Copy password moved into the Password row.** An open entry's header
  has only *Edit* and *Archive*; the Password row has *Copy* and *Show*,
  like the Username and Address rows' *Copy*. A copied password is still
  cleared from the clipboard after 30 seconds.

## New in 5.3.1: a clearer AI approval window

The window that asks you about an [AI agent's](#new-in-410-ai-agents-mcp)
command was redrawn to the owner's chosen mock-up ("minimal, details
folded"). [SecretSpace for
Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux) 5.3.1
has the same window. What it asks and what *Allow once* does are
unchanged.

- **What is used, first:** the entry's letter tile and name, and under it
  the field (password, username, address, notes or 2FA code), the
  username and the vault. A request for several fields of one entry names
  them (*password and 2FA code*); a request for several entries names up
  to three of them with their fields, and counts the rest (*and 2 more*).
- **The command on one line**, quoted with `subprocess.list2cmdline`, as Windows programs read it,
  in a monospace box; a long one wraps and scrolls in the box, it is never
  cut off. Characters that could hide something are shown as `\uXXXX`.
- **An amber warning:** refuse unless you asked for this; the command gets
  the secret and can do anything with it, and the agent sees only the
  output.
- **Show details** (folded at first): the agent's reason, in its own words
  and not checked, the folder it runs in, the command one part per line,
  and every variable with the field, entry and vault it gets.
- As before: **Refuse** at the left, *Allow once* at the right, which can
  be pressed only after a moment; *Refused in 60 s* counts down, and
  closing the window, Esc or no answer is a no. Nothing is remembered.

## New in 5.3.0: the new look

The screens were redrawn to the owner's chosen mock-ups. Only the look
changed: the vaults, their format, sync and the cryptography are as in
5.2.1, and every 5.x app works with them.

- **The list of entries** is a dense list with a thin line between the
  rows instead of a column of cards, so about twice as many fit. A row has
  no coloured letter tile any more: the name in bold, the username under
  it, and at the right when it changed and the vault it is in (a small dot
  in the vault's colour and its name). The side bar shows the vaults the
  same way, the account with *Synced 07:31* (press it to sync) and *Lock*,
  and Archive, Password generator, Import and Settings as quiet words.
- **The open entry** has a compact header: the name, one line with the
  vault and when it changed, and *Edit* and *Archive*. The fields are one
  panel of rows (Username, Password, Address, 2FA code with the seconds it
  has left), then the strength, then Notes and History. The Password row
  has *Copy* and *Show*, like the Username and Address rows' *Copy* (a
  copied password is still cleared from the clipboard after 30 seconds). In a narrow window the buttons go under
  the name, which wraps instead of being cut off.
- **The edit window** has the vault picker beside the Name (no longer
  between Cancel and Save), bold labels, and Cancel and *Save changes*
  together at the right. **The 2FA secret is now hidden like the
  password**, with *Show* beside it (it used to show in clear text while
  you edit). Showing a saved secret asks for your master password every
  time, as showing the 2FA code does (Windows Hello does not count); a
  secret you are typing, in a new entry or after emptying the field,
  shows without asking.
- **The unlock screen** is plain: *Unlock SecretSpace*, your accounts as
  cards (*Synced …* or *This PC only*), the master password, *Unlock*.
  Creating an account and signing in from a server are behind the
  **Add account** card; Windows Hello is where it was.
- **Settings is a page** in the main window, with *← Back to entries* and
  its sections down the left: Security, Sync and server, AI agents (MCP),
  Browser autofill, Look, Backup and export, About. Every setting is still
  there, as a row (what it is in bold, a line of help, the control at the
  right); the windows a setting opens (such as browser autofill's
  *Configure…*) are unchanged.
- Names are bold, values semi-bold, everything else regular: the app now
  brings Manrope SemiBold too (the same font, licence and version as the
  other two).

## New in 5.2.1: the Address field takes ssh://, sftp:// and rdp://

The entry's *Web address* field is now called **Address**, and besides a web
address (`https://…`, `http://…`, or a bare `github.com/login`, which gets
`https://` put in front) it takes the address of an SSH, SFTP or
remote-desktop login: `ssh://192.168.222.133`, `ssh://user@host:2222`,
`sftp://host/path`, `rdp://10.0.0.5`. Such an address is kept as you typed
it and shown in full on the details card, with *Copy* only:

- **copy only, never opened:** SecretSpace never hands an `ssh://`,
  `sftp://` or `rdp://` address to the system (no browser, no other app is
  started by a click); only `http://` and `https://` addresses open;
- **never autofilled:** browser autofill never offers such an entry, and
  never updates its password, on any web page — not even a page on the same
  host or IP address;
- **nothing else:** any other scheme (`ftp:`, `file:`, `mailto:`,
  `javascript:` and the like) is refused, as before, and every address needs
  a host.

The stored field is unchanged (`url`, as in exports, imports, `--url` on the
command line and the AI agents' `list_entries`), so a vault stays readable by
every 5.x app. An older app shows such an address without opening it, but
its edit form will not save the entry until the address is changed, and the
browser autofill of 5.2.0 does not know the new rule: update every PC that
uses autofill to 5.2.1.

## New in 5.2.0: browser autofill

The SecretSpace extension for **Chrome, Edge, Brave and Firefox** fills your
logins from this app, and offers to save a new login or a changed password.
There is no account in the browser and no server in between: the extension
talks only to the SecretSpace app running on this PC (the browser's *native
messaging*), and passwords never leave the PC.

**Connect it, once per browser:**

1. In the app: *Settings → Browser autofill → Configure…*, turn on *Let
   browsers fill* (asks your master password) and press *Connect browsers*.
   The installer already tells Chrome, Edge, Brave, Chromium and Firefox where SecretSpace's helper is (registry keys under HKEY_CURRENT_USER, removed again by the uninstaller); *Connect browsers* does the same for a copy that is not installed, or repairs it. Restart a browser that was open.
2. Add the extension:
   - Firefox (142 or newer): [add it from Firefox Add-ons](https://addons.mozilla.org/firefox/addon/secretspace/).
   - Chrome, Brave: [add it from the Chrome Web Store](https://chromewebstore.google.com/detail/secretspace/nmgbfjeaalhmapaagdhcfhjodihjmohh).
     It needs SecretSpace 5.3.3 or newer.
   - Edge: [add it from Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/eccjkmopnhafabfccclmionmdfmaelec).
     It needs SecretSpace 5.3.4 or newer.
3. Pair: press the SecretSpace button in the browser's toolbar, then *Pair*.
   The app shows "*Chrome wants to fill from SecretSpace*" with a four-digit
   code; press *Allow* only if the extension shows the same code. Each
   browser profile pairs once; *Settings → Browser autofill* lists the
   paired browsers, with *Remove*.

**How it fills, and what it never does:**

- **Only when you click**, never when a page loads: the SecretSpace icon in
  a login field, then an entry of its list; or the toolbar button (or
  Alt+Shift+L) and an entry there. A field you cannot see is never filled.
- **The site comes from the browser** (the address of the tab, or of the
  frame the form is in), not from anything the page says. An entry is
  offered when its address is the page's host or a parent of it: an entry
  for `example.com` (or `www.example.com`) also on `login.example.com`,
  never the other way round *(5.3.8)*. An entry for an ending that many
  owners share (`github.io`, `co.uk`) is offered on exactly that host; the
  bundled [Public Suffix List](https://publicsuffix.org) says which these
  are, and nothing is looked up online. An `http://` page
  only gets an entry whose address is `http://`. An entry whose address
  is `ssh://`, `sftp://` or `rdp://` is never offered, on any page
  *(5.2.1)*. A login form in a frame of another site is matched by that
  frame's own address.
- **Two steps:** the list has names and usernames only; the password of one
  entry goes to the page when you pick it, and only for that site. Archived
  entries are never offered.
- **2FA codes:** in a 2FA field the icon offers the code; the app asks
  your master password every time (Windows Hello does not count for codes).
- **Locked?** The app comes to the front and asks you to unlock it
  (your master password, or Windows Hello where it is on); the fill goes on then.
- **Noted:** every fill is a line in an encrypted log on this device (site,
  entry, browser, time; never a value), in *Settings → Browser autofill*.
- **Paired, then sealed:** each browser profile has its own key pair; every
  message after the pairing is encrypted between the extension and the app
  (X25519, AES-GCM) with a counter and a time against replay. The helper the
  browser starts (`secretspace-cli`) only hands messages on and reads none.

**Saving and updating:**

- **When you sign in** with a login SecretSpace does not have yet, or with
  a new password (a sign-in with a known username, or a site's *change
  password* form), the SecretSpace button in the toolbar gets a mark: **+**
  to save, **↻** to update. Its window asks "*Save this login for …?*" or
  "*Update the password of …?*". Never a prompt inside the page, and
  nothing at all for a login SecretSpace just filled or already has.
- **Nothing is stored until you say so twice:** the extension sends the
  login to the app only when you press *Save* or *Update* in its window,
  and the app then shows its own window: for a save the vault (only vaults
  you may change; a vault shared with you for reading is never offered),
  the name and the username, the password not shown; for an update which
  of this site's entries gets the new password (the one with that username
  is picked). Locked? It asks you to unlock first (your master password, or Windows Hello where it is on).
- **The app's own save:** the entry is added or changed as when you edit
  it in the app: the old password stays in the entry's history, the change
  is in the vault's change log (who, when, which fields; never a value) and
  goes to the server with the next sync. An entry of another site is never
  updated. The log in *Settings → Browser autofill* notes each save and
  update (never a value).
- **Kept briefly:** what you typed stays only in the extension's memory
  (not on disk, not visible to pages) for at most five minutes, or until
  you answer or close the tab.
- **The limit:** like any password manager, this is no wall against malware
  that already runs as you: it can read what the app or the browser shows.

## New in 5.1.4: the list is there at once, and a faster sync

The list of entries no longer fills in chunk after chunk. It builds only the
rows that fit on screen (about a dozen) and shows in them whatever entries
you scroll to, so a long account is listed at once: on 464 entries in four
vaults, unlocking to a full list took 8-17 s and now takes under half a
second, and 2000 entries cost the same. The rows look as before, and
search, sort, the vault picker, the shared mark and each row's vault name
work as before.

- **The keyboard** moves through the list once a row was clicked: Up and
  Down, Page Up and Page Down, Home and End; the picked entry is scrolled
  into view. A letter typed there goes on in the search box.
- **The list follows the selected entry:** after a save, a sync or a search
  the selected row stays where it was on screen; an entry that moved (an
  edit puts it first in *Recently modified*) is followed. Picking another
  vault starts at the top.
- **A faster sync.** A vault that changed neither here nor on the server
  since the last sync is no longer downloaded: the server's list of vaults
  (asked once per sync) says each one's revision, and when that is the
  revision this device last agreed on and nothing changed here, the vault
  is skipped. Anything else — a change on either side, a new key, other
  members, a first sync — downloads it as before, with the same result.
  And one connection now carries the whole sync, so the TLS handshake
  happens once instead of once per request (with SecretSpace Server 5.1.7;
  an older server still gets one connection per request, and works as
  before). Measured on 464 entries in four vaults over a 40 ms round trip:
  a sync with nothing to do went from 11 requests on 11 connections,
  2 MB and 1.9 s to 7 requests on one connection, 70 KB and 0.7 s; a sync
  of one edited entry from 2 MB and 2.1 s to 0.57 MB and 0.9 s.

## New in 5.1.3: faster

The same app, with less waiting on an account with many entries (measured on
464 entries in four vaults):

- **Search, sort and the end of a sync** no longer repaint every row of the
  list: only the rows whose selection changed are painted again.
- **Saving an entry, or a sync that brought a change,** builds again only the
  rows of entries that changed, not every row of the vault.
- **Picking a vault** in the list on the left hides the rows of the others
  instead of throwing them away, so going back to *All vaults* (or to a
  vault already shown) is immediate.
- **Opening an entry** no longer builds its earlier versions:
  *Show history (N)* under *History* unfolds them.
- **A sync logs in once.** It used to log in again for every vault (a
  health check, a login and a session left open on the server each time);
  now one session serves the whole sync and is logged out at its end. A
  session that ends half-way (it expired, or another device ended it) is
  logged in again once, and the sync carries on. A shared vault's member
  list is asked for once per sync instead of twice; nothing of it is kept
  from one sync to the next.

## New in 5.1: server admin moved to the server's web page

The *Server admin* window is gone from the app (it was there from 4.14 to
5.0). The server is now managed on its own web page, which SecretSpace
Server 5.1 serves on port 443 of the same machine, with its own admin
passwords (`secretspace-setup admin password NAME` on the server); the
server's command-line administration stays as it was.

*Settings → Sync and server → Server admin → **Open server admin page*** opens
`https://<your server>/admin` in your default browser: the host of the
account's sync address, always https, port 443 (from 5.1.2: the port
the server gives, see below). Like an entry's web
address, only an http/https address is ever handed to the browser. The app
no longer calls the server's admin API (`/v2/admin`) at all. A 5.0 app that
still has the window gets a 410 from a 5.1 server, telling it where the
page is; syncing is not affected. 5.1 works with server 5.0 and 5.1
alike: only the page needs 5.1.

**Each vault's short id (5.1.1).** The admin page lists vaults by a short
id — the first 8 characters of the vault's id, such as `4c7f7ed9` — because
a vault's name is encrypted and the server never sees it. So the
**Vaults** window shows that same id, quietly, under every vault that is on
the account's server: *Vault ID  4c7f7ed9*. Hover over it for the whole
id; click it to copy the whole id. A vault only on this PC (no server yet,
or not synced yet, or gone from the server) shows none.
`secretspace-cli vaults` adds it to each line too:
`Work  (3 entries, shared, Vault ID 4c7f7ed9)`.

**The admin page's port (5.1.2).** The button now opens the page on the
port the server says it runs on: SecretSpace Server 5.1.6 gives it in its
`/health` reply, and the address leaves out `:port` when it is 443
(`https://<your server>:8443/admin` otherwise). When the server says its
page is off, the row says *The server's admin page is off* and its button
opens nothing. An older server does not say, and the app assumes 443 as
before. The row is there only for a server that has an admin page (one that
lists `admin-web` among its features, 5.1.0 or newer); before a sync since
the unlock has asked, pressing the button asks the server first.

## SecretSpace 5.0: post-quantum only

From 5.0 every vault key SecretSpace writes is protected against quantum
computers, with no switch to turn on. 5.0 needs **SecretSpace Server 5.0**,
and the server takes nothing else; an older SecretSpace on another device
has to be updated to 5.0 before it can sync with that server.

- **Always on.** The 4.15 - 4.17 *Post-quantum protection* switch is gone:
  *Settings → Security → Post-quantum protection* is a status line. Your post-quantum keys are
  published at the first sync with the server (or when the account is made
  on it), if they are not there yet. An account file that had the switch
  off still opens as it is.
- **Only post-quantum wraps.** New vaults, sharing and **Change key** write
  only the hybrid wrap (X25519 + ML-KEM-768), always signed twice (Ed25519 +
  ML-DSA-65). Every change-log batch of yours gets its post-quantum seal at
  the sync.
- **Your vaults upgrade themselves.** A vault you own whose key is still
  wrapped the classic way for someone gets a new, post-quantum key at your
  sync by itself, once every member has post-quantum keys (and, since 5.4,
  is confirmed for that vault on this PC): the same as
  **Change key**, and the sync summary names it (*new post-quantum key
  for: …*). The *Upgrade to post-quantum* card in *Members* is gone.
- **Signatures are required.** A vault key signed by someone whose
  post-quantum keys this PC knows (you, once your keys are on the server,
  or a contact whose keys it holds) must carry a valid post-quantum
  signature, or it is refused. Keys from before that get theirs with their
  signer's next sync, which adds it to every copy it signed.
- **Activity.** A line is marked **· post-quantum** when its author's seal
  checks it, **· not sealed yet** (muted, not an error) when its author has
  post-quantum keys and the seal comes with their next sync, and
  **· classic** when its author has no post-quantum keys.
- **Fingerprint v2.** The fingerprint now covers all four public keys
  (X25519, Ed25519, ML-KEM-768, ML-DSA-65), in the same 6 × 4 digits, so
  it reads differently from 4.x. People you checked before stay checked:
  their post-quantum keys were vouched for by the key you compared. The
  fingerprint window says the number changed and suggests comparing once
  more.
- **Sharing** needs post-quantum keys: an account without them (an app
  older than 5.0 that never published them) cannot be added until it has
  updated to 5.0 and synced once.
- **Straight from any older version.** A device that goes from 4.x (or
  earlier) straight to 5.0 works: it reads the classic wraps it has,
  publishes its keys, signs its old keys post-quantum, seals its lines and
  upgrades the vaults it owns.

Not changed: the Secret Key and recovery phrase stay at 128 bits (about 64
bits against a quantum search, the class of AES-128).

**The connection to the server** (HTTPS) is post-quantum too where the
system allows it: the hybrid key exchange X25519MLKEM768 needs OpenSSL 3.5 or
newer on both ends. SecretSpace Server on Ubuntu 26.04 and the Windows
server and app (which bundle OpenSSL 3.5) use it, and so do iPhones with
iOS 26. On Ubuntu 22.04 / 24.04 (OpenSSL 3.0), and on Android depending on
the phone, the connection uses the classic exchange. Your vault data is
post-quantum protected either way, because it is encrypted on the device
before it travels.

## New in 4.17: post-quantum seals on the change log

Every line of a vault's **Activity** is signed by the account that made it
(Ed25519), so nobody can write a line under someone else's name. With
**Post-quantum protection** on (in 5.0 always), your lines now also get a
**seal**: at each
sync, one **ML-DSA-65** signature over all of your lines that are not
sealed yet (their ids and a hash of exactly what each line says).

- In *Vaults → Activity*, a line checked by its author's seal shows
  **· post-quantum** next to it. For another member's lines that needs their
  checked post-quantum keys on this PC: **Check signatures** fetches them.
- A seal that does not check out is ignored, and Activity says so under the
  list; it never makes a line look forged. Whether a line is genuine is
  still decided by its own signature.
- One seal per sync, not one signature per line: about 4.4 KB per seal, at
  most 200 seals per vault, and a seal goes once none of its lines is left
  in the log. An older SecretSpace keeps the seals as they are.
- Nothing changes on the server: the seals travel inside the encrypted vault.

## New in 4.16: post-quantum signatures on vault keys

Every copy of a vault key on the server carries its owner's signature, so a
server cannot hand out a key of its own making. With **Post-quantum
protection** on (in 5.0 always), that signature now comes twice: **Ed25519** as before and
**ML-DSA-65** over the same thing, so it holds against a quantum forger too.

- Written at new vaults, sharing and **Change key**, once your post-quantum
  keys are published and the server keeps the new signature (SecretSpace
  Server 2.7.0 Linux / 2.6.0 Windows or newer); with an older server
  nothing changes.
- Keys you signed earlier get the second signature at your next sync, with
  no new key.
- A key whose post-quantum signature does not check out against the
  signer's checked post-quantum keys is **refused**, and nothing is changed.
  A key with no post-quantum signature is taken on Ed25519 alone, as before.

## New in 4.15: post-quantum protection

A vault's key travels to its members wrapped to each member's public key.
Until now that wrap used X25519 only, which a future quantum computer could
break: someone who copies the server's store today could open those vault
keys later. **Post-quantum protection** adds a second, quantum-safe layer.

- **The switch** (4.15 - 4.17; gone in 5.0, where it is always on).
  *Settings → Post-quantum → **Post-quantum protection***, **off** by
  default. In those versions you turned it on once every device of the
  account ran 4.15 or newer: an older SecretSpace cannot open a key wrapped the new
  way. Turning it on publishes the account's post-quantum public keys to
  the server, once (they cannot be replaced, like the signing key). It needs
  SecretSpace Server 2.6.0 (Linux) / 2.5.0 (Windows) or newer; with an
  older server it says so and stays off. An account on no server just keeps
  the choice for later.
- **How.** The vault key is wrapped with **X25519 + ML-KEM-768** together
  (hybrid): it stays secret as long as either holds. The post-quantum keys
  come from the account's keyset, so every device has the same ones and
  nothing new has to be kept. They are vouched for by the account's signing
  key and by an **ML-DSA-65** signature, so your fingerprint did not change
  (until 5.0, whose fingerprint v2 covers them) and a server cannot swap
  them in: keys whose signatures do not check out
  are ignored.
- **When.** A new wrap is post-quantum when the server can keep it, the
  member has published checked post-quantum keys (for you: your switch is
  on) and the vault is in the current format; otherwise it is classic, as
  before. Your new vaults, sharing and **Change key** all follow this.
- **Members** shows each member's copy as *post-quantum* or *classic*, as
  the server reports it (an older server does not: then only the copies
  this PC wrapped are marked).
- **Upgrade to post-quantum.** A key that was already wrapped the classic
  way may already have been copied, so wrapping the same key again does not
  help. For a vault you own whose members all have post-quantum keys,
  *Members* offered **Upgrade to post-quantum**: it is **Change key** — a
  new key, the vault re-encrypted, every copy wrapped post-quantum. (In 5.0
  your sync does this by itself.)

Older wraps keep working. In 4.15 - 4.17 nothing changed until you turned
the switch on; 5.0 has no switch.

## New in 4.14: the server admin window

*(Removed in 5.1: the server's [web page](#new-in-51-server-admin-moved-to-the-servers-web-page)
does this now. What follows is how the window worked in 4.14 - 5.0.)*

*Settings → Sync → **Server admin…*** managed the SecretSpace Server the
account syncs with, without a terminal on the server. After your master
password it showed four parts:

- **Status** — the server's version, since when it runs, its platform, the
  disk (free / total), the numbers of accounts and vaults, HTTPS with the
  certificate's expiry date and SHA-256, whether sign-up is open, and the admins.
- **Accounts** — every account with when it was made, its last login, its
  vaults and their size. **Disable** logs it out at once and keeps it out
  until **Enable**; **Delete** (you type the account's name to confirm)
  deletes the account, its personal vault and every vault only it was in,
  and takes it out of the vaults it shares with others. An account that is
  the only owner of a shared vault is not deleted: make another member an
  owner first. Your own account is not changed here.
- **Sign-up code** — the code new accounts are made with (at first the
  server's token), with **Copy**, **New code** (the old code stops working
  for new sign-ups; existing accounts and the 2.x vault sync are not
  affected) and **Turn off sign-up**.
- **Log** — logins, failed logins, recoveries, accounts made and every admin
  action, newest first, and the server's recent requests.

The window was off until the server's own admin named an admin account, once,
on the server: `sudo secretspace-setup admin add NAME` (Linux; on a Windows
server `SecretSpace-Server-Setup.exe admin add NAME` from an administrator
terminal). Nobody could make themselves an admin over the network. It needed
SecretSpace Server 2.5.0 (Linux) / 2.4.0 (Windows) or newer; with an older
server the button said so. An admin saw accounts and settings, **never what
is in a vault**: the vaults are encrypted on the devices, and the server
cannot read them either.

## New in 4.14.1: removed from a shared vault? It goes at unlock

Right after you unlock, the app asks the server which shared vaults you
are still in, **every time** — it is not a setting. A vault you were
removed from (or whose owner deleted it) goes from this device at once and
the app says so: *No longer shared with you, so removed from this device*.
Nothing else is synced by this check; **Sync when I unlock** still decides
whether a full sync runs too. If the server cannot be reached, nothing
changes and nothing is said.

## Fixed in 4.13.1: a removed vault that was put back blocked every sync

Before 4.13, a removed member's copy was kept, marked, with **Put
back**. Putting it back made the next sync try to upload it as a new
vault, which the server refuses (it still holds that vault for its
members): *The server already has another vault with the id of …*, and
nothing synced. Now such a copy is deleted at the next sync, as a removed
member's copy is (*no longer shared with you, so removed …*), and the sync
goes on. **Put back** is offered only for a vault you own. *(Since 5.4 the
copy is kept and marked instead: only the server says that the vault is
someone else's. The sync goes on all the same.)*

## New in 4.13: a removed member keeps no copy

When an owner removes you from a shared vault — or deletes it — your
devices delete their copy of it at their next sync, and say so: *no longer
shared with you, so removed from this PC*. Before, the last copy stayed,
marked. A vault you **own** is still kept when it disappears from the server
(deleted on another of your devices, or lost by the server), so you can
*Put back* — a sync never deletes an owner's vault.

No app can take back what a removed member already saw, wrote down or
exported, and a device that never syncs again keeps its copy: change the
passwords that matter. Update every device to 4.13 (Linux 2.11, Android
0.13) for this to hold everywhere.

## Fixed in 4.12.1: a quote inside an imported password

A CSV export where a password holds both a comma and a quote (Chrome writes
`"p,w""1"`) was imported as `p,w"1"` — one quote too many — when no other
field in the file had a quote. SecretSpace now reads every CSV the way the
exporters write it and only works out the separator (comma, semicolon or
tab) itself. Entries imported before are not changed: if a password you
imported has a `"` in it, check it against the site.

## New in 4.12: Windows Hello

*Settings → Security → Unlock with Windows Hello*: your fingerprint, face or
Windows PIN opens the account again after a lock. Off until you turn it on,
for that account on that PC, with your master password.

- **The master password is needed once each time SecretSpace starts**, so also
  after a restart of the PC. Nothing Hello can open is written to disk: while
  the account is locked, the password stays in memory, encrypted to the key
  Windows Hello guards.
- Showing a 2FA code, allowing a vault for AI and the like still ask for the
  master password.
- Anyone who knows your Windows PIN can open an account that is locked but not
  closed. Windows only; the command line is not part of it.

## New in 4.11: shared mark, sync at unlock

- An entry in a vault other people are in says **shared** in the list and in
  its details.
- **Sync when I unlock** (*Settings → Sync and server*, off until you turn it on, on this
  device only). If the server cannot be reached it says so and you go on
  working; a question about a conflict waits until you press Sync.

## New in 4.10: AI agents (MCP)

An AI agent can use a credential **without seeing it** and without a `.env`
file.

Everything is set up in *Settings → AI agents (MCP)*: turn it on, choose the
vaults, and copy the configuration into the MCP settings of your AI tool.

- **Off until you turn it on**, with your master password, and only the vaults
  you choose are reachable, on this device only. Every other vault does not
  exist for an agent. A vault of its own for agents is the safest.
- **The unlocked app is the gatekeeper.** Locked or closed, agents get
  nothing. The MCP server holds no key and opens no vault.
- **Every use is asked.** A window shows the entry and the field it would
  get and the exact command (since 5.3.1 on one line, with the agent's
  reason, its folder, each part and every variable under *Show details*).
  *Allow once* is the only yes; no answer in a minute is a no.
- **Every list is asked about too** *(5.3.8)*. The window says which fields
  would be sent, and for how many entries: name, username, web address, the
  vault it is in, an id, and which fields are filled in. With *Names only*
  ticked, no usernames and no web addresses: a search then looks in the
  names only, and both are also taken out of a command's output. SecretSpace
  remembers the box; it is in *Settings → AI agents (MCP)* too, and off
  until you tick it. What is sent usually goes to the company that runs the
  AI.
- **The secret goes to the command, not to the model:** as environment
  variables. The output goes back with the values replaced by `[hidden]`.
- Agents can ask for a list of the entries in the chosen vaults
  (`list_entries`) and to run a command (`run_with_secrets`). They cannot
  add or change anything. Both are noted in an encrypted log on this device.
- **Which program:** since 5.4.0 the window names the very file that will
  run. A name like `git` is looked up on PATH only, never in the project's
  own folder, and nothing else is started than what was shown. A command too
  long for its box can be allowed only after its end was in sight or the
  details were opened.
- **Batch files** such as `npm.cmd` run, but not with an argument that
  Windows could read as a command (one with `" % ! ^ & | < >` in it).
- **What it is not:** an allowed command can do anything with what it gets,
  also send it away or write it down in a form that is not recognised. And,
  as with any password manager, a program that already runs as you is not
  kept out by this.

## New in 4.9: the command line

`secretspace-cli` works in the same accounts and vaults as the app:

```
secretspace-cli unlock                     # ten minutes; --minutes 1 to 60
secretspace-cli list git
secretspace-cli get GitHub | some-program  # a field, to a pipe
secretspace-cli copy GitHub otp            # or to the clipboard
secretspace-cli add Mail --username me --generate
secretspace-cli edit Mail --password       # typed at a hidden prompt
secretspace-cli archive Mail
secretspace-cli sync
secretspace-cli lock
```

- **All of it:** `accounts`, `unlock`, `lock`, `status`, `vaults`, `list`,
  `show`, `get`, `copy`, `add`, `edit`, `archive`, `restore`, `delete`,
  `move`, `generate`, `sync`. Each explains itself with `--help`; `list` and
  `show` have `--json` (without secrets). Several accounts: `--account NAME`.
  Accounts, vaults, sharing and a sync conflict are for the app.
- **The master password is typed, always.** It is not an argument, a variable
  or a pipe, so nothing can unlock unattended. Without `unlock` every command
  asks for it. `unlock` keeps the account's keys (not the password) in the
  memory of a small background program, which ends after the time given, at
  `lock`, or when the master password changes. Like the app's own
  memory, it is open to programs that already run as you; it is not a wall
  against malware.
- **A secret goes to a pipe or the clipboard** (cleared after 30 seconds),
  to the screen only with `--print`. New passwords are typed, generated or
  piped in (`--password-stdin`), never an argument; `add --no-password`
  saves an entry without one.
- **One program at a time.** While the app has an account open, the command
  line reads but does not change or sync it: lock the app first. For the
  same reason an account opens in one window only now; before, two windows
  could overwrite each other's changes.
- The installer puts it in the `cli` folder of the program and, if you tick
  it, on your PATH. It needs a Windows console (PowerShell, cmd, Windows
  Terminal); in Git Bash start it with `winpty`. A pipe carries UTF-8, so
  for other than plain letters set `$OutputEncoding` and
  `[Console]::OutputEncoding` in PowerShell 5 to UTF-8.

## New in 4.8: move an entry to another vault

- **Edit** an entry, pick another vault beside *Save changes*, save. It moves
  with its earlier versions, 2FA and everything else. Only vaults you may
  change are offered, and a move into or out of a shared vault says what that
  means for the people in it.
- **Nothing can get lost on the way.** The original goes to the Archive first
  (*moved to …*) and is deleted once the copy is on your server, at the next
  Sync; without a server, at once. Until then it can be restored.
- A shared vault's change log says who moved what out of it, not where to.
- **Update every device.** A device before Windows 4.8 / Linux 2.7 asks about
  a moved entry at its next sync (*missing from the server*). Keeping it there
  leaves a second copy; nothing is lost either way.
- Fixed: what you saved in an entry's form was lost if a sync had changed that
  vault while the form was open.

## New in 4.7: versions are checked

- **The app and the server tell each other their versions.** Settings → Sync and server
  shows the server's after a sync. A server can ask for a minimum app version
  and then says so plainly instead of failing half-way.
- **Long messages wrap** instead of being cut off at the edge of the window.
- **A vault can say which version it needs.** When a newer SecretSpace adds
  something this version could damage, it marks the vault; here it then opens
  **read-only**, with the version to update to. Nothing marks vaults yet.
- Changes you made on this PC before it heard of the mark are not merged by
  this version and not lost: they stay on this PC, the other vaults sync as
  usual, and they merge once SecretSpace is updated.
- **Older versions do not know the mark.** It protects from this version on.
- The app's version goes to your own sync server only.

## New in 4.6: nothing from a newer version is lost

- **Fields this version does not know are kept.** When a newer SecretSpace
  adds something to your entries or vaults, this version keeps it through
  saving, editing, syncing, the history and a shared vault's change log, even
  though it cannot show it. Until now it was dropped, and the loss synced to
  your other devices (as the web address of 4.5 / 2.4 could be).
- Reverting an entry brings such a field back with the rest; a version that
  did not have it leaves it alone. In a sync conflict the side that has any
  says *details from a newer SecretSpace*.
- **This protects from here on.** Devices still on an older version drop
  such fields as before, so update every device.
- Which versions work together is now in one place: [Compatibility](#compatibility).

## New in 4.5: a name and a web address

- **Two fields where there was one.** An entry has a **Name** (what you call
  it: "GitHub", "Work mail") and, optionally, a **Web address**
  (`github.com/login`). The old "Website / App" field is now the Name, so
  every entry you already have keeps what you typed there; the web address
  starts empty — fill it in when you edit the entry.
- **The address is a link.** On the entry's card it shows underlined; a left
  click opens it in your default browser, and *Copy* copies it. Only
  `http://` and `https://` addresses are links: anything else (`file:`,
  `javascript:`, …) is refused when you save, and an address like that which
  is already in a vault — a shared vault can be written by others — is shown
  as plain text and never opened. Type `github.com` and it is saved as
  `https://github.com`.
- **Search finds an entry by its address too.**
- **Import keeps both.** A Chrome, Bitwarden, LastPass or KeePass export
  brings the entry's name *and* its address (before, the address was cut
  down to a name and the rest dropped). The CSV export fills the `url`
  column.
- Changing the address is an edit like any other: it is in the entry's
  history, can be reverted, and shows as "web address" in a shared vault's
  change log.
- ⚠️ **Update every device to 4.5 (Linux: 2.4) before you fill in
  addresses.** An older version does not know the field: when it saves an
  entry it leaves the address out, and that edit then syncs to your other
  devices. Nothing else is lost, and the account format does not change.

## New in 4.4: the finishing of the look

- **Readable everywhere.** Every text colour meets WCAG AA (4.5 : 1) on every
  surface it can appear on, in light and dark; a test checks all of them.
  Fixed on the way: red buttons whose text vanished under the pointer, the
  chosen option in the sync conflict window, red text on dark cards.
- **One scale for type, space and corners.** Sizes come from a named scale
  (title, heading, body, …; spacing in steps of 4) instead of numbers typed
  per screen, so dialogs line up. Some are a few pixels taller.
- **Dialogs stay on the screen.** A tall dialog could open with its buttons
  below the bottom of the screen when the main window sat low.
- **A sharper icon.** The icon has every size Windows asks for (20, 24 and
  40 px were missing, so it was blurred at 125 % and 150 % scaling) and is
  cropped to the shield, so it reads in the title bar and on the taskbar.
- **Smaller fixes:** the "copied" message no longer sits across the edge of
  the entry's card; the Import window shows a long folder path in full.
- Nothing changes in what the app stores: it opens the same accounts.

## New in 3.1: the look

- **Light and dark.** The app follows Windows; *Settings → Look*
  chooses one.
- **A typeface of its own**, Manrope, and line icons the app draws itself.
- **The main window has three columns:** your vaults down the left (with
  how many entries each has, and "shared" where other people are in it),
  the entries, and the selected entry. *Sync* and *Lock* sit with your
  account at the bottom left.
- Entries, vaults and members are cards of their own, with pastel tiles.
- Nothing changes in what the app does or stores: it opens the same
  accounts, and going back to the release before it is just installing
  that again.

## Upgrading from 3.x

4.0.0 writes accounts in a new format and **converts an account from
SecretSpace 3 the first time you unlock it**. Your entries, vaults, master
password and 12 recovery words stay the same. What you need to know first:

- **SecretSpace 3.0 and 3.1 cannot open a converted account.** Update
  SecretSpace on **every device** that uses the account before you sync
  them again; a device still on 3.x is refused by the server afterwards
  (its message speaks of a changed master password — it means "update me").
- **The sync server must be 2.1.0 or newer.** Update it first; it keeps
  serving 3.x and 2.x apps. Until it is updated, 4.0.0 works on your PC and
  says the server is too old when you press Sync.
- **Your Emergency Kit stays valid.** A Secret Key printed by SecretSpace 3
  starts with `A3-`; 4.0.0 accepts it and shows the same key as `A4-…`.
- **Fingerprint digits change.** The digits two people compare before
  sharing a vault are new in this version. Nothing you already compared
  has to be compared again, but compare with someone only once you have
  both updated: an older app shows other digits for the same account.

The steps:

1. **Back up first.** Close SecretSpace and copy the folder
   `%APPDATA%\SecretSpace` (or `%APPDATA%\PassMan`, if that is the one you
   have) somewhere safe.
2. **Update the server** to 2.1.0, if you sync.
3. **Install 4.0.0.** The installer upgrades in place. At its first start
   the app renames the data folder `%APPDATA%\PassMan` to
   `%APPDATA%\SecretSpace`, if yours still had the old name (it is renamed,
   not copied; if something has it open it is used where it is and renamed
   at a later start).
4. **Unlock.** After your master password, SecretSpace says the account
   will be converted. *Save a copy first…* puts a copy of the account as it
   is in a folder you choose; *Convert* does it. It takes a moment and needs
   no network.
5. **Type your 12 recovery words once**, when asked. The recovery copy opens
   only with those words, so only you can have it converted; the words stay
   the same. You can do it later (Settings → Security → *Recovery copy*);
   until then the words work for a recovery exactly as before.
6. **Sync.** The server is told about the conversion, and your vaults are
   stored in the new format. A vault you **share** moves to the new format
   by itself once every member has updated and unlocked once; until then it
   stays readable for a member still on SecretSpace 3.

**Going back.** Install 3.1.0 again and put back the copy of the account
you saved in step 4 (or the backup from step 1). If the server was already
told, sign in from it is no longer possible with 3.1.0 for that account.

## Upgrading from 2.x

SecretSpace does not open 2.x vaults directly: you make an account and
**import** them. **Your 2.x vaults are never converted, changed or
deleted**, so the way back stays open.

1. **Back up first.** Close SecretSpace and copy the folder
   `%APPDATA%\SecretSpace` (or `%APPDATA%\PassMan`, if that is the one you
   have) somewhere safe.
2. **Install 4.0.0.** The installer upgrades the installed 2.x program in
   place. The data folder keeps its content; if it still had the old name
   it is renamed to `%APPDATA%\SecretSpace` at the first start.
3. **Create an account.** The login screen is empty at first — your 2.x
   vaults are not shown there. Save the Emergency Kit and write down the
   12-word phrase.
4. **Import.** Press *Import*, pick a 2.x vault from the list and enter its
   master password. Its entries arrive whole, with history and archive, in
   the vault that is shown — make a vault for each 2.x vault first if you
   want to keep them apart.
5. **Sync.** A 2.x vault's sync settings are not carried over. Update your
   server to **2.1.0** (it keeps serving 2.x apps exactly as before, with
   the same store and token), then use *Settings → Sync and server → Set up…*. Your
   other devices install 4.0.0 and use *Sign in from a server*.

**Going back.** Install
[2.13.0](https://github.com/usermaneGermane/SecretSpace-Client-Windows/releases/tag/v2.13.0)
again. It opens your 2.x vaults as you left them. What you added or changed
in SecretSpace 4 stays in the account, not in the 2.x vaults: there is no
sync between a 2.x vault and an account, so do not keep working in both.

## Running it

The repository does not contain the app itself. Download
`SecretSpace-Client-Installer.exe` from the release marked **Latest** on the
[Releases](https://github.com/usermaneGermane/SecretSpace-Client-Windows/releases) page (a
*Pre-release* is a test version and has the same file name; the last 2.x
installer is on the release
[2.13.0](https://github.com/usermaneGermane/SecretSpace-Client-Windows/releases/tag/v2.13.0)), or build it
yourself with the [SecretSpace Builder](#building-it-yourself-windows). The
installer is all you need: it brings Python and every library with it, so
installing needs no source code and no Python.

**`SecretSpace-Client-Installer.exe`** installs it. Run it and choose a folder
(by default `%LOCALAPPDATA%\Programs\SecretSpace`) and whether you want a
desktop shortcut. It needs Windows 10 or 11 (64-bit) and installs for your
Windows user only, so it needs no admin rights. You get a Start Menu entry
and an uninstaller under Settings → Apps; the program it installs is
`SecretSpace.exe`. The vault lives in **`%APPDATA%\SecretSpace`**, not in the
program folder, so upgrading or uninstalling never touches it. (A folder
`%APPDATA%\PassMan` from an install before the rename is renamed to that
at the app's first start.) Setup's first page says what the licence (GPL-3.0)
allows; there is nothing to accept, and the full text is installed beside
the program as `LICENSE.txt`.

If you used the portable program of 2.2 or earlier (it was called PassMan
then), the installer can move your vaults across. They are moved, not copied, and a vault already in
`%APPDATA%\SecretSpace` is never overwritten. The portable single-file exe is
no longer made: it unpacked itself to a temporary folder on every launch,
which made it slow to start.

The optional sync server is a separate download from its own repository:
**`SecretSpace-Server-Installer.exe`** from [SecretSpace-Server-Windows](https://github.com/usermaneGermane/SecretSpace-Server-Windows), or a Python script and a
systemd unit from [SecretSpace-Server-Linux](https://github.com/usermaneGermane/SecretSpace-Server-Linux). The app never needs it, and it never needs the
app.

To run from source:

```
pip install -r requirements.txt
python sourceFiles/gui.py
```

### Updates

SecretSpace does not update itself. *Settings → About → Check now* asks
github.com for the newest release of this app and tells you, in a small
window (with *Try again* if github.com could not be reached), whether there is
one; if there is, it offers to open its download page, and you install it
as you did the first time (your accounts and vaults stay where they are).
The switch *Check when SecretSpace starts* — off until you turn it on — does
the same check quietly at each start and only speaks up when a new version
is out.

A check is one HTTPS request to `api.github.com`; nothing about you or your
vaults is in it (GitHub sees your PC's address, as any website would).
Nothing is downloaded or installed by the app.

## Building it yourself (Windows)

Building needs a checkout of this repository: the builder looks for the
source next to itself and builds from it. Run **`SecretSpace-Builder.exe`**
from the project folder. It is not on the Releases page (it is only useful
inside a checkout); make it once with
`py builder\build.py --builder`, see below. It shows a checklist of what
the build needs:

- the SecretSpace source files
- Python 3 and its `tkinter`
- SecretSpace's libraries (`requirements-build.txt`: exact versions, by hash)
- Nuitka (`requirements-nuitka.txt`, the same way; its first build also
  downloads a C compiler, zig, by itself)
- that the app imports cleanly
- Inno Setup 6, for the installer

**Install missing** installs whatever is missing, asking before each one:

- **pip** installs the Python packages.
- **winget** installs Python 3.13 and Inno Setup 6, for your Windows user
  only.

`tkinter` is the one thing it cannot install. It ships with Python, so if
it is reported missing, re-run the Python installer, choose **Modify**,
and tick **tcl/tk and IDLE**.

When every line is ✓, press **Build**. It takes several minutes; the first
build takes longer and may print nothing for a while. Closing the window
stops a running build (it asks first). When it is done, the project folder
holds the installer, `SecretSpace-Client-Installer.exe`. The version
comes from `sourceFiles/version.py`.

The builder does not compile anything itself. It drives the Python
installed on the PC, which is why Python is on the checklist. It prefers
the `py` launcher's newest Python 3 over a bare `python` on `PATH`, which
is often a virtualenv or the Microsoft Store placeholder. It never touches
an installed or running SecretSpace: everything it writes is in the project
folder.

The same steps run in a terminal, without the window:

```
py builder\build.py                      check, then build
py builder\build.py --install-missing    install what is missing first
py builder\build.py --builder            build SecretSpace-Builder.exe itself
```

The last line is how the builder is made in the first place. The builder's
own exe is still made with PyInstaller, so that one needs
`py -m pip install pyinstaller` once; the app does not.

To build with one particular Python, set `SECRETSPACE_BUILD_PYTHON` to its
`python.exe`; then that one is the only Python the builder tries.

### How releases are built

The installer on the [Releases](https://github.com/usermaneGermane/SecretSpace-Client-Windows/releases)
page is built by GitHub Actions ([`build.yml`](.github/workflows/build.yml)),
not on anyone's PC. A clean Windows runner checks out the tagged commit and
runs `builder\build.py`, the same script as above. The same run then:

1. installs that installer silently;
2. starts SecretSpace and checks it is still running 15 seconds later;
3. uninstalls it.

Every pull request and every push to `main` builds and checks the installer
the same way and keeps it as a workflow artifact; nothing is released.

A release is made by GitHub too, when a new version is merged:

1. In the pull request, bump `sourceFiles/version.py` and write the
   release's text in `release-notes/<version>.md` (see
   [`release-notes/README.md`](release-notes/README.md)).
2. Merge it.
3. GitHub tags that commit of `main` `v<version>` and starts the release
   ([`auto-tag.yml`](.github/workflows/auto-tag.yml)). It never moves a tag,
   and never tags a version older than the newest one. Pushing the tag by
   hand works too.

The tag's run checks that the tag is `version.py`'s version, that the notes
exist, that the commit is on `main` and that its tests on `main` passed
(it waits up to 40 minutes for them), and that the installer and
`SecretSpace.exe` carry the version. It makes a draft release with the
installer and `SHA256SUMS.txt`, downloads them again and checks them, and
only then publishes it with the notes as **Latest** (a pre-release version,
`3.0.0-alpha.1`, is published as a pre-release instead). If any check
fails, the release stays a draft. A published release is never changed:
running the workflow again on its tag fails and leaves it as it is.

### Which files the build needs

Nuitka compiles the source into C and then into `SecretSpace.exe` and the
folder beside it (since 4.3.0; until 4.2.0 PyInstaller bundled it). The
builder only checks and drives it. A build takes several minutes, not seconds;
the first one also downloads Nuitka's C compiler, so it needs the internet.
Copy the **whole project folder** to the other PC. The build needs:

```
requirements-build.txt, requirements-nuitka.txt
sourceFiles\    (all of it)
installer\      (for SecretSpace-Client-Installer.exe)
LICENSE         (installed beside the program)
```

The installer's pictures (`installer\wizard-*.bmp`) are drawn from the logo
and the font by `installer\make_wizard_images.py`, in the app's own colours
(read from `theme.py`), and the icon (`sourceFiles\SecretSpace-logo.ico`, every
size from 16 to 256 px) by `installer\make_icon.py`. Both need Pillow. The
results are committed, so the build only reads them; draw them again after
the logo or the colours change.

`README.md` is not needed to build, and neither are the `tests` folders.

Watch out: if one of the `.py` files is missing, the build can still
**report success** and produce an exe that crashes on launch with
`ModuleNotFoundError`. The builder imports the app first, to catch that
while the error is still readable.

**Why Nuitka:** the code ships compiled to machine code instead of as Python
bytecode in an archive (the source is public anyway, so this is about the
shape of the program, not secrecy), and antivirus tools tend to flag
PyInstaller's bootloader more often. It starts about as fast as before (a
third of a second warm, two seconds cold, on the test PC).
One trap it brings: Nuitka does not set `sys.frozen`, so the app finds its
own folder through `vault.frozen_dir()` — without it an installed copy
looked for its `installed` marker in the wrong folder and showed no
accounts.

### After the build

The installer is self-contained: what it installs bundles Python and
every library, so the target PC does not need Python installed to *run*
SecretSpace. Python is only needed to *build* it.

The exe is not code-signed, so Windows SmartScreen will likely warn the first
time — "More info" then "Run anyway".

Your passwords do **not** travel with the installer. The account lives in
`%APPDATA%\SecretSpace`, so a fresh install on a new PC starts empty. To bring
your logins across, use *Sign in from a server* if you sync, or copy the
account's folder (`accounts\<name>`) into `%APPDATA%\SecretSpace\accounts` on
the new PC. Either way the new PC asks once for the Secret Key from your
Emergency Kit.

## A lab copy for testing

The installed copy is your production SecretSpace: its vaults are in
`%APPDATA%\SecretSpace`. Only one copy can be installed — a second run of the
installer upgrades the first — so a copy for trying things out runs
*without* the installer, and keeps its vaults and `config.json` in its own
folder instead:

1. Build (`py builder\build.py`, or SecretSpace Builder).
2. Copy the folder `build\installer\SecretSpace.dist` somewhere of its own, e.g.
   `D:\SecretSpace-Lab`, and run `SecretSpace.exe` from there.

That folder has no `installed` file, so it never touches
`%APPDATA%\SecretSpace`. Its window title says
`[LAB - <its vault folder>]`; the installed copy's title never does. Do not
copy the `installed` file into it.

To update the lab copy after a new build, close it and copy the new program
files over the old ones, leaving its `vault` folder and `config.json` alone:

```
robocopy build\installer\SecretSpace.dist D:\SecretSpace-Lab /E /XD vault /XF config.json
```

(`/E` adds and replaces files but deletes nothing.)

**Syncing a lab copy.** A lab copy can use the same server as production.
Give lab accounts **names your real accounts do not use** (e.g. `test`,
`lab-alice`): the server has one account per name.

**Moving 2.x test vaults out of production.** Uninstalling keeps the vaults, so
`%APPDATA%\SecretSpace\vault` may still hold 2.x vaults you made while testing. With
SecretSpace closed, move each `<user>.vault.enc` together with its `.bak` and
`.base` into the lab copy's `vault` folder (and `config.json` too, if it
names a test vault as the last user).

### The account files

```
keyset.ssk: base64( "SSK4" || ver(1) || kdf(1) || memory_kib(4) || passes(1) || lanes(1) || salt(16) || nonce(12) || ciphertext )
vault .ssv: base64( "SSV4" || ver(1) || vault_id(16) || key_generation(4) || nonce(12) || ciphertext )
```

That is **format 2**, which 4.0.0 writes. **Format 1** is what SecretSpace 3
wrote: the same layouts with the markers `PMK3` / `PMV3`, the file names
`keyset.pmk`, `recovery.pmk` and `<id>.pmv3`, and every key and signature
made with a label that began `PassMan3`. In format 2 the labels begin
`SecretSpace4`. A label keeps two keys made from one secret apart, so a new
label means new keys: an account is converted by opening everything the
old way once and writing it again.

- The keyset is sealed again with the **same salt**, so every device of an
  account arrives at the same new login key on its own.
- An account's **signing key** and its **recovery proof** used to be
  derived (with the old labels) from its private key. They are now stored
  in the keyset — for a converted account the very values it always had, so
  everything it ever signed, and everyone's record of its keys, stay valid.
- A vault you share keeps format 1 while a member's account is not
  converted, and 4.0.0 reads and writes it that way; its owner's app gives
  it a new key in format 2 once every member has converted.
- The old names are in one module, `legacy_names.py`, and are only read —
  with that one exception.

Both headers are AES-GCM associated data. The keyset key is HKDF over
Argon2id(master password), with the Secret Key as its salt; the keyset holds the
account's X25519 key and its vault's key, and the vault's entries are the
same JSON as in 2.x. A vault file is bound to its id, so one account's file
cannot be swapped in for another's.

## Project layout

```
SecretSpace-Client-Windows/
├── builder/            SecretSpace Builder: build.py, its window, its spec
├── SecretSpace-Builder.exe  the builder (built, not committed)
├── SecretSpace-Client-Installer.exe  installs the app (built, not committed)
├── vault/               vaults when running from source - never committed
├── docs/screenshots/    the pictures in this README
├── tools/smoke_gui.py   CI's run of the real app, with screenshots
├── installer/           the Inno Setup script, its pictures and licence page,
│                        make_icon.py (the .ico) and make_wizard_images.py
└── sourceFiles/         the program itself
    ├── gui.py           app shell: login, account list + details, lifecycle
    ├── dialogs.py       the modal dialogs
    ├── cli.py           the command line (cli_agent.py: its unlock session,
    │                    cli_clipboard.py: its clipboard)
    ├── clipboard.py     the clipboard (Linux has its own): marks a secret
    ├── mcp_server.py    AI agents: the MCP server (ai_access.py: what the app
    │                    answers and its log, ai_ui.py: its windows,
    │                    run_program.py: which file a command runs)
    ├── browser_access.py  browser autofill: what the app answers, the pairing
    │                    and the log (browser_ui.py: its windows,
    │                    browser_host.py: the helper a browser starts,
    │                    browser_register.py: Connect browsers,
    │                    site_match.py: which entries a site gets)
    ├── local_door.py    the local pipe the AI and browser doors share
    ├── hello.py         unlock again with Windows Hello (hello_ui.py: its
    │                    row in Settings)
    ├── account_lock.py  one program at a time in an account
    ├── sync.py          three-way merge; pure functions, no I/O
    ├── sync_client.py   talking to the sync server
    ├── sync_ui.py       the sync, conflict and archive screens
    ├── history_ui.py    the revision history section of the entry details
    ├── widgets.py       reusable widgets and modal plumbing
    ├── entry_list.py    the list of entries: builds only the rows on screen
    ├── theme.py         palette, fonts, asset lookup
    ├── vault.py         atomic file handling, schema validation, export
    ├── crypto_utils.py  the 2.x vault file (read by Import), key derivation
    ├── legacy_names.py  the names from before the rename: read, never written
    ├── account_crypto.py  Argon2id, Secret Key, keyset, vaults, recovery phrase; the two formats
    ├── conversion_ui.py  the windows of a conversion from SecretSpace 3
    ├── accounts.py      3.0: account folders, unlock, password change, Emergency Kit
    ├── account_sync.py  3.0: the account on a server (API v2): connect, sync, sign in
    ├── account_sync_ui.py  3.0: its screens (Set up, Sync, Sign in from a server)
    ├── auto_sync.py     when a sync starts by itself (Sync after every change)
    ├── logout_ui.py     Log out of this device
    ├── secret_store.py  3.0: how this PC keeps the Secret Key (DPAPI)
    ├── bip39_words.py   the BIP39 word list for the recovery phrase
    ├── importers.py     CSV/JSON parsing from other password managers
    ├── appconfig.py     non-secret preferences
    ├── update_check.py  Settings → About: is a newer release on GitHub?
    ├── lockout.py       rate limiting of master-password attempts
    ├── password_generator.py
    ├── version.py       the version shown in the UI
    ├── build_version.py the builder exe's version resource, read from version.py
    └── tests/
        └── sync_server/ a copy of the server, for the end-to-end sync tests
                        (sync_server_old/: older ones, for what came before)
```

## Upgrading a 2.x vault from an earlier build

*(About 2.x vault files, for the 2.x line. For moving to accounts see [Upgrading from 2.x](#upgrading-from-2x).)*

**Back up your vault before you upgrade.** Copy your `vault` folder (called
`data` in earlier versions) somewhere safe, or open the old app and use Settings → *Save encrypted
backup* if it has one.

The upgrade is one-way. This version reads vaults written by older builds and
transparently re-encrypts them at the stronger settings on first unlock —
but once that has happened, **an older SecretSpace.exe can no longer open the
vault**. It reports "Decryption failed. Wrong password or corrupted data.",
which looks alarmingly like a lost password even though the data is fine.

So: upgrade, confirm your accounts are all there, and only then delete the
old executable. Do not keep both versions pointing at the same vault folder.

### To 2.0 (sync, archive, revision history)

2.0 adds fields to every entry — an id, the archive flag, revision history.
The container is unchanged, so **a 1.x build still opens a 2.0 vault, but
silently drops those fields when it saves**: archived entries come back as
live ones, revision history is lost, and the lost ids confuse the next sync.
So once any PC runs 2.0:

- update **every** PC to 2.0 before using it, and keep no 1.x executable
  pointing at that vault folder;
- update the sync server too (see "Updating" in [SecretSpace-Server-Windows](https://github.com/usermaneGermane/SecretSpace-Server-Windows) or [SecretSpace-Server-Linux](https://github.com/usermaneGermane/SecretSpace-Server-Linux)).

## Syncing your devices

Run a server — [SecretSpace-Server-Windows](https://github.com/usermaneGermane/SecretSpace-Server-Windows) or [SecretSpace-Server-Linux](https://github.com/usermaneGermane/SecretSpace-Server-Linux) says how to set one
up, version **6.0.0** or newer — then put your account on it. Everything is
encrypted before it leaves your machine, so the server stores what it has no
key for and never sees your master password, your Secret Key or a vault key.

- **First device:** *Settings → Sync and server → Set up…*, enter the server's address
  and its token as the sign-up code. The account and all its vaults are
  uploaded.
- **Every other device:** *Sign in from a server* on the login screen:
  the address, your username and master password, and — once per device —
  the Secret Key from your Emergency Kit.

**When it syncs.** By itself, three seconds after the last change you made
*(6.0.1)*, and whenever you press **Sync**. Either covers every vault of the
account. *Settings → Sync and server* has two switches, both for this PC only:
*Sync after every change* (on until you turn it off) and *Sync when I unlock*
(off until you turn it on), which also brings what your other devices changed.
A sync that starts by itself says nothing and asks nothing: a question about a
conflict waits until you press **Sync**. When the server refuses the login,
SecretSpace says so once and does not try again by itself until the next unlock
or until you press **Sync**.

**Offline.** The account and its vaults are files on this PC. You can open
them, read and copy passwords and make changes with no network at all; the
changes go up at the next sync. With *Sync after every change* the status
next to your account's name says *Not synced yet, will try again*, and SecretSpace tries
every five minutes while it is unlocked, and after the next unlock.

**Log out of this device** *(6.0.1)*. *Settings → Backup and export → Log out…*
removes an account that is on a server from this PC. It asks for the master
password, syncs, and compares every vault with the server's. Is something only
on this PC, or did the sync fail, then it says what would be lost and removes
nothing until you choose **Log out anyway**. To come back, *Sign in from a
server* with your Secret Key.

**The master password was changed on another device** *(6.0.1)*. This PC still
knows the old one. Enter the new one, and after the refusal choose **Changed
it on another device?**: SecretSpace gets the change from your server. What
you had not synced yet is still there and goes up afterwards. If the account
was recovered with its 12 words and got a new Secret Key, it asks for that too.

Sync merges per entry. A change made on only one device is taken
silently — there is nothing to decide. Only when the **same entry changed on
both** since they last synced do you get a dialog showing both versions
side by side, and **whichever side you do not keep is saved in that entry's
history** — every outcome is reversible with one click on *Revert*.
Cancelling it changes nothing on either side.

**A live entry that is missing from the server** is never removed without
asking. Deleting goes through the Archive (below), so an entry that is still
in use here but gone from the server means the server holds an older or
different copy. The conflict dialog shows it; keeping it (the default)
uploads it again, and choosing the server's side moves it to the Archive.
An entry the vault's change log says was moved to another vault is the
exception: it goes without a question, unless it was changed here.

**Changing the server's address or certificate.** *Settings → Sync and server →
Edit…* opens the address and the certificate file of the server the
account syncs with, filled in: change one or both and press *Save & sync*.
There is no need to disconnect, and no token: the account is on the server
already, and each device logs in with the account's own login (the server's
token only creates an account). It is asked for only if the new address is
a server that does not have the account yet. When the address and port stay
the same — also when `http://` becomes `https://` — it is the same server
and every vault stays in step with it.

**An unencrypted address.** A plain `http://` address of another machine
asks before it is used. On such a connection someone on the network could
take over the account *on the server* (not read a vault). Use it on a
network you trust or through a VPN, or give the server a certificate.

**Turning HTTPS on for a server you already sync with.** Run the server's
`tls` command (its README says how); it prints what to do here:

1. Copy the server's `server.crt` to this device.
2. *Settings → Sync and server → Edit…*: change the address from `http://` to
   `https://` — the same address and port — choose the copied file as the
   certificate file, and press *Save & sync*. No token is needed: the
   account is already there.

The app sees that it is the same server (same address and port; only the
`s` changed), so every vault keeps what was last agreed with it and the next
sync is an ordinary one. It checks the server against that certificate
file only, so a machine pretending to be your server is refused. Do the
same on each device.

### Logging in to the server (6.0.0)

A login needs two things, and both come from your master password and your
Secret Key: the **Login Key**, and a **signature** that names the server. For
the signature the app takes a one-time number from the server, looks at the
certificate it sees on that very connection and at the address you entered,
and signs all of it. The server lets the login in only if the certificate is
its own (behind a reverse proxy: if its admin entered that address). The
signing key never leaves the device; the server has only its public half.

- **An account from 5.x** has no public half on the server yet. The first
  login of a 6.0 app sends it, signed with the account's own signing key.
- **It is sent once.** This device remembers, sealed in the account's file,
  which servers have it. Should one of them say later that it has none,
  SecretSpace does not send it again and asks you. The honest cause is a backup from
  before 6.0 that the admin put back. **Register again** then sends it once
  more.
- **“This server does not know the address you use”** is the server's own
  message: it is behind a reverse proxy whose address its admin has not
  entered. It says what to do. If there should be no proxy, do not use that
  connection.
- **Over plain `http://`** there is no certificate, so only the address is
  signed. That does not stop someone on the network in between.

### Changing the master password of an account you sync

Change it as usual in *Settings → Security → Master password → Change…*. The server
must be reachable: the account is changed there in the same step, and if it
cannot be reached nothing changes. On your other devices enter the new
password on the login screen, then choose **Changed it on another device?**
*(6.0.1)*. The Secret Key and the recovery phrase stay the same.

### Deleting is archiving

**Archive** on the selected entry moves it to the **Archive** (the button
next to the *All* count, above the list) instead of destroying it. Archived entries keep their passwords and can be restored
with one click. *Delete permanently*, inside the archive, is the only action
that really destroys a password — apart from the optional clean-up below.

**Deleting archived entries automatically.** Settings → *Backup and export* → *Delete
archived entries*: Never (the default), or after 30, 90, 180 or 365 days,
counted from when each entry was archived. It is checked every time you
unlock, and choosing a limit that some entries already exceed asks first and
says how many will go. The setting belongs to the vault, not the PC: another
vault on the same PC keeps its own, and so does your other PC. A deleted
entry also disappears from the other PC at its next sync, unless it was
edited there meanwhile, or that PC still has it live because it never synced
the archiving -- both show up as a sync conflict.

This is not only an undo. A removal has to be distinguishable from an
addition when two vaults merge, or every entry you delete on one PC comes
back from the other on the next sync.

### Revision history

Every edit keeps the version it replaces. The **History** section of the
selected entry lists its earlier versions, newest first, with the date and
what changed (from 5.1.3 folded: *Show history (N)* unfolds them):

- **Show** / **Copy** an earlier password — handy when a site still has the
  old one. Copies clear from the clipboard after 30 seconds, as usual.
- **Revert** makes that version current again. The version you leave is kept
  in history too, so a revert can itself be undone.
- **Clear history** forgets them, here and on your other PCs at their next
  sync.

All fields are tracked — site, username, password, notes and 2FA — and the
last **10** versions of each entry are kept. Saving without changing anything
records nothing.

History syncs, and never causes a conflict: each PC ends up with the
combined history from both sides. When you settle a sync conflict, the
version you do not keep becomes the entry's newest revision.

**Update every PC** before relying on it: an older SecretSpace does not know the
field, drops it when it saves, and that loss would then sync. The server
needs no update for this.

## Features

- AES-256-GCM encryption; the key from your master password and a Secret
  Key, through Argon2id
- Accounts with several vaults, each with its own key
- Sync between devices through a server you host, with per-entry merging
- Shared vaults with roles (owner, editor, reader) and a signed record of
  who changed what
- Recovery with a 12-word phrase when the master password is forgotten
- A three-column window *(3.1)*: your vaults down the left, the entries of the
  one you picked in the middle, and the selected entry's details (copy
  buttons, strength, notes, history) on the right; the login screen shows
  one tile per account on this PC. Every dialog shares the look: a header
  band (with the tile of the entry or vault it is about), settings grouped
  in cards, and the buttons in a bar at the bottom
- Its own line icons, drawn by the app in the colour of the text
- Light and dark: follows Windows, or choose one in Settings → *Look*
  *(3.1)*
- Each entry has a name and an optional address, shown as a link that
  opens in your browser *(4.5)*; an `ssh://`, `sftp://` or `rdp://`
  address is shown with Copy only, never opened *(5.2.1)*
- Search with Ctrl+F (name, username or address)
- Sort the list by date modified or by name (the *Sort* menu above the
  list); the choice is remembered
- Archive with restore, so a deletion is recoverable
- 2FA codes: paste the secret (or the `otpauth://` link) a site gives you,
  and the entry shows its 6-digit code with a countdown. Every look at a
  code asks for your master password; leaving the entry or locking hides it
- Revision history per entry: the last 10 versions, with show, copy and revert
- Password generator with adjustable length and character classes
- Strength meter that accounts for repetition, sequences and common passwords
- Import from Chrome, KeePass, LastPass, Bitwarden and other CSV/JSON exports,
  carrying notes and TOTP secrets across
- Backups by copying the account folder, plus a plaintext export for
  migrating away
- Unlock again with Windows Hello *(4.12)*
- Clipboard auto-clear, idle auto-lock, and a delay after repeated wrong
  master passwords
- A check for a new version, when you ask for it (Settings → *About*)
  *(4.2)*

## If you forget your master password

Nobody — including whoever wrote this app — can open your account for you,
and there is no backdoor. What opens it without the master password is the
**12-word recovery phrase** you wrote down when you made the account:
*Forgot your master password?* on the login screen. If you have lost the
master password **and** the phrase, the passwords are gone. That is also so
with a company's server: its admin cannot give you your account or your
vaults back (recovery with an admin's approval is not built).

A new PC also needs the **Secret Key** from your Emergency Kit (or the
recovery phrase, which then makes a new one). Keep the kit and the phrase
somewhere that is not this PC.

**Make backups.** *Settings → Backup and export → Backup → Open folder* shows the account's
folder; copy it to another drive. The copy opens only with your master
password and the Secret Key.

## Where your data lives

The files below are in `%APPDATA%\SecretSpace`. An installed copy is
recognised by the `installed` file that the installer puts next to its exe;
without it — running from source, or a portable exe from 2.2 or earlier —
they are next to the program instead.

| File | What it is |
| --- | --- |
| `accounts/<name>/account.json` | your username, the personal vault's id, the server's address and the Secret Key as this PC keeps it (DPAPI); sealed under a key from your personal vault: the vaults' names, the contacts and the settings *(5.3.8)* |
| `accounts/<name>/keyset.ssk` | the account's keys, under your master password + Secret Key (Argon2id, AES-256-GCM) |
| `accounts/<name>/recovery.ssk` | the same keys, under the 12-word recovery phrase |
| `accounts/<name>/vaults/<id>.ssv` | one vault's entries (+ `.bak`, the previous save) |
| `config.json` | non-secret preferences (last username, auto-lock delay) |

To back an account up, copy its folder (Settings → *Backup and export* → *Backup* → *Open
folder*); the copy opens only with the master password and the Secret Key.

A `vault` folder beside `accounts` holds 2.x vaults, if you had any.
SecretSpace only reads it, for *Import*:

| File | What it is |
| --- | --- |
| `vault/<user>.vault.enc` | a 2.x vault |
| `vault/<user>.vault.enc.bak` | its previous version |
| `vault/<user>.vault.enc.base` | its sync state with a 1.x server |

The `.base` file is how merging tells a deletion apart from an addition. It
is encrypted with the same master password as the vault. Deleting it is safe
— the next sync just asks more questions than it needs to. Changing your
master password deletes it automatically, since it cannot be re-encrypted
without the old one.

This folder used to be called `data`. If you already have one, SecretSpace keeps
using it as-is and creates nothing new — rename it to `vault` yourself when
convenient, while the app is closed.

Vault writes go to a temporary file and are then atomically renamed into
place, so an interrupted save (full disk, power cut) cannot corrupt the vault.
If the main file is ever damaged, SecretSpace falls back to the `.bak` copy.

## Vault format

*(The 2.x vault file, which Import reads. The account files are described under [The account files](#the-account-files).)*

```
base64( "PMV2" || kdf_id(1) || iterations(4) || salt(16) || nonce(12) || ciphertext )
```

(Its marker is from the project's old name. The 2.x line is finished, so
that format is not changed; SecretSpace only reads it.)

The 9-byte header is passed to AES-GCM as additional authenticated data, so the
stored KDF parameters are covered by the authentication tag and cannot be
tampered with. New vaults use 600,000 PBKDF2 iterations; because the count
travels in the header, it can be raised later without breaking existing
vaults. Vaults written before this header existed are still read, and are
transparently re-encrypted at the current cost the next time you unlock.

## Security notes and limits

Worth knowing about, in the interest of not overselling this:

- **The server is trusted to be there, not to be honest.** It cannot read
  a vault, and the app refuses a vault key it cannot trace to you or to
  someone you checked. But it can refuse to serve, hand back an older copy
  of a vault, or drop one, and it sees who is a member of what and when
  they sync. Comparing fingerprints before the first share is what the
  protection against a dishonest server rests on.
- **Anyone who can read a shared vault can keep a copy.** Removing a member
  changes the key for what is written afterwards; it cannot take back what
  they already saw or exported.
- **The unlocked vault lives in memory in the clear**, and Python strings
  cannot be reliably wiped. Auto-lock limits the window; it does not close it.
- **Locking does not clear a copied password.** It stays pasteable until
  the 30-second auto-clear, so you can lock and then paste. Closing SecretSpace
  still clears it at once, since nothing would be left to clear it later.
- **Clipboard auto-clear only clears the live clipboard.** Since 5.4.0 a
  copied secret carries the marks that keep it out of Windows' clipboard
  history (Win+V) and cloud clipboard sync, and that most clipboard managers
  respect. One that ignores them keeps its own copy, which SecretSpace cannot
  reach; so does any program that reads the clipboard in those 30 seconds.
- **A 2FA code next to its password is one factor, not two.** Anyone who
  opens your vault has both. That is the trade-off for convenience; keep
  your most important accounts (email, bank) on a phone authenticator. The
  codes are made on this PC (RFC 6238); scanning a QR code is not supported
  yet, so paste the secret shown under it.
- **Card details, custom fields and attachments** in an export are not
  imported; SecretSpace warns when it sees them.
- **The unlock delay is a speed bump, not a boundary.** It slows guessing at
  the login screen and survives a restart, but it does nothing for a copy of
  the account folder. What protects a copy is the Secret Key, which Windows
  ties to your Windows user. Deleting `config.json` clears a penalty.
- **Archived entries still hold live passwords.** If you retire a login
  because the password leaked, archiving is not enough — use *Delete
  permanently* in the archive view.
- **Revision history keeps old passwords.** Up to 10 per entry, encrypted
  with the rest of the vault. Old passwords are often reused elsewhere or
  hint at your patterns, so if one leaked, use *Clear history* on that entry
  — it reaches your other PCs too. *Delete permanently* removes an entry's
  history with it.
- **The server's token is the sign-up code.** Anyone holding it can make an
  account on your server, until its admin sets another code. It does not open
  anyone's SecretSpace account. (On a server older than 5.1.9 it can also
  read and overwrite 2.x vaults kept there.)
- **The sync server is not a backup.** It holds one copy of a file your PCs
  also hold, and it will happily store a vault you damaged. It does keep the
  last 20 revisions, which is a safety net, not a backup strategy.
- **Changing the master password does not re-lock existing copies.** A copy
  of the account folder you saved, or one on a lost USB stick, still opens
  with the password it was written under (and the Secret Key). If you
  change it because the old one leaked, change the passwords *inside* the
  vault too — starting with email and banking.
- **This has not been independently audited.** The 3.0 cryptography is new;
  it was reviewed by its author only.

<!-- compatibility:start (the same text in all five repositories; tests/test_compatibility.py checks it) -->
## Compatibility

**From 5.0 every SecretSpace app and server has the same version number:**
6.x works with 6.x, and 5.x with 5.x. Before 5.0 the apps and the servers each had
their own numbers, and they did not line up: Windows 4.5 and Linux 2.4 are
the same app. Versions in one row belong together, and each needs a server
of the version shown **or newer**, for Windows or Linux alike.

| Windows app | Linux app | Server | Worth knowing |
|---|---|---|---|
| 6.0 and newer | 6.0 and newer | 6.0.0 | **a login is good for one server only**: every device and the server on 6.0 |
| 5.0 – 5.4 | 5.0 – 5.4 | up to 5.4.0 | post-quantum only; needs a 5.x server. Server 6.0 no longer serves it |
| 4.6 – 4.17 | 2.5 – 2.15 | 2.1.0 | keeps what a newer version added to your vaults, even if it does not know it |
| 4.5 | 2.4 | 2.1.0 | the web address: update every device before you use it |
| 4.4 | 2.3 | 2.1.0 | |
| 4.3 | – | 2.1.0 | no Linux release |
| 4.0 – 4.2 | 2.0 – 2.2 | 2.1.0 | the current account format |
| 3.x | 1.x | 2.0.0 | the format before it; newer servers keep serving it |
| 2.x | 0.x | up to 5.1.8 | one vault file per user; finished. Server 5.1.9 and newer no longer syncs it |

Before 5.0 the Android app had its own numbers too. It uses the same
accounts as the Windows and Linux apps, side by side with them:

| Android app | Server | Worth knowing |
|---|---|---|
| 6.0 and newer | 6.0.0 | a login is good for one server only, like every 6.0 app |
| 5.0 – 5.4 | 5.0.0 up to 5.4.0 | post-quantum only, like every 5.x app |
| 0.13 – 1.3 | 2.1.0 | a removed member's copy is deleted right after unlock (from 0.13.3; before, at the next Sync) |
| 0.1 – 0.12 | 2.1.0 | a removed member's copy stays, marked; from 0.3 an account can also live on the phone only |

- **Update the server first**, then the apps.
- **SecretSpace 6.0 needs 6.0 everywhere.** Server 6.0.0 refuses apps older
  than 6.0, and 6.0 apps need server 6.0.0. An app that is not updated yet
  says so and does not sync; its vaults open as always and nothing is lost.
  Accounts move to the new login by themselves at the first sync. Make a
  backup of the server before the update: a 5.x server must not run on a store
  that 6.0 has used. Behind a reverse proxy the server's admin enters the
  address the apps use, once.
- **Android opens accounts in the current format only** (Windows 4.x /
  Linux 2.x). An account still from 3.x / 1.x is refused until a PC
  converts it. Like 4.7 / 2.6, it tells the server what it is, and it opens
  a vault that needs a newer app **read-only**. 1.0 is its first stable
  version.
- **A removed member's copy is deleted** only by Windows 4.13, Linux 2.11 and
  Android 0.13 or newer. An older device keeps its last copy. From Windows
  4.14.1, Linux 2.12.1 and Android 0.13.3 it goes right after unlock, every
  time; before that, at the next Sync.
- **Every device of an account on 4.x / 2.x, or none.** Once one device has
  converted an account to the current format, 3.x / 1.x devices cannot sync
  it. A shared vault stays in the old format until every member's account
  is converted.
- **Before 4.6 / 2.5 an app drops entry fields it does not know** when it
  saves, and that then syncs to your other devices. Devices on different
  versions below that are fine as long as you do not use what only the newer
  one has (the web address of 4.5 / 2.4).
- **From 4.7 / 2.6 the versions are checked by themselves.** The app tells
  the server what it is, and the server (2.3.0 for Windows, 2.4.0 for Linux)
  can say that an app is too old. A vault can say which version it needs: an
  older app that knows the check opens it **read-only** instead of damaging
  it. Nothing asks for that yet. Older servers and apps work as before.
- **Server admin is a web page on the server from 5.1.0:**
  https://<server>/admin, on port 443 and from the local network only,
  with web admins set by `secretspace-setup admin password NAME`. The app
  window (Windows 4.14 - 5.0, Linux 2.12 - 5.0) is gone; on a 5.1 server it
  says where the page is. The 5.1 apps only link to the page. Server 5.1
  serves every 5.0 app; Android and iPhone are 5.1 from 5.1.1.
- **HTTPS with one command** needs server 2.2.1, and apps 4.0.1 / 2.0.1 to
  keep their sync state when the address changes.
- **SecretSpace 5.0 is post-quantum only.** Server 5.0.0 refuses apps older
  than 5.0 (they say so and change nothing), and 5.0 apps need server 5.0.0.
  Update the server and every device together. Each device can go straight
  to 5.0 from any 4.x / 2.x / Android / iPhone version: it publishes the
  account's post-quantum keys, adds the signatures and seals, and an owner's
  device gives every vault still protected the classic way a new key by
  itself. Accounts must have post-quantum keys to receive a shared vault.
  The iPhone app needs iOS 26 for every vault except the personal one.
- **Post-quantum protection** (before 5.0) needed server 2.6.0 (Linux) / 2.5.0 (Windows)
  and Windows 4.15, Linux 2.13, Android 1.1 or iPhone 0.2.1 (iOS 26). Turn
  it on only when every device of the account has an app that has it: an
  older app cannot open a vault key wrapped post-quantum. Older servers keep
  working; the switch then stays off. Post-quantum signatures on vault keys
  need server 2.7.0 (Linux) / 2.6.0 (Windows) and Windows 4.16; an app
  without them still accepts the key by its classic signature.
<!-- compatibility:end -->

## Versioning

The version shown in the UI lives in `version.py`. Bump `__version__` there on
release; `VAULT_FORMAT` tracks the on-disk container (`crypto_utils.MAGIC`) and
a test fails if the two drift apart.

Bump the **major** version when an older build can no longer safely use what
this one writes — as in 3.0, which keeps accounts instead of vault files. New features that older builds
handle harmlessly are a minor bump; fixes are a patch.

## Development

```
pip install -r requirements-dev.txt
python -m pytest -q
```

See the project layout above for what each module does. `gui.py` is
presentation only and never touches the cipher.

Tests point `SECRETSPACE_DATA_DIR` at a temporary directory, so running them
never touches a real vault. The conversion is tested on accounts that
SecretSpace 3.1.0 really wrote: `tests/fixtures/format1/`, made by
`tests/fixtures/make_format1.py`.

`test_sync_server.py` syncs two simulated PCs through a real server on a
free port. The server is a copy in `sourceFiles/tests/sync_server/`; refresh
it from the server repository when the server changes (its README says
how). `test_login_signature.py` moves accounts from a real 5.4 server to 6.0,
and tries the login against dishonest servers with HTTPS certificates of
their own; what is signed is checked against `fixtures/login-vectors.json`,
which every app and the server share.

GitHub Actions runs the same tests on Windows with Python 3.12 and 3.13 for
every pull request and every push to `main`
(`.github/workflows/tests.yml`). Its `smoke` job (5.1.2) also runs the real
app on the runner's desktop, from source, with a throwaway data folder:
`sourceFiles/gui.py` must start and keep running, then
`tools/smoke_gui.py` unlocks a made-up account, opens Settings and an entry,
copies a password, closes the app as its window's X does and checks that the
copy was cleared. Its screenshots are kept as the run's `screenshots-windows`
artifact (CI passes `--screenshots`; without it no screen is grabbed).
`python tools/smoke_gui.py OUT_DIR --no-clipboard` does the same on a PC
without touching its clipboard or taking screenshots.

## Formerly PassMan

**Formerly PassMan.** The project was renamed to SecretSpace in November
2026, because another password manager already uses the name PassMan. The
names you see changed then; SecretSpace 3 still carried the old name where
nobody looks — in the labels its keys are made with, in the markers at the
start of its files, in the name of its data folder. **Since 4.0.0 nothing
the app makes carries the old name.** That is why 4.0.0 has a new file
format and converts an account from SecretSpace 3; the cryptography itself
is unchanged.

## License

The app's typeface, Manrope, is bundled under the SIL Open Font License
(`sourceFiles/Manrope-OFL.txt`).

A copy of the [Public Suffix List](https://publicsuffix.org) (Mozilla and
contributors) is bundled under the Mozilla Public License 2.0, unchanged and
with its notice: `sourceFiles/public_suffix_list.dat`.

SecretSpace (this client) is free software under the **GNU General Public
License v3.0 only** (GPL-3.0-only) — see [LICENSE](LICENSE). You may use,
study, change and share it; if you distribute a changed version, it must stay
under the same licence, with its source.

The other SecretSpace repositories (the Windows and Linux clients and sync servers)
are free software under the same licence.

The 12-word recovery phrase uses the BIP39 English word list from
[bitcoin/bips](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt).

Security issues: please report them privately, see [SECURITY.md](SECURITY.md).
