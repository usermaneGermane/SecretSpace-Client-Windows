# SecretSpace security design

This document is for people who want to judge SecretSpace's security: users
who care, reviewers, and anyone thinking of reporting a problem. It describes
the code as it is on the `main` branch of each repository in December 2026:
the apps 6.0.1, both servers 6.0.0, the browser extension 5.4.0. If the code
and this document disagree, the code is right and this document has a bug. Please report it.

File paths are given as `<repository>/<path>`. All repositories are public at
`https://github.com/usermaneGermane/`. The desktop apps for Windows and Linux
share most of their code; when a path names the Windows repository, the Linux
repository has the same file unless stated otherwise.

## Contents

1. What SecretSpace is
2. What is protected, and from whom
3. Keys and encryption
4. What the sync server stores and sees
5. Sharing vaults
6. Recovery
7. Trusting the server: certificates and HTTPS
8. The browser extension
9. AI agents (MCP) and the command line
10. The phones
11. Updates and downloads
12. Known limits and non-goals
13. Reporting a problem

## 1. What SecretSpace is

SecretSpace is a password manager under the GPL. There are apps for Windows,
Linux, Android and iPhone, and a browser extension for the desktop apps. It
works fully on one device with no server and no internet. You can run your own
sync server (Windows or Linux) to keep devices in step and to share vaults
with other people. There is no hosted service.

## 2. What is protected, and from whom

**What is protected:** the contents of your vaults (entries, passwords, notes,
2FA secrets, history, the change log) and the names of your vaults.

**What SecretSpace is built to withstand:**

| Threat | What protects you |
|---|---|
| A lost or stolen device, or a copy of its disk | Vault files are encrypted. Opening them needs your master password, slowed down with Argon2id. The Secret Key is also needed, and it is locked to the device: by Windows (DPAPI), the Linux login keyring, the Android Keystore or the iPhone Keychain. See section 3 for the exceptions. |
| A sync server that is malicious, hacked, or copied | The server stores only encrypted data. It never gets your master password, Secret Key, recovery phrase or any vault key. A stolen copy of the server cannot be attacked by guessing your password alone, because the 128-bit Secret Key is also needed. The server also cannot give your devices a vault key of its own making, and since 5.4 it cannot get one by adding a member of its own, delete your own vaults from your devices, or bring back an old key (sections 4 and 5). Since 6.0 a login you make at one server is worth nothing at another (section 4). |
| Someone on the network | Use HTTPS with the server's own certificate (section 7). Even over plain HTTP, vault data stays encrypted, but an attacker could take over your account on that server. |
| Other users of the same computer | Account folders are private to your operating-system user (folder mode 0700 on Linux; your own profile folder on Windows). Local "doors" for the browser and AI agents can be opened by your user only, and need a random key kept in a file only you can read. The Windows installer lets only you, administrators and the system change the program's folder, also outside your profile. |
| A future quantum computer reading today's recordings | Vault keys are wrapped with a hybrid of X25519 and ML-KEM-768, and signed with Ed25519 and ML-DSA-65 (section 3). |
| A person you removed from a shared vault | The vault gets a new key. They cannot read anything written after their removal. The new key goes only to members confirmed on the device that makes it (section 5). |

**Out of scope (SecretSpace cannot protect against these):**

- Malware, or a person, using your computer or phone while SecretSpace is
  unlocked. Such a program can read the app's memory, its windows, the
  clipboard, and the files that let the browser extension and AI agents talk
  to the app. No password manager can stop this.
- Malware that runs as your user even while SecretSpace is locked. It can wait
  and record your master password when you type it.
- An administrator (root, Administrator, SYSTEM) of your device.
- Anything a person already saw. Someone you share a vault with can copy or
  export what they can read. Removing them does not undo that.
- A weak master password on a device where the Secret Key is stored under that
  same password only: Linux without a usable login keyring, a phone whose key
  store does not work, and copies made before Linux 5.3.6 or phones 5.1.7 (see
  section 3). There, a stolen copy of the device's files is only as strong as
  your master password and Argon2id.

## 3. Keys and encryption

The cryptography is in `SecretSpace-Client-Windows/sourceFiles/account_crypto.py`
(pure functions, no files). The phone apps reimplement it
(`SecretSpace-Android/core/src/main/kotlin/secretspace/core/AccountCrypto.kt`,
`SecretSpace-iOS/Sources/SecretSpaceCore/AccountCrypto.swift`). Their tests are
held byte for byte to test vectors made by the Windows app's own code.

### Libraries

- Windows and Linux: Python `cryptography` (AES-GCM, HKDF, X25519, Ed25519,
  Argon2id, ML-KEM, ML-DSA). On Linux, Argon2id can come from `argon2-cffi`.
  ML-KEM and ML-DSA can come from bundled pure-Python libraries (see below).
- Android: BouncyCastle (`bcprov-jdk18on` 1.87).
- iPhone: Apple CryptoKit. ML-KEM and ML-DSA need iOS 26 or newer.

### From your master password to your vaults

```
master password --Argon2id(salt)--+
                                  +--HKDF-SHA256--> Account Unlock Key (stays on the device)
Secret Key (128 bits) ------------+   |-----------> Login Key (sent to the server to log in)
                                      \-----------> login seed (Ed25519; signs the login,
                                                    stays on the device)

Account Unlock Key --AES-256-GCM--> keyset
keyset = X25519 private key, personal vault key, Ed25519 seed, recovery proof
X25519 + ML-KEM-768 keys --unwrap--> the key of each further vault
vault key --AES-256-GCM--> the vault's entries
```

- **Argon2id**: 64 MiB of memory, 3 passes, 1 lane, 32-byte output, 16-byte
  random salt (`ARGON2_*` in `account_crypto.py`). The cost and salt are
  stored in the keyset's header. That header is AES-GCM associated data, so
  changing it breaks decryption. A file asking for more than 1 GiB, 20 passes
  or 16 lanes is refused (`_check_cost`).
- The master password is Unicode-normalised (NFKC) first, so the same password
  works on every system.
- **Secret Key**: 128 random bits made on the device when the account is
  created. It is shown as `A4-` plus 27 characters, on an Emergency Kit you
  save or print. It is never sent to the server.
- **Account Unlock Key**, **Login Key** and **login seed** (since 6.0) come from
  HKDF-SHA256 with different labels and the username. Knowing the Login Key
  tells nothing about the other two.
- **Keyset**: made with fresh random values (`new_keyset`): an X25519 key pair,
  a 256-bit personal vault key, a 32-byte Ed25519 seed and a 32-byte recovery
  proof. It is sealed with AES-256-GCM under the Account Unlock Key.
- **Vault files**: each vault has its own random 256-bit key. The file is
  AES-256-GCM with a 12-byte random nonce. The header (format marker, vault id,
  key generation) is associated data, so a file cannot be passed off as
  another vault's (`encrypt_vault`, `decrypt_vault`).
- **Vault names** are sealed with AES-GCM under a key derived from the vault
  key and bound to the vault id (`seal_vault_name`). The server never sees
  them.

### Where the Secret Key is kept on a device

So that you only type your master password, each device keeps the Secret Key
after you enter it once (`SecretSpace-Client-Windows/sourceFiles/secret_store.py`):

- **Windows**: protected with DPAPI, bound to your Windows user. A copy of the
  account folder on another PC or another Windows user cannot read it.
- **Linux (since 5.3.6), Android and iPhone (since 5.1.7)**: encrypted with
  AES-GCM under a key made from **both** the master password (Argon2id with its
  own salt) and a random 32-byte device key, joined with HKDF-SHA256. The
  device key is kept in the login keyring (Secret Service) on Linux, wrapped by
  the Android Keystore, or in the iPhone's Keychain ("this device only", never
  synced). A copy of the app's files alone gives no way to test a guessed
  password. An older record is changed at the next unlock.
- **When there is no usable key store** (for example Linux without a login
  keyring): encrypted under the master password alone, as before those
  versions. A copy of the files is then only as strong as the master password.
  The Secret Key still protects everything on the server.

If the device key is lost (a reset login keyring, a new phone), the app asks
for the Secret Key from the Emergency Kit.

### What an account folder shows

`account.json` (`SecretSpace-Client-Windows/sourceFiles/accounts.py`) is
needed before the account is open, so a part of it is readable. Since Linux
5.3.7, Windows 5.3.8 and phones 5.1.8 (file format 3) everything else is one
AES-256-GCM blob, the same in every app. Its key is HKDF-SHA256 of the
personal vault key with a label of its own, and its associated data is a
marker and the username (`seal_account_info`).

| Readable | Why |
|---|---|
| file format | to know how to read the file |
| username | shown on the unlock screen, and goes into the key derivation |
| the personal vault's id | names its file |
| the stored Secret Key record | needed to unlock; protected as above |
| the server's address, certificate fingerprint and account state | the unlock screen says "On a server"; recovery needs it |
| a damaged earlier blob, if you chose to go on without it | still encrypted; it may hold the key of a vault that is on no server |

**Sealed**: vault names, ids and wrapped keys, contacts with their keys and
whether you checked them, who is confirmed for each vault, the vault keys seen
before (as hashes), roles, sync state, and the settings for AI agents,
the browser and Windows Hello. The list above is an allow list: a new field is
sealed unless someone adds it there.

- **Moving over**: the first unlock with such a version seals the file. The
  new content is opened again and compared before it replaces the file, in one
  step, and no readable copy is kept. If anything fails, the old file stays,
  the account opens, and the next unlock or change tries again.
- **Damage is said, not hidden**: a blob that is missing, changed or another
  account's stops the unlock with a message on the desktop. On a phone only
  the Personal vault opens, and nothing syncs. Going on without the blob is
  your choice in a dialog that says what is lost: the contacts you checked,
  vaults that are on no server, and the settings.
- **Older versions** (desktop 5.3.6, phones 5.1.7 and before) refuse the file
  as made by a newer SecretSpace. They would otherwise have opened it as an
  account without contacts.
- **What it does not do**: someone who can *write* to the folder can put back
  an older copy of the file, also a readable one from an older version, and
  the app cannot tell. The number of vaults is visible from the vault files,
  the rough amount of data from the blob's size. Backups made by an older
  version stay readable.

### Post-quantum protection

Since 5.0, post-quantum protection is always on.

- Each account has an **ML-KEM-768** key pair and an **ML-DSA-65** key pair.
  They are derived with HKDF from the personal vault key
  (`pq_seeds`), so every device of the account gets the same keys without
  storing anything new. They are not derived from the X25519 key, which a
  quantum computer could recover from its public half.
- The account publishes both public keys to the server, signed twice: with its
  Ed25519 key (which contacts already know) and with the new ML-DSA key (proof
  that the account holds it). Other devices check both signatures before using
  them (`sign_pq_keys`, `verify_pq_keys`). The server keeps them set once and
  refuses a replacement.
- **Wrapping a vault key (hybrid, wrap version 3)**: a fresh X25519 key pair
  and an ML-KEM-768 encapsulation to the member. The two shared secrets go
  through HKDF-SHA256 together. The vault key is then sealed with AES-256-GCM,
  with the vault id and the member's name as associated data
  (`wrap_key_pq`). The vault key stays safe as long as either X25519 or
  ML-KEM-768 is unbroken.
- **Signing**: every wrapped key carries an Ed25519 signature and an ML-DSA-65
  signature by the account that wrapped it (section 5). Change-log lines are
  signed with Ed25519 one by one, and each author's new lines are also covered
  by an ML-DSA-65 "seal" (`SecretSpace-Client-Windows/sourceFiles/changelog.py`).
- The **fingerprint** you compare with other people is 24 digits from SHA-256
  over all four public keys (X25519, Ed25519, ML-KEM, ML-DSA)
  (`fingerprint_v2`).
- The 5.x server refuses classic (X25519-only) wrapped keys and wrapped keys
  without an ML-DSA signature. Old classic copies stay readable until the
  vault gets a new key. An owner's device gives such a vault a new key by
  itself at sync, once every member has post-quantum keys and, since 5.4, is
  confirmed for that vault on that device (section 5). Otherwise the vault is
  marked "Check the members of this vault" and keeps its key (`upgrade_state`
  in `SecretSpace-Client-Windows/sourceFiles/account_sync.py`).
- **Not post-quantum, by choice**: AES-256-GCM, Argon2id and HKDF-SHA256 are
  already considered safe. The Secret Key and the recovery phrase are 128
  bits, which is about 64 bits against a quantum search (the class of
  AES-128).
- **Linux**: Ubuntu 22.04, 24.04 and 26.04 ship a `cryptography` without
  ML-KEM and ML-DSA. The .deb then uses bundled, hash-pinned pure-Python libraries
  (kyber-py, dilithium-py; `SecretSpace-Client-Linux/sourceFiles/pq_fallback.py`,
  `SecretSpace-Client-Linux/deb/vendor.txt`). They give the same results but
  are slower and **not constant-time**: the time a step takes depends on the
  secret key. They use one when a vault's key is opened (ML-KEM, after an
  unlock and at a sync), when something is signed (ML-DSA, at a sync and when
  sharing), and each time the keys are made again from the keyset. Timing this
  well mostly needs code running on your own PC, which is out of scope; the
  sync server sees response times too, with network noise. No attack is known
  to us, and none was measured or ruled out. The X25519 and Ed25519 beside
  them are always native, so a leaked post-quantum key alone opens and forges
  nothing today. The app takes each of the two from `cryptography` where it
  has it, and says in Settings and in `secretspace-cli status` which code is
  in use (since 5.3.7). This is an accepted risk: without the bundled code
  there would be no post-quantum protection there. It ends by itself when the
  system has `cryptography` 49 or newer. The Linux README says the same for
  users ("Post-quantum on Ubuntu's cryptography").
- **iPhone before iOS 26**: the personal vault works; other vaults are skipped
  at sync with a message, because they need ML-KEM.
- **TLS**: the servers and the Python apps do not choose key-exchange groups.
  What is used depends on the OpenSSL underneath. OpenSSL 3.5 and newer prefer
  the hybrid X25519MLKEM768. The project reports that the Windows builds bundle
  OpenSSL 3.5 and that a server on Ubuntu 26.04 negotiates X25519MLKEM768; on
  Ubuntu 24.04 (OpenSSL 3.0) it does not. Android was not checked. Vault data
  is encrypted end to end either way.

### Older formats

- Accounts made by SecretSpace 3 (format 1) are read so they can be converted,
  then written in the current format. Their Ed25519 seed and recovery proof
  were derived from the X25519 key; they are kept as they were, so old
  signatures still verify.
- Vault files from SecretSpace 2.x (one file per user, PBKDF2-SHA256, AES-GCM)
  are only read, by the importer (`crypto_utils.py`, `vault.py`).

## 4. What the sync server stores and sees

The server is one Python file with no third-party packages:
`SecretSpace-Server-Linux/server/secretspace_server.py` (the Windows server's
copy is identical). Its data lives under `<store>/_v2/`.

**The server stores, per account:**

- the username, when it was made, and whether it is disabled;
- a hash of the Login Key (scrypt, N=2^14, r=8, p=1), and since 6.0 the public
  key that belongs to the login seed;
- the public keys: X25519, Ed25519, ML-KEM-768, ML-DSA-65, and the signatures
  on the post-quantum keys;
- the keyset, sealed under the Account Unlock Key (password + Secret Key);
- the recovery copy of the keyset, sealed under the 12-word phrase, and since
  5.4 the account's signature on it;
- the Argon2id salt and cost;
- a hash of the recovery proof;
- the list of its vaults.

**Per vault:** the encrypted vault data, a revision number and up to 20 older
revisions; the sealed name; the key generation; each member's name, role
(owner, editor, reader) and wrapped copy of the vault key with its signatures.

**Logs (plain text on the server):**

- `logins.log`: logins, accounts made, recoveries, password changes and what
  admins did, with time, username and IP address;
- `attempts.log` (server 5.4.0): failed logins and recoveries, and pauses (one
  line each). Before, they were in `logins.log`, where a flood of them could
  push out who had logged in;
- `vaults/<id>/audit.log`: vault made, renamed, deleted; each upload with its
  revision; members added, removed or changed; key changes. With time, who,
  and IP address. A vault's owners can read it in the app.
- the access log: every request line (without the query string) and the client
  IP address. Paths contain usernames and vault ids. No bodies. It goes to the
  server's output (on Linux, the system journal) or to a log file, and the
  last 500 lines are kept in memory for the admin page.
- The audit logs are moved aside at 2 MB and a log file at 5 MB, keeping one
  older file each.
- Since 5.1.10 an admin can shorten the IP addresses in all of these to their
  network, or leave them out, and have audit lines removed after a number of
  days. The default is full addresses and no removal. Older lines are not
  rewritten, and backups keep their copies. How long the system journal keeps
  lines is the system's own setting.

**So the server can see:** who has an account; when and from which IP address
(also when its logs leave it out) each account logs in and syncs; which
accounts are members of which vaults, with which role; how large each vault is
and when it changes; which app and version each device uses (the
`X-SecretSpace-Client` header, for example `windows/5.3.6`). The admin web
page shows much of this.

**The server cannot see:** your master password, Secret Key, recovery phrase,
any vault key, vault names, entries, the change log inside a vault, or which
entry was changed.

**What a dishonest server could still do:**

- Refuse service, delete data it holds, or lock an account.
- Say that a vault is gone or not yours. A vault this account made or ever
  owned then stays on your device, marked "Not on the server any more", and you
  decide. One that was only ever shared with you as editor or reader is deleted
  from the device, as after a real removal; its owners still have it.
- Serve an older revision of a vault (same key). Nothing new becomes readable,
  but edits could appear undone. The version that was replaced on your device
  goes into the entry's history (since 5.4), so the newest password is still
  there. An entry that is missing from the older revision is not dropped: the
  app asks (one in the archive goes).
- Add names to the list of a vault's members. They get no key (section 5); you
  are asked to check the members.
- Send a recovery copy that is not yours. With a wrong signature it is ignored;
  without one it is kept beside the copy your device has, never instead of it
  (section 6).
- Invent a new vault "shared with you" by a person it invented. It shows as
  shared by someone whose fingerprint you never checked. Do not put secrets
  into a vault from someone you did not expect one from.
- Lie about public keys at the first share, if you do not compare fingerprints
  (section 5).

**What the apps do not take from a server** (since 5.4): a vault id that is not
exactly 32 lower-case hexadecimal digits (it names files on the device); a
second vault with the Personal vault's id; public keys under another name than
the one asked for; a reply larger than 4 MiB (a vault: about 10.7 MiB); a
redirect to another address, which would carry the login with it.

**Logging in** (since 6.0). A session needs the Login Key and an Ed25519
signature by the login seed's key. Signed are: what it is for, the username, a
one-time number from the server (good once, for two minutes), the SHA-256 of
the certificate the device sees on that very connection, and the address it
uses. The server takes only its own certificate, or an address its admin
entered for a reverse proxy. So a server you log in to cannot use that login
at another one, and neither can someone who only has the Login Key.

- A new master password and a recovery change how the account logs in. They
  carry the same kind of signature by the account's signing key from the
  keyset, whatever session asks.
- An account from 5.x has no public key for its login on the server. A right
  Login Key then opens a session that can only hand that key in, and only
  with a signature by the account's signing key. The app does this once per
  server and remembers it in the sealed part of `account.json`. A server that
  asks for it again does not get it until you confirm that a backup from before
  6.0 was put back (`LoginForgotten` in `account_sync.py`).
- The signature is not post-quantum: the server has only Python's standard
  library, and an iPhone before iOS 26 has no ML-DSA. The Login Key is still
  required and is symmetric.
- What a message looks like: *Logging in* in the server's README.

**Other server facts:**

- **Calls without a login**: anyone who can reach the server can ask for the
  start of a login (a username's Argon2id salt and cost), ask for a recovery
  copy, and try to log in, recover or sign up. A name with no account gets a
  made-up answer of the same shape, the same every time, after the same work,
  and a failed login or recovery reads the same for every name. The recovery
  copy opens only with the 128-bit phrase.
- **Limits on trying** (server 5.4.0): 10 wrong tries of a username from one
  address in 15 minutes make that address wait a minute for that name, whether
  or not it has an account. All addresses together get 100 wrong tries of one
  name, then 6 a minute; the last 16 addresses the account logged in from do
  not wait for that. Each address has 300 failed tries of any name, then 20 a
  minute, and 120 questions about names, then 12 a minute. Successful logins
  and syncing are not counted. An IPv6 address counts by its /64 network.
  - *Why by address:* up to 5.3 ten wrong tries by anyone paused the name for
    everyone, so a stranger could keep the owner out with one request every
    few seconds. The Login Key is 256 bits and cannot be guessed, so the count
    is about noise, not about keeping a key safe.
  - *What it costs:* someone with many addresses gets more tries than before,
    but never more than about 8,700 a day for one name. And by using those up
    they can still keep out a device from an address the account has not logged
    in from. The list of known addresses is in memory only, so for a while
    after a restart that is every device that logs in again.
- **Rights are looked at when a change is made** (server 5.4.0), in the same
  step as the change: session, role, and the key generation the request began
  with. A request held open from before a removal, a key change or a password
  change changes nothing.
- **Connections** (server 5.4.0) are limited in number, in total and per
  address, and in time: handshake, headers, body and answer. The admin page
  closes a connection from outside its networks before HTTPS.
- **On a Windows server** (5.4.0) `C:\ProgramData\SecretSpace Server` is open
  to administrators and the server only. Up to 5.3 every user of that PC could
  add files to it, a session or an admin among them. Setup and every upgrade
  repair it and do not use what another user put there.
- **What still tells that a name has an account**:
  - the server answers with a name as it was made, because the apps need it for
    the keys, so an unusual spelling (`McDonald`) shows that the account exists;
  - an answer that changes over time, or a recovery copy still in the
    SecretSpace 3 format;
  - "already an account", for someone with the sign-up code.
- **Behind a reverse proxy** on the same machine all devices share the address
  127.0.0.1, which has no limit for an address, and they share the count of 10
  wrong tries for a name. The proxy must then limit addresses.
- Sessions last 12 hours. They are stored under their SHA-256 hash, so a copy
  of the store logs nobody in. Changing the master password ends the other
  sessions.
- Creating an account needs the server's sign-up code (or, if none is set, the
  server's token). Sign-up can be closed.
- The server refuses apps older than 5.0.0.
- The old SecretSpace 2.x route (`/vault/<name>`, one shared token for all)
  is gone since 5.1.9: it answers 410 to everyone, whatever token is sent. The
  server's token is now only the sign-up code, until an admin sets another.
- Vault files that 2.x apps stored are kept beside `_v2/` and are not served.
  They are protected by their 2.x master password alone (PBKDF2, no Secret
  Key). Whoever runs the server can delete them after they were imported.
- A deleted vault or account is moved to `<store>/_v2/deleted/`, not erased.
  Whoever runs the server can restore it or empty that folder.

**The admin web page** (since 5.1) runs on its own HTTPS port (443 by default,
can be turned off):

- It has its own admin users with passwords of at least 12 characters, stored
  as scrypt hashes (N=2^15).
- Only loopback and private networks may open it by default.
- Sessions use a `__Host-` cookie that is HttpOnly, Secure and SameSite=Strict.
  They end after 30 minutes idle or 8 hours. Every form has a CSRF token and
  the Origin header is checked. The page sends a strict Content-Security-Policy
  and loads nothing from outside.
- After 5 failed logins in 15 minutes there is a 30-second backoff.
- Actions that need root (port, firewall, certificate, update, restart) go
  through a small helper with a fixed list of actions and checked arguments.
  On Linux it is a root service on a Unix socket only the server's account may
  open. It never runs a shell string.
- An admin can disable or delete accounts, remove members and delete vaults.
  An admin cannot read any vault.

## 5. Sharing vaults

- You can share a vault only with someone who already has an account on the
  same server, and who has post-quantum keys.
- Your device fetches their public keys from the server, shows their
  fingerprint, wraps the vault key to them, signs the wrapped key, and uploads
  it.
- **Compare fingerprints** with the person (in person or by phone) before you
  share anything important. Until you do, their keys are "not checked": they
  were taken on first use. A dishonest server could give you its own key
  instead of theirs at that first moment. After that, your device remembers
  their keys and refuses a change.
- **Who gets a new key** (since 5.4). The server keeps the list of members, so
  the list alone is not believed. Each device keeps its own list per vault,
  sealed: the members you shared it with or confirmed on that device, with the
  fingerprint seen then (`confirmed_members`). A new key goes to those members
  only, and only if their keys are still the same. Knowing somebody from
  another vault is not enough. With anyone else in the vault no key is made:
  the app shows each name and fingerprint, and you confirm or remove them.
  Vaults shared before 5.4, and an owner's second device, are asked about once.
- **Roles**: owner, editor, reader. The server refuses an upload by a reader.
  The app shows readers no edit actions.

**Why the server cannot hand out its own vault key**
(`check_key` in `SecretSpace-Client-Windows/sourceFiles/account_sync.py`). Each
wrapped key is signed over: the vault, the key generation, the member, the
wrapped key, and the signer. A device takes a vault key only if:

- the Ed25519 signature verifies, and the ML-DSA-65 signature verifies whenever
  the signer's post-quantum keys are known to the device;
- for a vault the device does not have yet: the signer may be anyone, and is
  remembered on first sight (shown as "not checked");
- for a new key of a vault it already has: the signer is this account, the
  person who signed the current key, or someone whose fingerprint you
  compared;
- the key generation never goes back, and the key never changes within the
  same generation. The device remembers the generation and a hash of every key
  it has seen for a vault, also after the vault is gone from it (since 5.4). A
  lower generation is taken with one key only: the newest one it has seen,
  which is what a vault that was deleted and put back, or moved to another
  server, comes with. An older key is refused under any generation.

Otherwise the key is refused and nothing of that vault is sent.

**Removing a member** gives the vault a new key in one step: the owner's device
re-encrypts the vault and its name, wraps the new key to everyone who stays,
and the server swaps it all at once and drops the older revisions. Uploads
under the old key generation are refused. Everyone who stays must be confirmed
first (above). A removed member's device deletes its copy at the next sync,
unless that account made the vault or was ever its owner: that copy stays and is
marked. What they saw before, they may have copied.

**The change log** inside each vault records who added, edited, archived,
restored or deleted which entry, and which fields changed, never the values.
Each line is signed by its author. A member cannot write a line in someone
else's name. Anyone who can write the vault can leave lines out; the server's
audit log of uploads is the cross-check. Viewing and copying are not recorded,
by design.

## 6. Recovery

- When you create an account you get a **12-word recovery phrase** (BIP39
  English, 128 random bits plus a checksum). A second copy of your keyset is
  sealed with a key derived from the phrase (HKDF, no slow KDF: the phrase is
  random). That copy is on your device and on the server.
- With the phrase alone, on any device, you can open the keyset and set a new
  master password. This works even if you lost both your password and your
  Emergency Kit.
- **The copy is signed** (since 5.4): with the account's Ed25519 key, over the
  account name and the copy. Your other devices replace theirs only with a copy
  whose signature is right, and never go back to one they replaced. A server
  before 5.4 does not keep the signature, and older apps do not make one. Such a
  copy is checked for its form and kept beside the earlier one, and a recovery
  on that device tries both.
- To change the password on the server, the device also proves it opened the
  keyset (the recovery proof, stored on the server only as a hash). The server
  never sees the phrase.
- After a recovery: a new master password, a **new phrase** (the old one stops
  working on the server), and, unless the device can still read the old
  Secret Key (Windows DPAPI), a new Secret Key and Emergency Kit. Every session
  of the account ends. The keyset itself stays the same, so every vault and
  share keeps working.
- Treat the phrase like a passport: anyone who has it can take over the
  account.
- There is no company recovery: a server's admin cannot give a member back
  their account or their access to a vault. It is planned, not built. There is
  also no "forgot my password" without the phrase. If you lose the master
  password and the phrase, the personal vault is gone. Shared vaults can be
  shared with you again.

## 7. Trusting the server: certificates and HTTPS

- The server can serve HTTPS (TLS 1.2 or newer). Its setup makes a self-signed
  certificate: an EC P-256 key, valid 10 years, with the server's IP
  addresses and names in subjectAltName
  (`SecretSpace-Server-Linux/server/secretspace_setup.py`, `make_certificate`).
- Each device is given the server's certificate file. The device then trusts
  **only that certificate** for that server, plus the normal hostname/IP check:
  - Windows and Linux: `ssl.create_default_context(cafile=...)`, which loads
    only that file (`SecretSpace-Client-Windows/sourceFiles/sync_client.py`).
  - Android: a key store holding only that certificate
    (`SecretSpace-Android/core/src/main/kotlin/secretspace/core/AccountServer.kt`).
  - iPhone: the certificate the server shows must be exactly that one
    (`PinnedTrust` in `SecretSpace-iOS/Sources/SecretSpaceCore/AccountServer.swift`).
- Without a certificate file, the system's normal certificate list is used.
- A new certificate on the server means every device must be given the new
  file. There is no silent trust on first use.
- **Redirects are never followed** (since 5.4): the login would go along to an
  address you did not enter. The app says so instead.
- **Plain HTTP** is possible (for a server on the same PC, for example). The
  desktop app asks before using an `http://` address of another machine
  (`is_plain_remote` in `account_sync.py`). Over HTTP, someone on the network
  can take over the session, and so act as you on that server (delete what it
  holds). There is no certificate to sign, so the signed login does not stop
  someone in between. They still cannot read a vault.

## 8. The browser extension

The extension (repository `SecretSpace-Browser`) is for Chrome, Edge, Brave and
Firefox. It has no account and no server. It talks only to the SecretSpace
desktop app on the same PC.

```
web page -- content script -- extension background
         -- native messaging (stdin/stdout)
         -- helper: secretspace-cli (no secrets, no vault)
         -- local pipe with a random name and key
         -- the running, unlocked SecretSpace app
```

- **Who may start the helper**: the native-messaging host manifest lists only
  the extension's own IDs: three Chromium IDs (unpacked, Chrome Web Store, Edge
  Add-ons) and one Firefox ID
  (`SecretSpace-Client-Windows/installer/browser/*.json`,
  `SecretSpace-Client-Windows/sourceFiles/browser_access.py`).
- **Off by default**: Settings → Browser autofill. Turning it on asks for the
  master password.
- **Pairing**: once per browser profile. The extension and the app exchange
  X25519 public keys. Both show the same 4-digit code. The pairing exists only
  if you press Allow in the app. A profile's keys stay in the extension's
  IndexedDB; the app keeps its pairings encrypted in the account folder.
- **Every later message** is sealed between the extension and the app:
  X25519, then HKDF-SHA256, then AES-GCM with a counter and a timestamp
  against replay (`browser_access.py`, `SecretSpace-Browser/src/sealing.js`).
  The helper and the pipe never see a password.
- **When it fills**: never when a page loads, and never without a real click
  by you (`isTrusted`) on the SecretSpace icon in a field, or on the toolbar
  window or its shortcut. Hidden, see-through or off-screen fields are not
  filled (`SecretSpace-Browser/src/content.js`).
- **Which site**: the address comes from the browser (the frame's
  `sender.url` or the tab's URL), never from the page's content. Matching
  (`SecretSpace-Client-Windows/sourceFiles/site_match.py`): the page's
  host is the entry's host or a subdomain of it, never the other way round; a
  leading `www.` of the entry's host is ignored. An entry for a public suffix
  (`github.io`, `co.uk`), or for a parent of one, is not offered on hosts below
  that suffix. The suffixes, with the list's private section, are a bundled
  copy of the Public Suffix List; if it cannot be read, only equal hosts match.
  `http://` pages only for
  entries whose address is `http://`; an IP address matches only itself;
  entries with ssh/sftp/rdp addresses are never offered on web pages.
- **What a browser can get**: a list of names and usernames for the site (no
  secrets); then one entry's username and password, for that site only.
  Archived entries are never offered. A locked app asks you to unlock first.
- **2FA codes**: the app asks for the master password **every time** a code is
  filled. Windows Hello does not count for this.
- **Saving and updating logins**: nothing is stored without your Save or Update
  in the app's own window. The extension keeps a submitted login in browser
  session memory for at most 5 minutes.
- Every fill, pairing and save is logged on the device, encrypted, without the
  value.
- The extension makes no network requests of its own and collects no data
  (`SecretSpace-Browser/PRIVACY.md`).

## 9. AI agents (MCP) and the command line

**AI agents** (`SecretSpace-Client-Windows/sourceFiles/ai_access.py`,
`mcp_server.py`, `ai_ui.py`):

- Off by default. Turning it on, and choosing which vaults AI agents may use,
  asks for the master password. Only vaults you mark are ever offered.
- `secretspace-cli mcp` is an MCP server that an AI tool starts. It opens no
  vault. It asks the unlocked app over a local pipe.
- `list_entries` gives entry names, usernames, web addresses, vault names, ids
  and which fields exist. **This does reach the AI tool**, and through it
  possibly the AI provider. Secrets are not included. The app asks **every
  time** in a window that names these fields and the number of entries (since
  Linux 5.3.7 and Windows 5.3.8; before, it answered without asking). *Names
  only* leaves out usernames and web addresses. It is off until you tick it,
  and then remembered. A search is done by the app, and with *Names only* it
  looks in the names only, so it cannot be used to guess the rest.
- `run_with_secrets` runs one command with chosen fields (password, username,
  address, notes, 2FA code) as environment variables. The app shows the command
  and what it would get in a window, **every time**. Allow can only be pressed
  after 1.5 seconds, and for a command longer than its box only once its end
  was in sight or the details were opened. Characters that show as nothing are
  written out, long runs of spaces are counted. Nothing is remembered between
  runs.
- Which file a command starts is settled **before** you are asked
  (`run_program.py`): a bare name such as `git` is looked up in the folders of
  PATH only, never in the folder the command runs in or the AI tool was
  started in. The window shows the file's full path, and exactly that file is
  started, not if it changed while you were asked. What an allowed program
  starts in turn is up to that program. On Windows a batch file (`npm.cmd`) is
  run by the system's own `cmd.exe`, and an argument that `cmd.exe` could read
  as a command (`" % ! ^ & | < >` or a line break) is refused.
- Secrets go to the command, not to the model. The command's output is
  returned with the secret values removed, also in common encodings (URL, JSON,
  hex, UTF-16, and base64 also of a longer text such as `user:password`), and with
  *Names only* the usernames and addresses it was given too. This is a
  help against accidents, not a wall: an allowed command can do anything with
  what it gets, including send it elsewhere. Read the command before you
  allow it.
- Variable names that change how programs run (PATH, LD_*, PYTHON*, and
  similar) are refused.

**Command line** (`SecretSpace-Client-Windows/sourceFiles/cli.py`,
`cli_agent.py`): `secretspace-cli unlock` starts a short session that keeps the
account's open keys in memory, 10 minutes by default and at most 60, until
`lock`. The master password is not kept and the keys are never written to
disk. Other commands of the same user reach the session through a file only
that user can read, with an HMAC handshake.

The local doors for the browser, AI agents and the command line can be opened
by the same operating-system user only: on Windows the named pipe's permissions
name just that user and refuse other computers, on Linux the socket is in a
folder only that user can enter. A caller that connects and says nothing is
dropped after 5 seconds and holds up nobody else (`local_door.py`). They are no wall
against other programs that run as the same user: those can read the same
files.

## 10. The phones

- **Biometric unlock** is off until you turn it on, per account.
  - **Android** (`SecretSpace-Android/app/src/main/kotlin/io/github/usermanegermane/secretspace/Biometric.kt`):
    a key pair in the Android Keystore. Its private half works only after a
    strong fingerprint or face, or (Android 11+) the phone's PIN. Your master
    password is sealed to it (RSA-OAEP wrapping an AES key, AES-GCM). The
    sealed copy is in the app's no-backup folder; the app turns backups off.
    The copy is deleted when you turn the feature off, when Android invalidates
    the key (a new fingerprint, a reset screen lock), or when it holds an old
    password.
  - **iPhone** (`SecretSpace-iOS/Sources/SecretSpaceModel/Biometrics.swift`,
    `SecretSpace-iOS/App/SecretSpaceUI/PhoneServices.swift`): a P-256 key in the
    Secure Enclave, usable only after Face ID, Touch ID or the passcode, and
    only on this device while a passcode is set. The sealed password is kept in
    the Keychain as "this device only, when unlocked". The same deletion rules
    apply.
- The plain master password is never written to disk on either phone.
- The Secret Key on the phones needs the master password and a device key from
  the Keystore or Keychain (section 3). That device key asks for no fingerprint
  or face: the master password is what proves you.
- **Autofill**: Android's autofill service and the iPhone's AutoFill extension
  read nothing from the vault until you tap "Fill from SecretSpace" (or pick
  SecretSpace on iOS), unlock, and pick an entry. The iPhone extension always
  asks for the master password.
- **Which site**: on a web page the phones match hosts by the same rule as the
  browser extension (section 8) since 5.1.8: the entry's own host and its
  subdomains, never across a name on the Public Suffix List, which is bundled.
  Since 5.1.9 the scheme counts too: on an `http://` page only an entry whose
  own address starts with `http://` is suggested, and an address without a
  scheme counts as https. Sometimes the system does not say the scheme:
  Android 8.0 and 8.1 never do, and iOS may give a bare domain (mostly for an
  app's form). It is then never taken for https: the host alone decides, and
  the window says that it is not known. The search in the autofill window
  still finds every entry, with a warning on an `http://` page; the desktop
  app refuses that fill. In an app, entries are suggested by the app's name,
  which proves nothing about the app: check the entry you pick.
- **Screenshots**: Android blocks screenshots and the recent-apps preview of
  SecretSpace's screens (`FLAG_SECURE`).
- **Clipboard**: a copied password is marked as sensitive (Android) or
  local-only (iPhone, so it does not go to other Apple devices) and cleared
  after 30 seconds, as on the desktop.
- The Android app is signed with the project's own key. The iPhone app is not
  in the App Store yet.

**Desktop, for comparison:** the desktop app locks itself after 10 minutes
without use (configurable, 0 turns it off). A copied password is cleared from
the clipboard after 30 seconds, if it is still there. Since 5.4.0 it carries the
marks that keep it out of Windows' clipboard history (Win+V) and cloud
clipboard (`clipboard.py`: `ExcludeClipboardContentFromMonitorProcessing`,
`CanIncludeInClipboardHistory` and `CanUploadToCloudClipboard` = 0), on Linux
the hint KDE's and other clipboard managers look for
(`x-kde-passwordManagerHint`). A clipboard manager that ignores these keeps its
own copy. Exporting the passwords unencrypted asks for the master password
again, also while the app is unlocked. Windows Hello can unlock a
locked app: the master password is kept in memory, encrypted to your Windows
Hello key, and never written to disk (`SecretSpace-Client-Windows/sourceFiles/hello.py`).
After the app closes, the master password is needed again. Wrong master
passwords at the unlock screen cause growing delays (`lockout.py`). This is a
speed bump only: it does not protect files someone copied.

## 11. Updates and downloads

- **No app updates itself.** Checking for a new version is off at start until
  you turn it on; *Check now* works any time.
- A check is **one HTTPS request** to `api.github.com` for that app's releases,
  with the User-Agent `SecretSpace-update-check`. It sends nothing about you
  or your vaults. GitHub sees your IP address, as with any web request
  (`SecretSpace-Client-Windows/sourceFiles/update_check.py`,
  `SecretSpace-Android/core/src/main/kotlin/secretspace/core/UpdateCheck.kt`,
  `SecretSpace-iOS/Sources/SecretSpaceCore/UpdateCheck.swift`).
- A newer version opens its download page in your browser. Android offers only
  an `.apk` from the app's own GitHub releases. Installing is your decision.
- The server's admin page checks GitHub only when the admin presses the button.
  The Linux server updates through apt. The Windows server downloads the
  installer from the GitHub release and checks it against the release's
  `SHA256SUMS.txt`.
- **Releases**: each GitHub release has a `SHA256SUMS.txt`. The Windows
  installers are **not code-signed**, so SmartScreen may warn. The checksums
  come from the same release, so they catch damaged downloads, not a
  compromised GitHub account.
- **apt repository** (`SecretSpace-apt`): the package lists are signed with a
  dedicated Ed25519 key. apt checks that signature and every package's
  SHA-256, so a changed file on the web server cannot be installed. The
  `.deb` files are the ones from each repository's latest release, checked
  against its `SHA256SUMS.txt`.

## 12. Known limits and non-goals

Said plainly, so nobody is surprised:

- **Malware on an unlocked device** reads everything (section 2).
- **Memory**: the apps are written in Python, Kotlin and Swift. While an account
  is open, its keys and entries are in the app's memory. These languages do
  not reliably erase secrets from memory.
- **The device key does not cover everything**: a copy made before Linux 5.3.6
  or phones 5.1.7, and a device without a usable key store, are as strong as
  your master password and Argon2id (64 MiB, 3 passes). A copy of a whole Linux
  home folder also holds the login keyring, which your Linux login password
  protects. Use a strong master password.
- **The local unlock delay** is not a security boundary.
- **First share without a fingerprint check** can be intercepted by a dishonest
  server (section 5).
- **Rollback**: a dishonest server can serve an older revision of a vault. What
  your device had is kept in the entries' history (section 4).
- **The change log can be thinned** by anyone who can write the vault. It cannot
  be forged in another member's name.
- **Reading is not controlled or recorded.** A reader can copy or export what
  they see.
- **Whoever holds an unlocked keyset** (or the recovery phrase) can reset the
  account's password on the server.
- **Lock-out takes many addresses** (server 5.4.0; up to 5.3 one was enough):
  someone who has them can keep a username they know paused for devices at an
  address it has not logged in from. The same goes for a stranger behind the
  same router or proxy as you. Devices that are logged in keep syncing until
  their session ends (12 hours).
- **Usernames can leak**: the server tells strangers little about which names
  have an account, but not nothing (section 4).
- **A device that has not synced** still accepts an old recovery phrase
  locally, until it syncs. With a server before 5.4 it also does after that,
  because it cannot tell which copy is the real one (section 6).
- **A device that was away** while a vault was deleted, put back and given a new
  key can refuse that vault as having an older key. Nothing is lost; have an
  owner change the key once more.
- **Server metadata** (who, when, from where, how much) is visible to whoever
  runs or breaks into the server (section 4).
- **Subdomains**: an entry for `example.com` is offered on any subdomain of it.
  If others control subdomains of a site you use, and the Public Suffix List
  does not know that, save the entry with the full host.
- **The account folder** shows your username, your server's address and how many
  vaults you have, and an old copy of `account.json` can be put back
  (section 3).
- **The browser and AI doors** trust any program running as your user.
- **AI agents** see the entry names, usernames and web addresses of a list you
  allow (or the names only); an allowed command gets real secrets.
- **The Linux post-quantum fallback** is not constant-time (section 3).
- **TLS key exchange** is post-quantum only where the system's OpenSSL offers
  it.
- **Windows installers are not code-signed.**
- **Not built**: company recovery with admin approval, invite codes, single
  sign-on, a hosted service, enforcing HTTPS on the server.
- **No independent audit** has been done. This is a one-person project.

## 13. Reporting a problem

Please do not open a public issue for a security problem. Use GitHub's private
vulnerability reporting, as described in
[SECURITY.md](SECURITY.md).
