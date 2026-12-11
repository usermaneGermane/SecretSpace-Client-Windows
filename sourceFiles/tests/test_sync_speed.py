"""
Faster sync (5.1.4, performance batch 3).

A. A vault in step on both sides is not downloaded: /v2/me (asked once per
   sync) lists each vault's revision, and when that is the revision this
   device last agreed with the server, under the same key and members, and
   the vault here is exactly the agreed state, the GET and the merge of it
   are skipped. Anything else downloads, as before -- and the result is the
   same either way.

B. One connection per sync: one TCP connection and one TLS handshake carry
   every request; a server that closes after each answer (HTTP/1.0, before
   5.1.7) gets a new connection each time; a kept connection the server
   closed meanwhile is replaced once, for requests safe to send again.

Against the real (test copy of the) sync server.
"""

import json
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time

import pytest

import account_sync
import accounts
import changelog
import sync_client

from test_account_sync import (PW, TOKEN, alice, cheap_argon2, device,  # noqa: F401
                               new_account, secretspace_server as _srv,
                               server)
from test_account_sharing import add_entry, bob, team  # noqa: F401
from test_account_vaults import sync_all
from test_sync_logins import calls, count, four, full_sync  # noqa: F401

OPENSSL = shutil.which("openssl")


def blob_gets(sent):
    """The vault downloads among the requests: GET /v2/vaults/<id>."""
    return [p for m, p in sent if m == "GET" and p.startswith("/v2/vaults/")
            and p.count("/") == 3]


@pytest.fixture
def connects(monkeypatch):
    """How many TCP connections the app really makes (http.client)."""
    import http.client
    done = []
    real = http.client.HTTPConnection.connect   # HTTPS's runs it too

    def counting(self):
        done.append(self)
        return real(self)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", counting)
    return done


# ===========================================================================
# A. Unchanged vaults are not downloaded
# ===========================================================================
def test_a_sync_with_nothing_changed_downloads_no_vault(server, four, calls):
    owner, _ = four
    full_sync(owner)                     # in step everywhere
    calls.clear()
    full_sync(owner)
    assert blob_gets(calls) == []
    assert count(calls, "GET", "/v2/me") == 1       # asked once, as before


def test_a_vault_moved_on_by_someone_else_is_downloaded(server, four, calls,
                                                         device):
    owner, team_id = four
    full_sync(owner)
    device("b")
    bob = accounts.unlock("bob", PW)
    add_entry(bob, team_id, "Bob's printer")
    sync_all(bob)
    device("a")
    calls.clear()
    full_sync(owner)
    assert blob_gets(calls) == [f"/v2/vaults/{team_id}"]
    assert "Bob's printer" in {e["site"] for e in
                               owner.vault_file(team_id).load()["accounts"]}


def test_a_vault_changed_here_is_downloaded(server, four, calls):
    owner, _ = four
    full_sync(owner)
    add_entry(owner, owner.personal_id, "New here")
    calls.clear()
    full_sync(owner)
    assert blob_gets(calls) == [f"/v2/vaults/{owner.personal_id}"]
    assert count(calls, "PUT", f"/v2/vaults/{owner.personal_id}") == 1


@pytest.mark.parametrize("field,delta", [("key_generation", 1),
                                         ("members", 1), ("revision", 1)])
def test_a_vault_whose_listing_differs_is_downloaded(server, four, calls,
                                                     field, delta):
    """Key generation, members or revision not as this device knows them:
    download, whatever the reason."""
    owner, team_id = four
    full_sync(owner)
    session = account_sync.logged_in(owner)
    try:
        account_sync.reconcile_vaults(owner, session)
        session._listed[team_id][field] += delta
        calls.clear()
        one = account_sync.AccountSync(owner, session, team_id)
        one.prepare(one.file.load())
        assert blob_gets(calls) == [f"/v2/vaults/{team_id}"]
        assert not one.skipped
        # ... and the others, listed as they are, are not.
        calls.clear()
        two = account_sync.AccountSync(owner, session, owner.personal_id)
        two.prepare(two.file.load())
        assert blob_gets(calls) == [] and two.skipped
    finally:
        session.logout()


def test_without_a_listing_the_vault_is_downloaded(server, four, calls):
    """No /v2/me in this session (change_key from the Members window, a
    single vault's sync): download as before."""
    owner, _ = four
    full_sync(owner)
    calls.clear()
    session = account_sync.logged_in(owner)
    try:
        one = account_sync.AccountSync(owner, session, owner.personal_id)
        one.prepare(one.file.load())
    finally:
        session.logout()
    assert blob_gets(calls) == [f"/v2/vaults/{owner.personal_id}"]


def test_anything_sent_about_a_vault_drops_its_listing(server, four, calls):
    owner, team_id = four
    full_sync(owner)
    session = account_sync.logged_in(owner)
    try:
        session.me()
        assert session.listed(team_id) is not None
        session.put_member(team_id, "bob", accounts.ROLE_READER)
        assert session.listed(team_id) is None
        assert session.listed(owner.personal_id) is not None
    finally:
        session.logout()
    assert session._listed == {}


def test_a_base_from_another_server_or_a_conversion_is_not_trusted(
        server, four, calls):
    owner, _ = four
    full_sync(owner)
    file = owner.vault_file(owner.personal_id)
    base = file.load_base()
    origin = base.pop("base_origin")
    for changed in (dict(origin, converted=True),
                    dict(origin, url="http://127.0.0.2:1")):
        file.save_base(base, changed)
        calls.clear()
        full_sync(owner)
        assert f"/v2/vaults/{owner.personal_id}" in blob_gets(calls)


def test_a_seal_owed_still_gets_made(server, four, calls, monkeypatch):
    """The seal logic runs for a skipped vault too: when this account owes a
    seal, the vault is downloaded and the seal pushed, as before."""
    owner, _ = four
    full_sync(owner)
    monkeypatch.setattr(changelog, "unsealed", lambda *a, **k: [object()])
    made = []
    real = changelog.make_seal

    def make(*args, **kwargs):
        made.append(1)
        return real(*args, **kwargs)
    monkeypatch.setattr(changelog, "make_seal", make)
    calls.clear()
    session = account_sync.logged_in(owner)
    try:
        account_sync.reconcile_vaults(owner, session)
        one = account_sync.AccountSync(owner, session, owner.personal_id)
        one.prepare(one.file.load())
        assert one.has_work() and not one.skipped
        assert blob_gets(calls) == [f"/v2/vaults/{owner.personal_id}"]
    finally:
        session.logout()


def snapshot(owner):
    """What a sync leaves behind: each vault's entries, log and seals here,
    and its revision there."""
    session = account_sync.logged_in(owner)
    try:
        listed = {v["id"]: v["revision"] for v in session.me()["vaults"]}
    finally:
        session.logout()
    found = {}
    for vault_id in owner.vault_ids():
        data = owner.vault_file(vault_id).load()
        found[vault_id] = {
            "accounts": json.dumps(sorted(
                data["accounts"], key=lambda e: e["id"]), sort_keys=True),
            "log": sorted(line["id"] for line in changelog.lines_of(data)),
            "seals": len(changelog.seals_of(data)),
            "revision": listed.get(vault_id)}
    return found


def test_skipping_ends_where_a_full_download_ends(server, four, device,
                                                  tmp_path, monkeypatch):
    """The same start -- one vault changed here, one there, two untouched --
    synced with the skip and without it: the same end, here and there."""
    owner, team_id = four
    full_sync(owner)
    device("b")
    bob = accounts.unlock("bob", PW)
    add_entry(bob, team_id, "From bob")
    sync_all(bob)
    device("a")
    owner = accounts.unlock("alice", PW)
    add_entry(owner, owner.personal_id, "From alice")

    data = accounts.accounts_dir()
    store = server.store.root
    shutil.copytree(data, tmp_path / "data-saved")
    shutil.copytree(store, tmp_path / "store-saved")

    skipped = []
    real = account_sync.AccountSync.prepare

    def watching(self, local):
        result = real(self, local)
        skipped.append(self.skipped)
        return result
    monkeypatch.setattr(account_sync.AccountSync, "prepare", watching)
    full_sync(owner)
    with_skip = snapshot(owner)
    assert any(skipped) and not all(skipped)

    for live, saved in ((data, tmp_path / "data-saved"),
                        (store, tmp_path / "store-saved")):
        shutil.rmtree(live)
        shutil.copytree(saved, live)
    monkeypatch.setattr(account_sync.AccountSync, "_unchanged",
                        lambda self, local: None)
    owner = accounts.unlock("alice", PW)
    skipped.clear()
    full_sync(owner)
    without = snapshot(owner)
    assert not any(skipped)
    assert with_skip == without


# ===========================================================================
# B. One connection per sync
# ===========================================================================
def test_a_whole_sync_is_one_connection(server, four, connects):
    owner, _ = four
    connects.clear()
    full_sync(owner)
    assert len(connects) == 1


def test_an_http_1_0_server_gets_a_connection_per_request(server, four,
                                                          connects, calls,
                                                          monkeypatch):
    """A server before 5.1.7 closes after each answer: a new connection
    each time, and the sync works as before."""
    owner, _ = four
    monkeypatch.setattr(_srv.Handler, "protocol_version", "HTTP/1.0")
    connects.clear()
    calls.clear()
    full_sync(owner)
    assert len(connects) == len(calls) > 1
    add_entry(owner, owner.personal_id, "Over 1.0")
    full_sync(owner)
    assert "Over 1.0" in {e["site"] for e in
                          owner.vault_file(owner.personal_id).load()["accounts"]}


def test_logout_closes_the_connection(server, four):
    owner, _ = four
    session = account_sync.logged_in(owner)
    session.me()
    assert session._conn is not None and session._conn.sock is not None
    session.logout()
    assert session._conn is None


def test_the_timeout_is_the_clients(server):
    client = sync_client.SyncClient(server.url, TOKEN, timeout=7)
    client.health()
    assert client._conn.timeout == 7
    client.close()


def test_a_connection_the_server_closed_is_replaced(server, monkeypatch,
                                                   connects):
    monkeypatch.setattr(_srv.Handler, "idle_seconds", 0.2)
    client = sync_client.SyncClient(server.url, TOKEN)
    try:
        assert client.health()["ok"]
        time.sleep(0.6)                 # the server ends the idle connection
        assert client.health()["ok"]
        assert len(connects) == 2
    finally:
        client.close()


def stale(monkeypatch, client):
    """Make the client send on its kept connection although the server
    closed it: the retry path, not the check before sending."""
    monkeypatch.setattr(_srv.Handler, "idle_seconds", 0.2)
    monkeypatch.setattr(sync_client.SyncClient, "_dropped",
                        staticmethod(lambda sock: False))
    assert client.health()["ok"]
    time.sleep(0.6)


def test_a_get_on_a_closed_connection_is_sent_again_once(server, monkeypatch,
                                                         connects):
    client = sync_client.SyncClient(server.url, TOKEN)
    try:
        stale(monkeypatch, client)
        assert client.health()["ok"]
        assert len(connects) == 2
    finally:
        client.close()


def test_a_vault_upload_on_a_closed_connection_is_sent_again(server, alice,
                                                            monkeypatch,
                                                            connects):
    session = account_sync.logged_in(alice)
    try:
        stored = session.get_vault(alice.personal_id)
        blob = alice.vault_file(alice.personal_id).encrypt_for_server(
            alice.vault_file(alice.personal_id).load())
        stale(monkeypatch, session)
        assert session.put_vault(alice.personal_id, blob,
                                 stored["revision"]) == stored["revision"] + 1
    finally:
        session.logout()


def test_other_posts_are_never_sent_twice(server, alice, monkeypatch):
    """A request the server does not take twice safely: the error is shown,
    nothing is sent again."""
    session = account_sync.logged_in(alice)
    sent = []
    real = sync_client.SyncClient._open

    def opening(self):
        sent.append(1)
        return real(self)
    try:
        stale(monkeypatch, session)
        monkeypatch.setattr(sync_client.SyncClient, "_open", opening)
        with pytest.raises(sync_client.SyncError):
            session._request("POST", "/v2/vaults", body={"id": "00" * 16})
        assert len(sent) == 1
    finally:
        session.logout()


def test_reaching_nobody_reads_as_before(tmp_path):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    client = sync_client.SyncClient(f"http://127.0.0.1:{port}", TOKEN, timeout=3)
    with pytest.raises(sync_client.ServerUnreachable, match="Could not reach"):
        client.health()


def test_a_proxy_keeps_the_old_way(monkeypatch, server):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("NO_PROXY", "")
    client = sync_client.SyncClient("http://10.255.255.1:59872", TOKEN)
    assert client._direct is False
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    assert sync_client.SyncClient(server.url, TOKEN)._direct is True


# ---------------------------------------------------------------------------
# HTTPS: the pinned certificate checks every new connection
# ---------------------------------------------------------------------------
def certificate(folder, name="server"):
    cert = os.path.join(folder, f"{name}.crt")
    key = os.path.join(folder, f"{name}.key")
    made = subprocess.run(
        [OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt",
         "ec_paramgen_curve:prime256v1", "-nodes", "-sha256", "-days", "30",
         "-keyout", key, "-out", cert, "-subj", "/CN=SecretSpace sync server",
         "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
         "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
         "-addext", "keyUsage=critical,digitalSignature,keyCertSign",
         "-addext", "extendedKeyUsage=serverAuth"],
        capture_output=True, text=True)
    assert made.returncode == 0, made.stderr
    return cert, key


@pytest.fixture
def https(tmp_path):
    if OPENSSL is None:
        pytest.skip("no openssl here")
    cert, key = certificate(str(tmp_path))
    httpd = _srv.bind("127.0.0.1", 0)
    httpd.store = _srv.Store(str(tmp_path / "store"))
    httpd.token = TOKEN
    os.makedirs(httpd.store.root, exist_ok=True)
    httpd.ssl_context = _srv.tls_context(cert, key)
    thread = threading.Thread(target=httpd.serve_forever,
                              kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{httpd.server_address[1]}", cert
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_https_one_handshake_for_many_requests(https, connects):
    url, cert = https
    client = sync_client.SyncClient(url, TOKEN, cert)
    try:
        for _ in range(4):
            assert client.health()["ok"]
        assert len(connects) == 1
        assert isinstance(client._conn.sock, ssl.SSLSocket)
        with open(cert, encoding="ascii") as f:
            pinned = ssl.PEM_cert_to_DER_cert(f.read())
        assert client._conn.sock.getpeercert(binary_form=True) == pinned
    finally:
        client.close()


def test_https_a_new_connection_is_checked_again(https, tmp_path, monkeypatch):
    """The pinned certificate is checked on every new connection: a
    reconnect does not ride on the first one's check."""
    url, cert = https
    client = sync_client.SyncClient(url, TOKEN, cert)
    try:
        assert client.health()["ok"]
        client.close()
        other, _ = certificate(str(tmp_path), "other")
        client.context = ssl.create_default_context(cafile=other)
        with pytest.raises(sync_client.SyncError,
                           match="certificate was rejected"):
            client.health()
    finally:
        client.close()


def test_https_wrong_certificate_reads_as_before(https, tmp_path):
    url, _ = https
    other, _ = certificate(str(tmp_path), "other")
    with pytest.raises(sync_client.SyncError, match="certificate was rejected"):
        sync_client.SyncClient(url, TOKEN, other).health()

