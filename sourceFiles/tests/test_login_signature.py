"""
6.0: a login that is worth nothing anywhere else (DESIGN-SEC-6.0.md).

- what is derived and signed, against the vectors every app and the server
  share (fixtures/login-vectors.json);
- dishonest servers: one that passes a login on to the real one, one that
  says it never saw this account's login signature, one that gives out
  one-time numbers of its own making, one that is too old;
- accounts of 5.x that move to 6.0: on a store a real 5.4 server wrote.

The servers are real ones on 127.0.0.1 (the test copies), with HTTPS where
the certificate matters.
"""

import base64
import datetime
import http.client
import http.server
import ipaddress
import json
import os
import socket
import ssl
import threading
import urllib.request

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import account_crypto
import account_sync
import accounts
import recovery
import sync_client
from account_sync import LoginFailed, LoginForgotten
from sync_client import ServerUnreachable, SignAgain, SyncError

from test_account_sync import (PW, TOKEN, cheap_argon2, device,  # noqa: F401
                               new_account, secretspace_server)
from test_account_recovery import NEW_PW, add_entry
from test_account_vaults import sites, sync_all
import secretspace_server_5_4_0                                 # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "fixtures", "login-vectors.json"),
          encoding="utf-8") as _f:
    VECTORS = json.load(_f)
CASES = pytest.mark.parametrize("case", VECTORS["cases"],
                                ids=lambda c: c["name"])


# ---------------------------------------------------------------------------
# A. What is derived and signed
# ---------------------------------------------------------------------------
@CASES
@pytest.mark.parametrize("fmt", [account_crypto.NOW, account_crypto.OLD])
def test_the_login_seed_is_the_one_of_the_vectors(case, fmt, monkeypatch):
    monkeypatch.setattr(account_crypto, "argon2id",
                        lambda *a: bytes.fromhex(VECTORS["stretched"]))
    _, login_key, seed = account_crypto.derive_account_keys(
        "pw", bytes.fromhex(VECTORS["secret_key"]), case["username"],
        bytes(16), 1, 64, 1, fmt)
    assert seed.hex() == case["login_seed"] and seed != login_key
    assert account_crypto.login_public_of(seed) == case["login_public"]


@CASES
def test_the_messages_and_signatures_are_those_of_the_vectors(case):
    keyset = {"ed25519_seed": account_crypto._b64(
        bytes.fromhex(VECTORS["signing_seed"])), "recovery_proof": "x"}
    assert account_crypto._b64(account_crypto.signing_key_of(keyset)) == \
        VECTORS["signing_key"]
    seed = bytes.fromhex(case["login_seed"])
    extras = {
        account_crypto.LOGIN: "-",
        account_crypto.LOGIN_KEY: case["login_public"],
        account_crypto.RECOVER: account_crypto.recover_extra(
            case["login_public"], VECTORS["keyset"], VECTORS["recovery"])}
    for what, extra in extras.items():
        want = case[what]
        message = account_crypto.login_message(
            what, case["username"], case["nonce"], case["certificate"],
            case["origin"], extra)
        assert extra == want["extra"]
        assert message == want["message"].encode("utf-8")
        assert want["signature"] == (
            account_crypto.sign_login(seed, message)
            if what == account_crypto.LOGIN
            else account_crypto.sign(keyset, message))


@pytest.mark.parametrize("field", range(5))
@pytest.mark.parametrize("end", ["\n", "\r"])
def test_a_line_end_cannot_make_one_field_into_two(field, end):
    fields = ["alice", "N", "-", "http://a:1", "-"]
    fields[field] += end + "x"
    with pytest.raises(account_crypto.CryptoError, match="cannot be signed"):
        account_crypto.login_message("login", *fields)


@pytest.mark.parametrize("url, origin", [
    ("https://pass.example.com", "https://pass.example.com:443"),
    ("http://pass.example.com", "http://pass.example.com:80"),
    ("https://Pass.Example.COM:59872/some/path/", "https://pass.example.com:59872"),
    ("HTTPS://10.0.0.5:443", "https://10.0.0.5:443"),
    ("https://[2001:DB8::7]:59872", "https://[2001:db8::7]:59872"),
    ("https://[2001:db8::7]", "https://[2001:db8::7]:443"),
    ("https://m\u00fcller.example", "https://xn--mller-kva.example:443"),
    ("http://127.0.0.1:8787", "http://127.0.0.1:8787")])
def test_the_address_as_it_is_signed(url, origin):
    assert sync_client.origin_of(url) == origin
    # ... which is how the server wants it.
    assert secretspace_server._ORIGIN.fullmatch(origin)


@pytest.mark.parametrize("url", ["", "ftp://a", "https://", "https://a:99999",
                                 "https://" + "\u00fc" * 80 + ".example"])
def test_an_address_that_is_none(url):
    with pytest.raises(SyncError, match="not valid"):
        sync_client.origin_of(url)


# ---------------------------------------------------------------------------
# Servers
# ---------------------------------------------------------------------------
def certificate(folder, name="server"):
    """(certificate file, key file) for 127.0.0.1, its own issuer."""
    key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime(2026, 1, 1)
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(
                key.public_key()), False)
            .add_extension(x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=False,
                content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False), True)
            .sign(key, hashes.SHA256()))
    paths = os.path.join(folder, name + ".crt"), os.path.join(folder, name + ".key")
    with open(paths[0], "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(paths[1], "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return paths


def shown_by(cert_file):
    with open(cert_file, encoding="ascii") as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    return secretspace_server.hashlib.sha256(der).hexdigest()


class Running:
    """A server on a store, that can be stopped and another one started."""

    def __init__(self, root):
        self.root, self.httpd, self.port = root, None, 0

    def start(self, module=secretspace_server, tls=None, handler=None):
        self.stop()
        httpd = module.SyncServer(("127.0.0.1", self.port),
                                  handler or module.Handler)
        self.port = httpd.server_address[1]     # the same one from now on
        httpd.store = module.Store(os.path.join(self.root, "store"))
        httpd.token = TOKEN
        os.makedirs(httpd.store.root, exist_ok=True)
        if tls:
            httpd.ssl_context = module.tls_context(*tls)
        self._thread = threading.Thread(target=httpd.serve_forever, kwargs={
            "poll_interval": 0.01}, daemon=True)
        self._thread.start()
        self.httpd = httpd
        self.store = httpd.store
        self.url = f"{'https' if tls else 'http'}://127.0.0.1:{self.port}"
        return self

    def stop(self):
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self._thread.join(timeout=5)
            self.httpd = None

    def path(self, *parts):
        return os.path.join(self.store.root, "_v2", *parts)

    def record(self, name="alice"):
        with open(self.path("accounts", name + ".json"), encoding="utf-8") as f:
            return json.load(f)

    def edit(self, name="alice", **fields):
        """Change an account behind the server's back; None drops a field."""
        record = {k: v for k, v in {**self.record(name), **fields}.items()
                  if v is not None}
        with open(self.path("accounts", name + ".json"), "w",
                  encoding="utf-8") as f:
            json.dump(record, f)

    def sessions(self):
        try:
            return os.listdir(self.path("sessions"))
        except FileNotFoundError:
            return []


@pytest.fixture
def server(tmp_path):
    running = Running(str(tmp_path / "srv")).start()
    yield running
    running.stop()


@pytest.fixture
def tls(tmp_path):
    return certificate(str(tmp_path), "real")


@pytest.fixture
def https(tmp_path, tls):
    running = Running(str(tmp_path / "srv")).start(tls=tls)
    running.ca = tls[0]
    yield running
    running.stop()


def make(name="alice"):
    new = new_account(name)
    account = new.save()
    account.kit, account.phrase = new.secret_key_text, new.recovery_phrase
    return account


@pytest.fixture
def alice(server, device):                                      # noqa: F811
    account = make()
    assert account_sync.connect(account, server.url, "", TOKEN) == "created"
    return account


@pytest.fixture
def sent(monkeypatch):
    """What goes out, as (method, path, body), the body as it was signed."""
    calls = []
    real = sync_client.SyncClient._exchange

    def exchange(self, method, path, data, headers, *more):
        if callable(data):
            def made(cert, made=data):
                body = made(cert)
                calls.append((method, path, json.loads(body)))
                return body
            return real(self, method, path, made, headers, *more)
        calls.append((method, path, json.loads(data) if data else None))
        return real(self, method, path, data, headers, *more)
    monkeypatch.setattr(sync_client.SyncClient, "_exchange", exchange)
    return calls


def bodies(calls, path):
    return [b for _, p, b in calls if p == path]


# ---------------------------------------------------------------------------
# B. The honest way
# ---------------------------------------------------------------------------
def test_a_login_over_https_names_the_certificate_of_that_connection(
        https, device, sent):                                   # noqa: F811
    account = make()
    assert account_sync.connect(account, https.url, https.ca, TOKEN) == "created"
    account_sync.logged_in(account).logout()
    for body in bodies(sent, "/v2/login"):
        assert body["certificate"] == shown_by(https.ca)
        assert body["origin"] == f"https://127.0.0.1:{https.port}"
    public = account_crypto.login_public_of(account.login_seed)
    assert https.record()["login_public"] == public
    # The seed itself never leaves, nor is it on the disk.
    for secret in (account.login_seed, account.keyset["ed25519_seed"]):
        text = secret if isinstance(secret, str) else account_crypto._b64(secret)
        assert text not in json.dumps(sent)
        for folder, _, files in os.walk(accounts.accounts_dir()):
            for name in files:
                with open(os.path.join(folder, name), "rb") as f:
                    assert text.encode() not in f.read()


def test_a_new_connection_is_signed_for_the_certificate_it_shows(
        https, tls, device, tmp_path, sent, monkeypatch):       # noqa: F811
    """The kept connection is gone after the challenge, and the new one
    shows another certificate: that one is signed."""
    account = make()
    account_sync.connect(account, https.url, https.ca, TOKEN)
    other = certificate(str(tmp_path), "renewed")
    both = str(tmp_path / "both.crt")
    with open(both, "w", encoding="ascii") as f:
        for path in (https.ca, other[0]):
            with open(path, encoding="ascii") as one:
                f.write(one.read())
    account.set_server(https.url, both)
    session = account_sync.server_for(account)
    real = session.challenge

    def challenge():
        nonce = real()
        https.httpd.ssl_context = secretspace_server.tls_context(*other)
        session._conn.close()
        return nonce
    monkeypatch.setattr(session, "challenge", challenge)
    sent.clear()
    account_sync.logged_in(account, session).logout()
    assert [b["certificate"] for b in bodies(sent, "/v2/login")] == \
        [shown_by(other[0])]
    # The same session, back on the first one: never what was seen before.
    other = tls
    account_sync.logged_in(account, session).logout()
    assert bodies(sent, "/v2/login")[-1]["certificate"] == shown_by(tls[0])


def test_a_number_that_was_refused_is_replaced_once(alice, monkeypatch, sent):
    session = account_sync.server_for(alice)
    real, given = session.challenge, []

    def used_first():
        given.append(real())
        return base64.b64encode(bytes(56)).decode() if len(given) == 1 \
            else given[-1]
    monkeypatch.setattr(session, "challenge", used_first)
    account_sync.logged_in(alice, session).logout()
    assert len(given) == 2 and len(bodies(sent, "/v2/login")) == 2


def test_and_a_second_refusal_is_the_answer(alice, monkeypatch, sent):
    session = account_sync.server_for(alice)
    monkeypatch.setattr(session, "challenge",
                        lambda: base64.b64encode(bytes(56)).decode())
    with pytest.raises(SignAgain, match="one-time number"):
        account_sync.logged_in(alice, session)
    assert len(bodies(sent, "/v2/login")) == 2


def test_an_address_the_server_does_not_know_is_told_in_its_words(server, alice):
    server.httpd.public_urls = ("https://pass.example.com:443",)
    with pytest.raises(SyncError, match="does not know the address you use") as e:
        account_sync.logged_in(alice)
    assert "public-urls" in str(e.value) and not isinstance(e.value, LoginFailed)


def test_a_new_password_is_signed_and_the_old_login_is_over(server, alice):
    before, old = server.record(), (alice.login_key, alice.login_seed)
    account_sync.change_password(alice, NEW_PW)
    after = server.record()
    assert after["login_public"] == account_crypto.login_public_of(
        alice.login_seed) != before["login_public"]
    assert old != (alice.login_key, alice.login_seed)
    account_sync.logged_in(alice).logout()
    account_sync.logged_in(accounts.unlock("alice", NEW_PW)).logout()
    with pytest.raises(LoginFailed):
        account_sync.AccountServer(server.url).login("alice", *old)


def test_half_of_a_login_is_not_enough(server, alice):
    session = account_sync.AccountServer(server.url)
    for key, seed in ((alice.login_key, os.urandom(32)),
                      (os.urandom(32), alice.login_seed)):
        with pytest.raises(LoginFailed):
            session.login("alice", key, seed)
    assert server.sessions() == []


# --- through a proxy (urllib) -------------------------------------------------------
class Proxy(http.server.BaseHTTPRequestHandler):
    """An ordinary HTTPS proxy: CONNECT, then bytes both ways."""

    def do_CONNECT(self):
        host, port = self.path.split(":")
        self.server.asked.append(self.path)
        with socket.create_connection((host, int(port))) as there:
            self.send_response(200)
            self.end_headers()

            def pass_on(a, b):
                try:
                    while data := a.recv(65536):
                        b.sendall(data)
                except OSError:
                    pass
                for s in (a, b):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
            back = threading.Thread(target=pass_on, args=(there, self.connection),
                                    daemon=True)
            back.start()
            pass_on(self.connection, there)
            back.join(5)
        self.close_connection = True

    def log_message(self, *_):
        pass


@pytest.fixture
def proxy(monkeypatch):
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    httpd.daemon_threads, httpd.asked = True, []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{httpd.server_address[1]}"
    monkeypatch.setattr(urllib.request, "getproxies",
                        lambda: {"https": address})
    monkeypatch.setattr(urllib.request, "proxy_bypass", lambda host: False)
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def test_through_a_proxy_the_servers_own_certificate_is_signed(
        https, device, proxy):                                  # noqa: F811
    account = make()
    assert account_sync.connect(account, https.url, https.ca, TOKEN) == "created"
    account_sync.change_password(account, NEW_PW)
    sync_all(account)
    assert proxy.asked


def test_through_a_proxy_nothing_goes_to_another_certificate(
        https, device, proxy, tmp_path, monkeypatch):           # noqa: F811
    """Each connection shows a new one, all of them trusted: what was signed
    for one is not sent to the next."""
    account = make()
    account_sync.connect(account, https.url, https.ca, TOKEN)
    pairs = [https.httpd.ssl_context,
             secretspace_server.tls_context(*certificate(str(tmp_path), "two"))]
    trusted = str(tmp_path / "both.crt")
    with open(trusted, "w", encoding="ascii") as f:
        for name in ("real", "two"):
            with open(str(tmp_path / (name + ".crt")), encoding="ascii") as one:
                f.write(one.read())
    account.set_server(https.url, trusted)
    session, asked = account_sync.server_for(account), []
    real = session.challenge

    def challenge():
        nonce = real()
        asked.append(1)
        https.httpd.ssl_context = pairs[len(asked) % 2]
        return nonce
    monkeypatch.setattr(session, "challenge", challenge)
    logins = []
    real_login = secretspace_server.AccountStore.login
    monkeypatch.setattr(secretspace_server.AccountStore, "login",
                        lambda *a: logins.append(1) or real_login(*a))
    with pytest.raises(SignAgain, match="another certificate"):
        account_sync.logged_in(account, session)
    assert len(asked) == 2 and not logins


# ---------------------------------------------------------------------------
# C. A dishonest server that passes on what it gets
# ---------------------------------------------------------------------------
class Relay(http.server.BaseHTTPRequestHandler):
    """Another server with a certificate of its own. It passes every call on
    to the real one; ``server.change`` may alter a body on the way."""

    def _go(self):
        size = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(size) if size else None
        body = json.loads(raw) if raw else None
        if body is not None and self.server.change:
            body = self.server.change(body)
        real = self.server.real
        conn = http.client.HTTPSConnection(
            "127.0.0.1", real.port, timeout=10,
            context=ssl.create_default_context(cafile=real.ca))
        conn.request(self.command, self.path,
                     json.dumps(body) if body is not None else None,
                     {k: v for k, v in self.headers.items()
                      if k in ("Authorization", "If-Match", "Content-Type",
                               sync_client.CLIENT_HEADER)})
        reply = conn.getresponse()
        data = reply.read()
        conn.close()
        self.server.passed.append((self.command, self.path, body, reply.status,
                                   data))
        self.send_response(reply.status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = _go

    def log_message(self, *_):
        pass


def as_the_real_one(real):
    """What a relay can put right: everything but the signature."""
    def change(body):
        if "certificate" in body:
            body = dict(body, certificate=shown_by(real.ca),
                        origin=f"https://127.0.0.1:{real.port}")
        return body
    return change


@pytest.fixture(params=["as it came", "put right"])
def relay(request, https, tmp_path):
    cert, key = certificate(str(tmp_path), "evil")
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Relay)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    httpd.daemon_threads, httpd.real, httpd.passed = True, https, []
    httpd.change = as_the_real_one(https) if request.param == "put right" else None
    httpd.url = f"https://127.0.0.1:{httpd.server_address[1]}"
    httpd.ca = cert
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def known(https, device):                                       # noqa: F811
    """alice on the real server, over HTTPS."""
    account = make()
    account_sync.connect(account, https.url, https.ca, TOKEN)
    add_entry(account, "Mail")
    sync_all(account)
    return account


def got_nothing(relay, https, before):
    """The real server let the relay in nowhere and changed nothing."""
    assert https.sessions() == [] and https.record() == before
    assert any(p in ("/v2/login", "/v2/recovery")
               for _, p, *_ in relay.passed)
    assert all(status in (401, 421) for _, p, _, status, _ in relay.passed
               if p in ("/v2/login", "/v2/recovery"))


def test_a_relayed_login_opens_nothing(relay, https, known):
    before = https.record()
    known.set_server(relay.url, relay.ca)
    with pytest.raises(SyncError):
        account_sync.logged_in(known)
    got_nothing(relay, https, before)
    # The app did send its Login Key there. Alone it is worth nothing.
    body = next(b for _, p, b, *_ in relay.passed if p == "/v2/login")
    assert body["login_key"] == account_crypto._b64(known.login_key)


def test_nor_does_connecting_or_signing_in_or_a_new_password(
        relay, https, known, device):                           # noqa: F811
    before = https.record()
    with pytest.raises(SyncError):
        account_sync.connect(known, relay.url, relay.ca, "")
    assert known.server["url"] == https.url
    known.set_server(relay.url, relay.ca)
    with pytest.raises(SyncError):
        account_sync.change_password(known, NEW_PW)
    assert accounts.unlock("alice", PW)
    device("b")
    with pytest.raises(SyncError):
        account_sync.sign_in(relay.url, relay.ca, "alice", PW, known.kit)
    assert not accounts.account_exists("alice")
    got_nothing(relay, https, before)


def test_nor_does_a_recovery(relay, https, known, device):      # noqa: F811
    before = https.record()
    device("b")
    opened = recovery.open_with_phrase("alice", known.phrase, relay.url,
                                       relay.ca)
    with pytest.raises(SyncError):
        recovery.prepare(opened, NEW_PW).save()
    got_nothing(relay, https, before)
    assert not accounts.account_exists("alice")


def test_an_account_of_5_x_gives_a_relay_a_session_that_can_do_nothing(
        relay, https, known):
    """Before its first login with 6.0 the real server has no signature to
    ask for: a relay gets as far as the copy of the sealed keyset, which it
    could not open, and no further."""
    https.edit(login_public=None)
    before = https.record()
    known.set_server(relay.url, relay.ca)
    with pytest.raises(SyncError):
        account_sync.logged_in(known)
    assert https.record() == before
    assert {(m, p) for m, p, _, status, _ in relay.passed if status == 200} <= {
        ("GET", "/health"), ("GET", "/v2/challenge"), ("POST", "/v2/login"),
        ("POST", "/v2/logout")}


# ---------------------------------------------------------------------------
# D. A server that says it never saw this login
# ---------------------------------------------------------------------------
def test_a_server_that_wants_the_login_again_is_refused(server, alice, sent):
    server.edit(login_public=None)              # as a backup of 5.x would
    sent.clear()
    with pytest.raises(LoginForgotten, match="Nothing was changed"):
        account_sync.logged_in(alice)
    assert "login_public" not in server.record()
    assert [(m, p) for m, p, _ in sent] == [
        ("GET", "/health"), ("GET", "/v2/challenge"), ("POST", "/v2/login"),
        ("POST", "/v2/logout")]
    assert server.sessions() == []
    # The same after a new start, and for a whole sync.
    with pytest.raises(LoginForgotten):
        sync_all(accounts.unlock("alice", PW))


def test_until_the_user_says_a_backup_was_put_back(server, alice):
    server.edit(login_public=None)
    account_sync.logged_in(alice, register_again=True).logout()
    assert server.record()["login_public"] == account_crypto.login_public_of(
        alice.login_seed)
    sync_all(alice)


def test_that_yes_counts_once(server, alice):
    server.edit(login_public=None)
    session = account_sync.logged_in(alice, register_again=True)
    server.edit(login_public=None)
    for name in server.sessions():
        os.remove(server.path("sessions", name))
    with pytest.raises(LoginForgotten):         # half-way through that sync
        session.me()
    assert account_sync.ends_sync(LoginForgotten())


def test_connecting_again_is_no_way_round(server, alice):
    alice.set_server(None)                      # Settings -> Disconnect
    assert alice.login_known(server.url)
    server.edit(login_public=None)
    for url in (server.url, server.url + "/"):
        with pytest.raises(LoginForgotten):
            account_sync.connect(alice, url, "", TOKEN)
    assert alice.server is None
    assert account_sync.connect(alice, server.url, "", "", True) == "joined"
    assert server.record()["login_public"]


def test_nor_is_signing_in_on_a_pc_that_has_the_account(server, alice, device):  # noqa: F811
    server.edit(login_public=None)
    with pytest.raises(LoginForgotten):
        account_sync.sign_in(server.url, "", "alice", PW)
    assert "login_public" not in server.record() and server.sessions() == []
    account, _ = account_sync.sign_in(server.url, "", "alice", PW,
                                      register_again=True)
    assert server.record()["login_public"] and account.login_known(server.url)


def test_damage_to_what_is_remembered_does_not_make_it_unknown(server, alice, device):  # noqa: F811,E501
    raw = accounts._read_any_info("alice")
    raw["sealed"] = dict(raw["sealed"], ciphertext="AAAA")
    accounts._write_raw("alice", raw)
    server.edit(login_public=None)
    with pytest.raises(LoginForgotten):         # a sign-in over it
        account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    account = accounts.unlock("alice", PW, forget_sealed=True)
    with pytest.raises(LoginForgotten):
        account_sync.logged_in(account)
    assert "login_public" not in server.record()
    account_sync.logged_in(account, register_again=True)
    assert server.record()["login_public"] == account_crypto.login_public_of(
        account.login_seed)


def test_another_server_knows_nothing_and_is_told(server, alice, tmp_path):
    other = Running(str(tmp_path / "other")).start()
    try:
        assert not alice.login_known(other.url)
        assert account_sync.connect(alice, other.url, "", TOKEN) == "created"
        assert alice.login_known(other.url) and alice.login_known(server.url)
    finally:
        other.stop()


def test_https_turned_on_is_still_the_same_server(server, alice, tls):
    server.start(tls=tls)
    server.edit(login_public=None)
    with pytest.raises(LoginForgotten):
        account_sync.connect(alice, server.url, tls[0], "")


def says_enrol(monkeypatch):
    real = secretspace_server.AccountStore.login
    monkeypatch.setattr(secretspace_server.AccountStore, "login",
                        lambda *a, **k: dict(real(*a, **k), enrol=True))


def test_right_after_making_the_account_it_is_not_believed_either(
        server, device, monkeypatch):                           # noqa: F811
    says_enrol(monkeypatch)
    account = make()
    with pytest.raises(LoginForgotten):
        account_sync.connect(account, server.url, "", TOKEN)
    assert account.server is None


def test_nor_right_after_a_recovery(server, alice, device, monkeypatch):  # noqa: F811
    device("b")                                 # a PC that knows nothing
    opened = recovery.open_with_phrase("alice", alice.phrase, server.url)
    says_enrol(monkeypatch)
    with pytest.raises(SyncError, match="does not know this account's login"):
        recovery.prepare(opened, NEW_PW).save()
    assert not accounts.account_exists("alice")


def test_what_is_remembered_is_sealed(alice, server):
    with open(accounts._path("alice", accounts.ACCOUNT_FILE),
              encoding="utf-8") as f:
        assert "logins_known" not in f.read()
    assert accounts.unlock("alice", PW).login_known(server.url)


# ---------------------------------------------------------------------------
# E. One-time numbers of a server's own making, and a server that is too old
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("nonce", [
    None, 7, "", "short", "A" * 300, ["A" * 40], "A" * 40 + "\n",
    "A" * 40 + "\n" + "ab" * 32 + "\nhttps://real.example:443\n-",
    "A" * 40 + " x"])
def test_a_number_that_is_none_is_not_signed(alice, monkeypatch, sent, nonce):
    real = sync_client.SyncClient._request

    def request(self, method, path, body=None, headers=None):
        if path == "/v2/challenge":
            return {"nonce": nonce}
        return real(self, method, path, body, headers)
    monkeypatch.setattr(sync_client.SyncClient, "_request", request)
    with pytest.raises(SyncError, match="cannot be used"):
        account_sync.logged_in(alice)
    assert not bodies(sent, "/v2/login")


def test_a_number_of_another_server_is_worth_nothing(server, alice, tmp_path,
                                                     monkeypatch):
    other = Running(str(tmp_path / "other")).start()
    try:
        foreign = account_sync.AccountServer(other.url)
        session = account_sync.server_for(alice)
        monkeypatch.setattr(session, "challenge", foreign.challenge)
        with pytest.raises(SignAgain):
            account_sync.logged_in(alice, session)
        assert server.sessions() == []
    finally:
        other.stop()


def test_a_5_4_server_is_too_old_and_gets_nothing(server, alice, device, sent):  # noqa: F811
    server.start(secretspace_server_5_4_0)
    said = "needs SecretSpace Server 6.0.0 or newer"
    sent.clear()
    with pytest.raises(SyncError, match=said):
        sync_all(alice)
    with pytest.raises(SyncError, match=said):
        account_sync.change_password(alice, NEW_PW)
    pending = recovery.prepare(recovery.open_with_phrase(
        "alice", alice.phrase), NEW_PW)
    with pytest.raises(SyncError, match=said):
        pending.save()
    device("b")
    with pytest.raises(SyncError, match=said):
        account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    with pytest.raises(SyncError, match=said):
        account_sync.connect(make("bob"), server.url, "", TOKEN)
    assert {(m, p) for m, p, _ in sent} == {("GET", "/health")}


# ---------------------------------------------------------------------------
# F. From 5.x
# ---------------------------------------------------------------------------
class App5(account_sync.AccountServer):
    """The calls of SecretSpace 5.4: a login without a signature."""

    def check_api(self):
        self._heard(self.health())

    def login(self, username, login_key, login_seed):
        self.token = self._request("POST", "/v2/login", body={
            "username": username,
            "login_key": account_crypto._b64(login_key)})["session"]
        self._members, self._listed = {}, {}

    def put_keyset(self, username, keyset, login_key, login_seed, sealed):
        self._request("PUT", "/v2/me/keyset", body={
            "login_key": account_crypto._b64(login_key), "keyset": sealed})


@pytest.fixture
def five(tmp_path, device, monkeypatch):                        # noqa: F811
    """A store of a real 5.4 server: alice on device a, with an entry and a
    second vault, and on device b. five.update() starts 6.0 on it, and from
    then on the apps are 6.0 too."""
    running = Running(str(tmp_path / "srv")).start(secretspace_server_5_4_0)
    patched = pytest.MonkeyPatch()
    patched.setattr(account_sync, "AccountServer", App5)
    patched.setattr(accounts.Account, "note_login_known", lambda self, url: None)
    account = make()
    account_sync.connect(account, running.url, "", TOKEN)
    add_entry(account, "Mail")
    add_entry(account, "Router", account.create_vault("Home").hex)
    sync_all(account)
    running.kit, running.phrase = account.kit, account.phrase
    device("b")
    other, _ = account_sync.sign_in(running.url, "", "alice", PW, running.kit)
    sync_all(other)
    device("a")
    assert "login_public" not in running.record()

    def update():
        patched.undo()
        running.start()
    running.update = update
    yield running
    patched.undo()
    running.stop()


def unlocked(device, name, password=PW):                        # noqa: F811
    device(name)
    return accounts.unlock("alice", password)


def test_an_account_moves_by_itself_at_its_first_sync(five, device, sent):  # noqa: F811
    five.update()
    alice = unlocked(device, "a")
    add_entry(alice, "New")
    sent.clear()
    sync_all(alice)
    assert five.record()["login_public"] == account_crypto.login_public_of(
        alice.login_seed)
    assert five.record()["signing_key"] == alice.signing_key
    assert len(bodies(sent, "/v2/login-key")) == 0
    assert len(bodies(sent, "/v2/me/login-key")) == 1
    assert sites(alice) == ["Mail", "New"]
    # From then on the login is an ordinary one, on the second device too.
    sent.clear()
    sync_all(alice)
    other = unlocked(device, "b")
    sync_all(other)
    assert not bodies(sent, "/v2/me/login-key")
    assert sites(other) == ["Mail", "New"]
    assert other.login_known(five.url)


def test_it_can_go_through_a_check_at_unlock_too(five, device):  # noqa: F811
    five.update()
    alice = unlocked(device, "a")
    assert account_sync.check_membership(alice) == []
    assert five.record()["login_public"] and alice.login_known(five.url)


def test_two_devices_at_the_same_moment(five, device, monkeypatch):  # noqa: F811
    """b hands the login in between a's login and its own handing in: with
    the same password it is the same key, and both go on."""
    five.update()
    other = unlocked(device, "b")
    alice = unlocked(device, "a")
    real = account_sync.AccountServer.put_login_key
    raced = []

    def slow(self, *args):
        if not raced:
            raced.append(1)
            device("b")
            sync_all(other)
            device("a")
        return real(self, *args)
    monkeypatch.setattr(account_sync.AccountServer, "put_login_key", slow)
    sync_all(alice)
    assert raced and alice.login_known(five.url)


def test_the_password_was_changed_between_the_two(five, device, monkeypatch):  # noqa: F811
    """... and with a new password b's key is another one: a must not put
    the old one back. It says that the login is not taken."""
    five.update()
    other = unlocked(device, "b")
    alice = unlocked(device, "a")
    real = account_sync.AccountServer.put_login_key
    raced = []

    def slow(self, *args):
        if not raced:
            raced.append(1)
            device("b")
            account_sync.change_password(other, NEW_PW)
            device("a")
        return real(self, *args)
    monkeypatch.setattr(account_sync.AccountServer, "put_login_key", slow)
    with pytest.raises(LoginFailed):
        sync_all(alice)
    assert five.record()["login_public"] == account_crypto.login_public_of(
        other.login_seed)


def test_a_409_leads_to_one_more_login(five, device, monkeypatch, sent):  # noqa: F811
    five.update()
    alice = unlocked(device, "a")

    def taken(self, *args):
        raise sync_client.Conflict409("Log in again.")
    monkeypatch.setattr(account_sync.AccountServer, "put_login_key", taken)
    sent.clear()
    with pytest.raises(sync_client.Conflict409):    # still "enrol": give up
        account_sync.logged_in(alice)
    assert len(bodies(sent, "/v2/login")) == 2


@pytest.mark.parametrize("synced_first", [True, False])
def test_a_password_changed_on_one_device(five, device, synced_first):  # noqa: F811
    five.update()
    if synced_first:
        sync_all(unlocked(device, "b"))
    alice = unlocked(device, "a")
    account_sync.change_password(alice, NEW_PW)     # its first login with 6.0
    assert five.record()["login_public"] == account_crypto.login_public_of(
        alice.login_seed)
    sync_all(alice)
    other = unlocked(device, "b")
    with pytest.raises(LoginFailed, match="changed on another device"):
        sync_all(other)
    other, _ = account_sync.sign_in(five.url, "", "alice", NEW_PW, five.kit)
    sync_all(other)
    assert sites(other) == ["Mail"]
    assert accounts.unlock("alice", NEW_PW).login_known(five.url)


@pytest.mark.parametrize("a_first", [True, False])
def test_a_new_device(five, device, a_first, sent):             # noqa: F811
    """Before any device moved the account, the new one does: it opens the
    keyset from the cut reply first."""
    five.update()
    if a_first:
        sync_all(unlocked(device, "a"))
    sent.clear()
    device("c")
    account, data = account_sync.sign_in(five.url, "", "alice", PW, five.kit)
    assert [e["site"] for e in data["accounts"]] == ["Mail"]
    assert {account.vault_file(v).name for v in account.vault_ids()} == {
        accounts.PERSONAL_NAME, "Home"}
    assert len(bodies(sent, "/v2/me/login-key")) == (0 if a_first else 1)
    assert five.record()["login_public"] == account_crypto.login_public_of(
        account.login_seed)
    assert account.login_known(five.url)
    sync_all(account)
    sync_all(unlocked(device, "a"))


@pytest.mark.parametrize("a_first", [True, False])
@pytest.mark.parametrize("where", ["a", "c"])
def test_a_recovery(five, device, a_first, where):              # noqa: F811
    five.update()
    if a_first:
        sync_all(unlocked(device, "a"))
    device(where)
    opened = recovery.open_with_phrase(
        "alice", five.phrase, "" if where == "a" else five.url)
    account, loaded = recovery.prepare(opened, NEW_PW).save()
    assert [e["site"] for e in loaded["accounts"]] == ["Mail"]
    assert five.record()["login_public"] == account_crypto.login_public_of(
        account.login_seed)
    sync_all(accounts.unlock("alice", NEW_PW))
    with pytest.raises(LoginFailed):
        sync_all(unlocked(device, "b"))


def test_an_account_whose_signing_key_the_server_never_got(five, device):  # noqa: F811
    five.update()
    five.edit(signing_key=None)
    alice = unlocked(device, "a")
    sync_all(alice)
    assert five.record()["signing_key"] == alice.signing_key
    assert five.record()["login_public"]


def test_someone_with_the_login_key_alone_cannot_move_it(five, device):  # noqa: F811
    """A server of 5.x saw the Login Key. Without the account's keys it is
    no way in, before the account has moved or after."""
    five.update()
    alice = unlocked(device, "a")
    thief = account_sync.AccountServer(five.url)
    seed = os.urandom(32)
    assert thief.login("alice", alice.login_key, seed) is True
    with pytest.raises(SyncError, match="not complete"):
        thief.get_vault(alice.personal_id)
    with pytest.raises(SyncError):
        thief.put_login_key("alice", account_crypto.new_keyset(), seed)
    assert "login_public" not in five.record()
    sync_all(alice)
    with pytest.raises(LoginFailed):
        thief.login("alice", alice.login_key, seed)


def test_an_open_command_line_session_keeps_the_seed(alice, monkeypatch):
    import cli_agent
    kept = {}

    class Child:
        returncode = None

        def __init__(self, *a, **k):
            self.stdin, self.stdout = self, self

        def write(self, raw):
            kept.update(json.loads(raw))

        def close(self):
            pass

        def readline(self):
            return b"ready\n"
    monkeypatch.setattr(cli_agent.subprocess, "Popen", Child)
    cli_agent.start(alice, 5)
    monkeypatch.setattr(cli_agent, "_ask", lambda u, q: json.dumps(kept).encode())
    account, _ = cli_agent.opened("alice")
    assert (account.login_key, account.login_seed) == (
        alice.login_key, alice.login_seed)
    # One that a 5.x program started has no seed: it counts as ended.
    del kept["login_seed"]
    assert cli_agent.opened("alice") is None


def test_an_unreachable_server_is_still_just_that(server, alice):
    server.stop()
    with pytest.raises(ServerUnreachable):
        account_sync.logged_in(alice)
