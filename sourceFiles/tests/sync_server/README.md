# A copy of the sync server, for the tests

`secretspace_server.py` here is an unchanged copy of `server/secretspace_server.py`
from the server repositories (SecretSpace-Server-Windows and SecretSpace-Server-Linux
hold the same file). The tests run it on a free port and sync
two simulated devices through it over a real socket, so the client is tested
against the real server rather than a mock.

The app never imports it, and the builder does not ship it.

When the server changes, copy the new file over this one, so that these
tests show whether the client still works with it.

`../sync_server_old/secretspace_server_5_1_7.py` is an unchanged copy of the
server of 5.1.7. It stays as it is. `test_sync_server.py` needs its 2.x route
(gone from the server since 5.1.9), and a few tests use it as a server that
does not know what newer ones do (the signature on a recovery copy).
