# A copy of the sync server, for the tests

`secretspace_server.py` here is an unchanged copy of `server/secretspace_server.py`
from the server repositories (SecretSpace-Server-Windows and SecretSpace-Server-Linux
hold the same file). The tests run it on a free port and sync
two simulated devices through it over a real socket, so the client is tested
against the real server rather than a mock.

The app never imports it, and the builder does not ship it.

When the server changes, copy the new file over this one, so that these
tests show whether the client still works with it.

In `../sync_server_old/` are unchanged copies of two older servers. They stay
as they are:

- `secretspace_server_5_1_7.py`: `test_sync_server.py` needs its 2.x route,
  which is gone from the server since 5.1.9.
- `secretspace_server_5_4_0.py`: the last one before the signed login.
  `test_login_signature.py` makes accounts on it and moves them to 6.0.
