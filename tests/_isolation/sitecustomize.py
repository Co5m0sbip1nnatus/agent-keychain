"""Test-only: keep subprocesses spawned by the test suite off a helper that is
really installed on this machine.

Clients trust the root-owned /etc/agent-keychain/helper.json over any
environment variable — by design, so an agent cannot switch helper mode off.
On a developer machine that has the helper installed, that would make the
hook / CLI subprocesses started by tests talk to the real daemon. tests/conftest.py
puts this directory on PYTHONPATH and names a path that does not exist; this
module points the clients' default at it before anything else runs.

It only acts when the test suite's variable is set, and it lives under tests/,
which is never installed.
"""
import os

_fake = os.environ.get("AKC_TEST_FAKE_HELPER_DEFAULT")
if _fake:
    try:
        from agent_keychain.helper import client as _client
        _client.DEFAULT_CONFIG = _fake
    except Exception:
        pass
