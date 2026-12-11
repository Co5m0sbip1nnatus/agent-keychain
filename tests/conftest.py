"""Suite-wide isolation.

A machine that has the separate-account helper installed has a root-owned
/etc/agent-keychain/helper.json, and clients trust it over any environment
variable. Without the fixture below the suite would send requests to that
real daemon instead of the temporary vaults and daemons the tests create.
"""
import os

import pytest

ISOLATION_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_isolation")
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(autouse=True)
def _no_system_helper(tmp_path_factory, monkeypatch):
    from agent_keychain.helper import client as hclient
    fake = str(tmp_path_factory.mktemp("no-system-helper") / "helper.json")   # never created
    monkeypatch.setattr(hclient, "DEFAULT_CONFIG", fake)
    # the same for subprocesses: tests build their PYTHONPATH from AKC_TEST_PYTHONPATH
    monkeypatch.setenv("AKC_TEST_FAKE_HELPER_DEFAULT", fake)
    monkeypatch.setenv("AKC_TEST_PYTHONPATH", os.pathsep.join([ISOLATION_DIR, REPO]))
    yield
