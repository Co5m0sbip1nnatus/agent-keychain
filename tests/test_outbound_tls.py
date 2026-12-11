"""Requests that carry a key verify servers against the operating system's
trust store, so a Python install without its own certificate file still works."""

import ssl
import urllib.request

import truststore

from agent_keychain.gateway import worker
from agent_keychain.proxy import isolated_request, tls


def test_outbound_context_uses_the_system_trust_store_and_verifies():
    ctx = tls.outbound_context()
    assert isinstance(ctx, truststore.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True


def test_both_request_paths_use_it():
    assert isinstance(worker._ssl_context(), truststore.SSLContext)
    handlers = [h for h in isolated_request._opener().handlers if isinstance(h, urllib.request.HTTPSHandler)]
    assert len(handlers) == 1 and isinstance(handlers[0]._context, truststore.SSLContext)


def test_a_missing_extra_bundle_fails_instead_of_being_skipped(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_KEYCHAIN_CA_BUNDLE", str(tmp_path / "absent.pem"))
    try:
        tls.outbound_context()
    except OSError:
        return
    raise AssertionError("a configured bundle that cannot be read must not be ignored")
