"""Human approval through the helper, end to end with the demo software
approver: per-request and window modes, denial, expiry, signed policy
changes replacing sudo, and rejection of revoked or wrong keys."""
import base64
import json
import os
import threading
import time

import pytest

from agent_keychain.approvers.software import SoftwareApprover
from agent_keychain.helper.client import HelperError
from tests.test_helper_daemon import daemon, Daemon, OWNER, SECRET  # noqa: F401


def _enroll(daemon, tmp_path, label="demo"):
    approver = SoftwareApprover.generate(str(tmp_path / f"{label}.pem"))
    approver._confirm = lambda summary: True
    record = daemon.client(as_root=True).call("register_approver", label=label, kind="software",
                                              public_key_pem=approver.public_key_pem())
    approver.approver_id = record["id"]
    daemon.peer = OWNER
    return approver


def _approve(daemon, approver, challenge):
    statement = challenge["statement"].encode()
    sig = approver.sign(statement, challenge["summary"])
    return daemon.client().call("approve", challenge_id=challenge["id"], approver_id=approver.approver_id,
                                signature_b64=base64.b64encode(sig).decode(),
                                statement_b64=base64.b64encode(statement).decode())


def test_per_request_approval_gates_dispatch(daemon, tmp_path):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "A" * 36, service_type="github")
    root.call("set_approval_mode", name="gh", mode="per-request")
    approver = _enroll(daemon, tmp_path)
    user = daemon.client()

    result = {}
    def call():
        result["text"] = user.http_request("gh", "https://api.github.com/user", "GET", "")
    t = threading.Thread(target=call)
    t.start()
    pending = []
    for _ in range(50):
        pending = user.call("pending_approvals")
        if pending:
            break
        time.sleep(0.1)
    assert len(pending) == 1 and pending[0]["kind"] == "request"
    assert "GET https://api.github.com:443/user using 'gh'" in pending[0]["summary"]
    assert "awaiting" not in json.dumps(user.call("audit", limit=3))     # not refused, waiting
    _approve(daemon, approver, pending[0])
    t.join(30)
    # dispatched after approval: the only network here is the real internet, so
    # the outcome is a connection/HTTP result rather than a policy refusal
    assert "needs a human" not in result["text"] and "denied" not in result["text"]
    assert result["text"].startswith(("Status:", "Error: Could not connect", "Error: HTTP Error"))
    events = user.call("audit", limit=5)
    assert any(e["reason"].startswith("approved request") for e in events)
    assert user.call("pending_approvals") == []


def test_denied_request_is_refused(daemon, tmp_path):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "B" * 36, service_type="github")
    root.call("set_approval_mode", name="gh", mode="per-request")
    _enroll(daemon, tmp_path)
    user = daemon.client()
    result = {}
    t = threading.Thread(target=lambda: result.update(text=user.http_request("gh", "https://api.github.com/user", "GET", "")))
    t.start()
    for _ in range(50):
        pending = user.call("pending_approvals")
        if pending:
            break
        time.sleep(0.1)
    user.call("deny", challenge_id=pending[0]["id"])
    t.join(10)
    assert "denied" in result["text"]


def test_window_approval_opens_a_grant(daemon, tmp_path):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "C" * 36, service_type="github", require_approval=True)
    approver = _enroll(daemon, tmp_path)
    user = daemon.client()
    result = {}
    t = threading.Thread(target=lambda: result.update(text=user.http_request("gh", "https://api.github.com/user", "GET", "")))
    t.start()
    for _ in range(50):
        pending = user.call("pending_approvals")
        if pending:
            break
        time.sleep(0.1)
    assert pending[0]["kind"] == "window" and "30 minutes" in pending[0]["summary"]
    _approve(daemon, approver, pending[0])
    t.join(30)
    entry = user.call("get", name="gh")
    assert entry["grant_until"] and entry["grant_until"] > time.time() + 1500   # window open for later calls too


def test_signed_policy_change_replaces_sudo(daemon, tmp_path):
    approver = _enroll(daemon, tmp_path)
    user = daemon.client()
    result = {}

    def store():
        try:
            result["r"] = user.call("store", name="new", secret="ghp_" + "N" * 36, service_type="github")
        except HelperError as exc:
            result["err"] = exc
    t = threading.Thread(target=store)
    t.start()
    for _ in range(50):
        pending = user.call("pending_approvals")
        if pending:
            break
        time.sleep(0.1)
    assert pending[0]["kind"] == "policy_change"
    assert "<provided>" in pending[0]["summary"] and "ghp_" not in pending[0]["summary"]   # secret never shown
    _approve(daemon, approver, pending[0])
    t.join(30)
    assert "err" not in result and result["r"]["name"] == "new"
    assert "new" in {c["name"] for c in user.call("list")}


def test_revoked_or_foreign_key_cannot_approve(daemon, tmp_path):
    approver = _enroll(daemon, tmp_path, "a")
    stranger = SoftwareApprover.generate(str(tmp_path / "stranger.pem"))
    stranger._confirm = lambda s: True
    stranger.approver_id = approver.approver_id        # claims to be the enrolled approver
    user = daemon.client()
    def attempt():
        try:
            user.call("store", name="x", secret="ghp_" + "X" * 36, service_type="github")
        except HelperError:
            pass      # denied at the end of the test, as intended
    t = threading.Thread(target=attempt, daemon=True)
    t.start()
    for _ in range(50):
        pending = user.call("pending_approvals")
        if pending:
            break
        time.sleep(0.1)
    with pytest.raises(HelperError) as exc:
        _approve(daemon, stranger, pending[0])
    assert exc.value.code == "bad_signature"
    # tampered statement: signature over different bytes
    sig = approver.sign(b"something else", "")
    with pytest.raises(HelperError) as exc:
        user.call("approve", challenge_id=pending[0]["id"], approver_id=approver.approver_id,
                  signature_b64=base64.b64encode(sig).decode(), statement_b64=base64.b64encode(b"something else").decode())
    assert exc.value.code == "statement_mismatch"
    # revoke, then a genuine signature is refused too
    daemon.client(as_root=True).call("revoke_approver", approver_id=approver.approver_id)
    daemon.peer = OWNER
    with pytest.raises(HelperError) as exc:
        _approve(daemon, approver, pending[0])
    assert exc.value.code == "unknown_approver"
    user.call("deny", challenge_id=pending[0]["id"])


def test_user_cannot_loosen_approval_mode_but_can_tighten(daemon, tmp_path):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "D" * 36, service_type="github")
    user = daemon.client()
    assert user.call("set_approval_mode", name="gh", mode="per-request") is True
    with pytest.raises(HelperError) as exc:
        user.call("set_approval_mode", name="gh", mode="quiet")      # no approver enrolled -> plain refusal
    assert exc.value.code == "forbidden"
    assert user.call("get", name="gh")["approval_mode"] == "per-request"
    assert user.call("get", name="gh")["version"] >= 2                 # policy change bumped the version


def _wait_pending(user):
    for _ in range(50):
        pending = user.call("pending_approvals")
        if pending:
            return pending
        time.sleep(0.1)
    raise AssertionError("no pending challenge appeared")


def test_stale_request_approval_is_refused_after_rotation(daemon, tmp_path):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "E" * 36, service_type="github")
    root.call("set_approval_mode", name="gh", mode="per-request")
    approver = _enroll(daemon, tmp_path)
    user = daemon.client()
    result = {}
    t = threading.Thread(target=lambda: result.update(text=user.http_request("gh", "https://api.github.com/user", "GET", "")))
    t.start()
    pending = _wait_pending(user)
    daemon.client(as_root=True).call("rotate", name="gh", new_secret="ghp_" + "F" * 36)   # credential changed meanwhile
    daemon.peer = OWNER
    _approve(daemon, approver, pending[0])
    t.join(30)
    assert "changed while this approval was pending" in result["text"]


def test_stale_change_approval_is_refused(daemon, tmp_path):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "G" * 36, service_type="github")
    approver = _enroll(daemon, tmp_path)
    user = daemon.client()
    result = {}

    def change():
        try:
            user.call("allow_domain", name="gh", allowed_domains=["uploads.github.com"])
            result["ok"] = True
        except HelperError as exc:
            result["err"] = exc.message
    t = threading.Thread(target=change)
    t.start()
    pending = _wait_pending(user)
    daemon.client(as_root=True).call("set_scope", name="gh", allowed_methods=["GET"])       # before-state changed
    daemon.peer = OWNER
    _approve(daemon, approver, pending[0])
    t.join(30)
    assert "changed while this approval was pending" in result.get("err", "")


def test_approver_enrollment_is_never_a_signed_change(daemon, tmp_path):
    _enroll(daemon, tmp_path)
    user = daemon.client()
    other = SoftwareApprover.generate(str(tmp_path / "other.pem"))
    with pytest.raises(HelperError) as exc:
        user.call("register_approver", label="sneaky", kind="software", public_key_pem=other.public_key_pem())
    assert exc.value.code == "forbidden"
    assert user.call("pending_approvals") == []


def test_change_summary_hides_new_secret_and_refuses_oversized(daemon, tmp_path):
    from agent_keychain.helper import approval as A
    s = A.change_summary("rotate", {"name": "gh", "new_secret": "ghp_" + "Z" * 36})
    assert "ghp_" not in s and "<provided>" in s
    with pytest.raises(A.ApprovalError) as exc:
        A.change_summary("allow_domain", {"name": "gh", "allowed_domains": [f"h{i}.example.com" for i in range(200)] + ["*"]})
    assert exc.value.code == "too_large_to_display"


def test_window_approval_ignored_if_mode_changed(daemon, tmp_path):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "H" * 36, service_type="github", require_approval=True)
    approver = _enroll(daemon, tmp_path)
    user = daemon.client()
    t = threading.Thread(target=lambda: user.http_request("gh", "https://api.github.com/user", "GET", ""))
    t.start()
    pending = _wait_pending(user)
    assert pending[0]["kind"] == "window"
    daemon.client(as_root=True).call("set_approval_mode", name="gh", mode="per-request")
    daemon.peer = OWNER
    _approve(daemon, approver, pending[0])
    t.join(30)
    assert not user.call("get", name="gh")["grant_until"]            # no window opened for the changed credential


def test_store_replacement_advances_version(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "I" * 36, service_type="github")
    v1 = daemon.client().call("get", name="gh")["version"]
    daemon.client(as_root=True).call("store", name="gh", secret="ghp_" + "J" * 36, service_type="github")
    assert daemon.client().call("get", name="gh")["version"] > v1


def test_window_approval_lets_the_waiting_request_proceed(daemon, tmp_path):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "K" * 36, service_type="github", require_approval=True)
    approver = _enroll(daemon, tmp_path)
    user = daemon.client()
    result = {}
    t = threading.Thread(target=lambda: result.update(text=user.http_request("gh", "https://api.github.com/user", "GET", "")))
    t.start()
    pending = _wait_pending(user)
    _approve(daemon, approver, pending[0])
    t.join(30)
    assert "changed" not in result["text"] and "denied" not in result["text"]
    assert result["text"].startswith(("Status:", "Error: Could not connect", "Error: HTTP Error"))


def test_worker_refuses_a_rotated_credential_under_an_old_approval(tmp_path, monkeypatch):
    import subprocess, sys, json as _json
    monkeypatch.setenv("AGENT_KEYCHAIN_BACKEND", "file")
    monkeypatch.setenv("AGENT_KEYCHAIN_STORE", str(tmp_path / "store.json"))
    monkeypatch.setenv("AGENT_KEYCHAIN_FINGERPRINTS", str(tmp_path / "fp.json"))
    from agent_keychain.vault.keychain_vault import KeychainVault
    v = KeychainVault()
    v.store("gh", "ghp_" + "L" * 36, "github", allowed_domains=["github.com"])
    version = v.get("gh").version
    v.rotate("gh", "ghp_" + "M" * 36)                       # version advanced after the "approval"
    from agent_keychain.proxy import process_pool
    raw = process_pool.run_isolated_request("gh", "https://api.github.com/user", "GET", "", expected_version=version)
    out = _json.loads(raw)
    assert out["success"] is False and "changed after approval" in out["error"]


def test_an_approval_nobody_is_waiting_for_cannot_be_given_late(daemon, tmp_path, monkeypatch):
    """The request gave up. A signature arriving afterwards must not open the
    key for a request nobody is making."""
    from agent_keychain.helper import service as helper_service
    monkeypatch.setattr(helper_service, "APPROVAL_WAIT", 0.6)
    daemon.client(as_root=True).call("store", name="gh", secret="ghp_" + "L" * 36, service_type="github",
                                     require_approval=True)
    approver = _enroll(daemon, tmp_path)
    user = daemon.client()
    result = {}
    t = threading.Thread(target=lambda: result.update(text=user.http_request("gh", "https://api.github.com/user", "GET", "")))
    t.start()
    challenge = _wait_pending(user)[0]
    assert challenge["kind"] == "window"
    t.join(10)
    assert "cancelled" in result["text"] and "nothing was sent" in result["text"]
    assert user.call("pending_approvals") == []
    with pytest.raises(HelperError) as exc:
        _approve(daemon, approver, challenge)
    assert exc.value.code == "not_pending"
    assert not user.call("get", name="gh").get("grant_until")
    reasons = [e.get("reason", "") for e in user.call("audit", limit=0)]
    assert any("no longer wanted" in r for r in reasons)
