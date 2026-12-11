"""Helper daemon end to end on a temporary Unix socket, same UID.

The daemon's peer-credential lookup is replaced by a controllable function so
the tests can act as the installation owner (user peer) or as root; everything
else — framing, authorization, the service, the gateway listener, the MCP
server's and hook's delegation — is the real code."""
import asyncio
import json
import os
import socket
import subprocess
import sys
import threading

import pytest

from agent_keychain.gateway.registry import Registry
from agent_keychain.helper import authz
from agent_keychain.helper.client import HelperClient, HelperError, HelperUnavailable
from agent_keychain.helper.daemon import serve
from agent_keychain.helper.service import HelperService
from agent_keychain.vault.keychain_vault import KeychainVault

OWNER = 501
ROOT = 0


class Daemon:
    """Runs the daemon in a background thread/loop; `self.peer` controls who the
    daemon believes is connecting."""

    def __init__(self, tmp_path):
        import tempfile
        self.peer = OWNER
        # AF_UNIX paths are limited to ~100 bytes; pytest's tmp_path is longer
        self.sockdir = tempfile.mkdtemp(prefix="akc")
        self.control = os.path.join(self.sockdir, "control.sock")
        self.gateway_port = _free_port()
        self.ready = threading.Event()
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        assert self.ready.wait(10), "daemon did not start"

    def _run(self):
        asyncio.set_event_loop(self.loop)
        ready = asyncio.Event()
        self.service = HelperService(KeychainVault(), Registry(), owner_uid=OWNER, gateway_port=self.gateway_port)
        self.task = self.loop.create_task(serve(self.service, OWNER, control_path=self.control,
                                                gateway_port=self.gateway_port,
                                                peer_uid_fn=lambda sock: self.peer, ready=ready))

        async def wait_ready():
            await ready.wait()
            self.ready.set()
        self.loop.create_task(wait_ready())
        try:
            self.loop.run_forever()
        finally:
            self.loop.close()

    def stop(self):
        import shutil

        async def shutdown():
            self.task.cancel()
            try:
                await self.task
            except (asyncio.CancelledError, Exception):
                pass
            self.loop.stop()

        asyncio.run_coroutine_threadsafe(shutdown(), self.loop)
        self.thread.join(5)
        shutil.rmtree(self.sockdir, ignore_errors=True)

    def client(self, as_root=False) -> HelperClient:
        self.peer = ROOT if as_root else OWNER
        return HelperClient(self.control, timeout=10)


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def daemon(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_KEYCHAIN_BACKEND", "file")
    monkeypatch.setenv("AGENT_KEYCHAIN_STORE", str(tmp_path / "state" / "store.json"))
    monkeypatch.setenv("AGENT_KEYCHAIN_GATEWAY_DB", str(tmp_path / "state" / "gateway.db"))
    monkeypatch.setenv("AGENT_KEYCHAIN_AUDIT_LOG", str(tmp_path / "state" / "audit.jsonl"))
    monkeypatch.setenv("AGENT_KEYCHAIN_FINGERPRINTS", str(tmp_path / "state" / "fingerprints.json"))
    (tmp_path / "state").mkdir()
    cfg = tmp_path / "helper.json"
    d = Daemon(tmp_path)
    cfg.write_text(json.dumps({"control_socket": d.control, "gateway_port": d.gateway_port}))
    monkeypatch.setenv("AGENT_KEYCHAIN_HELPER_CONFIG", str(cfg))
    yield d
    d.stop()


SECRET = "sk-ant-api03-" + "HelperHeldSecret" * 3


def test_root_stores_user_lists_and_uses_within_policy(daemon):
    root = daemon.client(as_root=True)
    info = root.hello()
    assert info["mode"] == "helper" and info["owner_uid"] == OWNER
    root.call("store", name="anth", secret=SECRET, service_type="anthropic")
    user = daemon.client()
    names = [c["name"] for c in user.call("list")]
    assert names == ["anth"]
    entry = user.call("get", name="anth")
    assert entry["allowed_domains"] == ["api.anthropic.com"] and "secret_sha256" not in entry
    # a request to a host outside the binding is refused inside the daemon, and audited
    text = user.http_request("anth", "https://evil.example/x", "GET", "")
    assert text.startswith("Error") and "not allowed to call" in text
    events = user.call("audit", limit=5)
    assert events[-1]["decision"] == "blocked" and events[-1]["reason"] == "host not in allowed domains"


def test_user_peer_cannot_widen(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "W" * 36, service_type="github",
              allowed_methods=["GET", "POST"], allowed_paths=["/repos/*"])
    user = daemon.client()
    with pytest.raises(HelperError) as exc:
        user.call("store", name="x", secret="y", service_type="github")
    assert exc.value.code == "forbidden" and "sudo" in exc.value.message
    for op, args in (("grant", {"name": "gh", "seconds": 60}),
                     ("allow_domain", {"name": "gh", "allowed_domains": ["evil.example"]}),
                     ("set_scope", {"name": "gh", "allowed_methods": []}),                  # clearing = unrestricted
                     ("set_scope", {"name": "gh", "allowed_methods": ["DELETE"]}),          # not a subset
                     ("set_budget", {"name": "gh", "daily_usd": 1000.0}),
                     ("delete", {"name": "gh"}), ("ack_alerts", {})):
        with pytest.raises(HelperError) as exc:
            user.call(op, **args)
        assert exc.value.code == "forbidden", op
    # narrowing is fine for the user peer
    assert user.call("set_scope", name="gh", allowed_methods=["GET"]) is True
    assert user.call("get", name="gh")["allowed_methods"] == ["GET"]
    assert user.call("revoke", name="gh") is True


def test_unknown_peer_is_refused_before_parsing(daemon):
    daemon.peer = 9999
    client = HelperClient(daemon.control, timeout=5)
    with pytest.raises(HelperError) as exc:
        client.hello()
    assert exc.value.code == "forbidden"


def test_redact_is_surrogate_and_alert_rpcs(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="anth", secret=SECRET, service_type="anthropic")
    issued = root.call("issue_surrogate", credential="anth", service_type="anthropic", source="/proj")
    user = daemon.client()
    res = user.redact(f"token={SECRET} sur={issued['surrogate']} other=ghp_{'Q' * 36}")
    assert SECRET not in res["text"] and issued["surrogate"] in res["text"] and "ghp_" not in res["text"]
    assert "registered secret" in res["kinds"]
    assert user.is_surrogate([issued["surrogate"]]) and not user.is_surrogate([issued["surrogate"] + "Z"])
    # the alert path redacts whatever a client puts in the message
    assert user.alert("unregistered-secret", "k1", f"found {SECRET} here") is True
    alerts = user.call("alerts")
    assert len(alerts) == 1 and SECRET not in alerts[0]["message"]
    assert issued["base_url"].startswith("http://127.0.0.1:") and issued["base_url_env"] == "ANTHROPIC_BASE_URL"


def test_gateway_listener_is_served_by_the_same_daemon(daemon):
    import urllib.request
    import urllib.error
    req = urllib.request.Request(f"http://127.0.0.1:{daemon.gateway_port}/v1/models",
                                 headers={"x-api-key": "sk-ant-akc-" + "Z" * 43})
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=5)
    assert exc.value.code == 401 and exc.value.headers["X-Agent-Keychain-Error"] == "akc_unknown_surrogate"


def test_mcp_and_hook_delegate_in_helper_mode(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="anth", secret=SECRET, service_type="anthropic")
    from agent_keychain.mcp_server import server as mcp
    assert "helper mode" in mcp.check_connection()
    assert "anth" in mcp.list_available_credentials()
    assert "not allowed to call" in mcp.secure_http_request("anth", "https://evil.example/", "GET", "", purpose="test")

    payload = json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "cat f"},
                          "tool_response": {"stdout": f"k={SECRET}\n", "stderr": "", "interrupted": False, "isImage": False}})
    env = dict(os.environ, PYTHONPATH=os.environ.get("AKC_TEST_PYTHONPATH", os.getcwd()))
    proc = subprocess.run([sys.executable, "-m", "agent_keychain.hooks.credential_guard"], input=payload,
                          capture_output=True, text=True, env=env, timeout=20)
    out = json.loads(proc.stdout)
    assert SECRET not in out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
    assert "WARNING" not in out["hookSpecificOutput"]["additionalContext"]


def test_helper_mode_fails_closed_when_daemon_is_down(daemon, tmp_path, monkeypatch):
    cfg = tmp_path / "down.json"
    cfg.write_text(json.dumps({"control_socket": str(tmp_path / "nope.sock"), "gateway_port": 1}))
    monkeypatch.setenv("AGENT_KEYCHAIN_HELPER_CONFIG", str(cfg))
    from agent_keychain.mcp_server import server as mcp
    text = mcp.secure_http_request("anth", "https://api.anthropic.com/v1/models", "GET", "", purpose="test")
    assert text.startswith("Error") and "fail-closed" in text
    with pytest.raises(HelperUnavailable):
        HelperClient.from_config().hello()


def test_authz_table_is_explicit_about_every_op():
    from agent_keychain.helper.protocol import OPS
    classified = authz.USER_OPS | authz.ROOT_ONLY_OPS | authz.CONDITIONAL_OPS
    assert classified == OPS, (OPS ^ classified)


# --- audit: refusals, state changes, provenance, client observations ----------------

def _control_events(client, op=None):
    events = [e for e in client.call("audit", limit=0) if e.get("method") == "CONTROL"]
    return [e for e in events if op is None or e.get("host") == f"helper:{op}"]


def test_refused_and_unknown_operations_are_audited_with_the_observed_peer(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "A" * 36, service_type="github")
    user = daemon.client()
    for op, args in (("allow_domain", {"name": "gh", "allowed_domains": ["evil.example"]}),
                     ("store", {"name": "gh", "secret": "x", "service_type": "github"}),
                     ("issue_surrogate", {"credential": "gh", "service_type": "github", "source": "/p"}),
                     ("retrieve", {"name": "gh"})):
        with pytest.raises(HelperError):
            user.call(op, **args)
    events = _control_events(user)
    refused = {e["host"]: e for e in events if e["decision"] == "blocked"}
    assert {"helper:allow_domain", "helper:store", "helper:issue_surrogate", "helper:retrieve?"} <= set(refused)
    assert refused["helper:allow_domain"]["credential"] == "gh" and "sudo" in refused["helper:allow_domain"]["reason"]
    assert refused["helper:retrieve?"]["reason"] == "rejected (unknown_op)"
    # no secret, no argument values: only the operation and the credential name
    assert "ghp_" not in json.dumps(events) and "evil.example" not in json.dumps(events)
    # the kernel-observed peer: the uid the daemon authorized, plus this process
    peer = refused["helper:store"]["peer"]
    assert peer["uid"] == OWNER and peer["pid"] == os.getpid() and peer["chain"]


def test_state_changes_are_audited_and_reads_are_not(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "B" * 36, service_type="github")
    user = daemon.client()
    user.call("list"), user.call("get", name="gh"), user.redact("nothing")
    assert user.call("revoke", name="gh") is True
    events = _control_events(user)
    assert [(e["host"], e["decision"], e["credential"]) for e in events] == [
        ("helper:store", "allowed", "gh"), ("helper:revoke", "allowed", "gh")]
    assert events[0]["peer"]["uid"] == ROOT and events[1]["peer"]["uid"] == OWNER


def test_weird_operation_names_cannot_inject_into_the_log(daemon):
    user = daemon.client()
    with pytest.raises(HelperError):
        user.call('x"\n{"decision":"allowed"}', name="n")
    events = _control_events(user)
    assert len(events) == 1 and events[0]["host"] == "helper:?" and events[0]["decision"] == "blocked"


def test_client_observations_are_marked_bounded_and_redacted(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="anth", secret=SECRET, service_type="anthropic")
    user = daemon.client()
    assert user.call("observe", observer="hook", host="hook:Bash", method="HOOK", decision="blocked",
                     reason=f"command printed {SECRET}\x1b[2J" + "z" * 1000) is True
    event = user.call("audit", limit=1)[0]
    assert event["observer"] == "hook" and event["reported"] is True and event["decision"] == "blocked"
    assert SECRET not in json.dumps(event) and "\x1b" not in event["reason"] and len(event["reason"]) <= 300
    assert event["peer"]["uid"] == OWNER
    for bad in ({"observer": "helper"}, {"observer": "hook", "decision": "maybe"}, {"observer": "hook", "reason": 5}):
        with pytest.raises(HelperError) as exc:
            user.call("observe", **bad)
        assert exc.value.code == "bad_args"
    # a client cannot forge the fields the daemon sets
    user.call("observe", observer="cli", reason="x")
    assert user.call("audit", limit=1)[0]["peer"]["uid"] == OWNER


def test_nothing_is_sent_when_the_audit_log_cannot_be_written(daemon, monkeypatch):
    root = daemon.client(as_root=True)
    root.call("store", name="anth", secret=SECRET, service_type="anthropic")
    from agent_keychain.helper import service as svc
    sent = []
    monkeypatch.setattr(svc, "run_isolated_request", lambda **kw: sent.append(kw) or "{}")
    monkeypatch.setenv("AGENT_KEYCHAIN_AUDIT_LOG", "/nonexistent-dir-for-test/audit.jsonl")
    text = daemon.client().http_request("anth", "https://api.anthropic.com/v1/models", "GET", "")
    assert text.startswith("Error") and "audit log" in text and sent == []


def test_cli_audit_and_exec_use_the_helper_log_in_helper_mode(daemon, tmp_path, capsys, monkeypatch):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "C" * 36, service_type="github")
    local = tmp_path / "state" / "local-audit.jsonl"      # where a user-mode CLI would have written
    from agent_keychain import cli
    daemon.peer = OWNER
    monkeypatch.setattr(sys, "argv", ["agent-keychain", "exec", "--credential", "gh", "--env", "T", "--", "sh", "-c", "true"])
    with pytest.raises(SystemExit):
        cli.main()
    capsys.readouterr()
    event = daemon.client().call("audit", limit=1)[0]
    assert event["host"] == "exec:sh" and event["observer"] == "cli" and event["decision"] == "blocked"
    assert not local.exists()
    monkeypatch.setattr(sys, "argv", ["agent-keychain", "audit"])
    cli.main()
    out = capsys.readouterr().out
    assert "exec:sh" in out and "helper:store" in out and "reported by cli" in out


def test_hook_block_is_reported_to_the_helper(daemon):
    payload = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                          "tool_input": {"command": "security find-generic-password -s agent-keychain -w"}})
    env = dict(os.environ, PYTHONPATH=os.environ.get("AKC_TEST_PYTHONPATH", os.getcwd()))
    env.pop("CLAUDE_PROJECT_DIR", None)
    proc = subprocess.run([sys.executable, "-m", "agent_keychain.hooks.credential_guard"], input=payload,
                          capture_output=True, text=True, env=env, timeout=20)
    assert proc.returncode == 2, proc.stderr
    event = daemon.client().call("audit", limit=1)[0]
    assert event["observer"] == "hook" and event["host"] == "hook:Bash" and event["method"] == "HOOK"
    assert event["decision"] == "blocked" and "vault" in event["reason"]


# --- review fixes ---------------------------------------------------------------------

def test_reported_events_never_count_toward_a_rate_limit(daemon):
    from agent_keychain.audit import audit_log
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "D" * 36, service_type="github")
    user = daemon.client()
    for reason in ("ok", "redirect blocked -> x"):
        user.call("observe", observer="cli", credential="gh", host="api.github.com", method="GET",
                  decision="allowed" if reason == "ok" else "blocked", reason=reason)
    assert audit_log.count_sent("gh", 60) == 0 and audit_log.count_recent("gh", 60) == 0


def test_observations_are_rate_limited_and_say_what_was_dropped(daemon, monkeypatch):
    from agent_keychain.audit import audit_log
    daemon.service._observe_throttle = audit_log.Throttle(3, window=3600)
    user = daemon.client()
    for _ in range(3):
        user.call("observe", observer="hook", reason="x")
    for _ in range(2):
        with pytest.raises(HelperError) as exc:
            user.call("observe", observer="hook", reason="x")
        assert exc.value.code == "rate_limited"
    assert len([e for e in user.call("audit", limit=0) if e.get("observer") == "hook"]) == 3
    daemon.service._observe_throttle._start -= 7200          # next window
    user.call("observe", observer="hook", reason="again")
    assert user.call("audit", limit=1)[0]["suppressed"] == 2


def test_observation_redacts_before_cutting_and_masks_surrogates(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="anth", secret=SECRET, service_type="anthropic")
    issued = root.call("issue_surrogate", credential="anth", service_type="anthropic", source="/proj")
    user = daemon.client()
    # the secret straddles the 300-character cut of the reason field
    user.call("observe", observer="hook", reason="a" * 280 + " " + SECRET + " tail")
    event = user.call("audit", limit=1)[0]
    assert SECRET[:20] not in event["reason"] and len(event["reason"]) <= 300
    user.call("observe", observer="hook", reason=f"saw {issued['surrogate']}", credential=SECRET)
    event = user.call("audit", limit=1)[0]
    assert issued["surrogate"] not in json.dumps(event) and SECRET not in json.dumps(event)
    with pytest.raises(HelperError) as exc:
        user.call("observe", observer="hook", reason="r" * 5000)
    assert exc.value.code == "too_large"


def test_control_audit_never_copies_arguments_or_error_text(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "E" * 36, service_type="github")
    user = daemon.client()
    leak = "ghp_" + "L" * 36
    for op, args in (("revoke_key", {"handle": leak}), ("revoke", {leak: 1}), ("allow_domain", {"name": leak}),
                     ("store", {"name": leak, "secret": leak, "service_type": "github"})):
        with pytest.raises(HelperError):
            user.call(op, **args)
    with pytest.raises(HelperError):
        user.call("retrieve\n", name="gh")          # `$` would have accepted the trailing newline
    events = _control_events(user)
    assert leak not in json.dumps(events)
    assert {e["credential"] for e in events if e["decision"] == "blocked"} <= {"-", "(unknown)", "gh"}
    assert all(e["host"] != "helper:retrieve\n" for e in events) and any(e["host"] == "helper:?" for e in events)


def _control_server(daemon):
    import gc
    return next(o for o in gc.get_objects()
                if type(o).__name__ == "ControlServer" and getattr(o, "service", None) is daemon.service)


def test_refusals_are_rate_limited_per_kind_so_a_flood_cannot_hide_another(daemon):
    from agent_keychain.audit import audit_log
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "F" * 36, service_type="github")
    _control_server(daemon)._refusal_throttle = audit_log.KeyedThrottle(2, window=3600)
    user = daemon.client()
    for _ in range(30):                              # a flood of malformed and unknown calls...
        with pytest.raises(HelperError):
            user.call("nonsense")
        with pytest.raises(HelperError):
            user.call("get", wrong=1)
    with pytest.raises(HelperError):                 # ...and then the one that matters
        user.call("allow_domain", name="gh", allowed_domains=["evil.example"])
    events = _control_events(user)
    assert len([e for e in events if e["host"] == "helper:nonsense?"]) == 2
    assert len([e for e in events if e["host"] == "helper:get"]) == 2
    widen = [e for e in events if e["host"] == "helper:allow_domain"]
    assert len(widen) == 1 and widen[0]["credential"] == "gh" and widen[0]["decision"] == "blocked"


def test_malformed_requests_get_an_answer_and_a_record(daemon):
    from agent_keychain.helper.protocol import frame, read_frame_sync
    for bad_op in ([], {}, 5, None):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect(daemon.control)
        sock.sendall(frame({"v": 1, "op": bad_op, "args": {}}))
        answer = read_frame_sync(sock, 1 << 20)
        sock.close()
        assert answer["t"] == "error" and answer["code"] == "bad_request", (bad_op, answer)
    assert [e["reason"] for e in _control_events(daemon.client())][:1] == ["rejected (bad_request)"]


def test_reports_cannot_bury_decisions_or_fake_a_suspicious_summary(daemon, capsys, monkeypatch):
    root = daemon.client(as_root=True)
    root.call("store", name="anth", secret=SECRET, service_type="anthropic")
    user = daemon.client()
    assert "not allowed to call" in user.http_request("anth", "https://evil.example/x", "GET", "")
    for _ in range(40):
        user.call("observe", observer="hook", credential="anth", host="evil.example", decision="blocked", reason="probe")
    assert user.call("audit_summary", min_count=2) == []          # forty reports are not forty refusals
    decided = user.call("audit", limit=5, reported=False)
    assert any(e["reason"] == "host not in allowed domains" for e in decided) and not any(e.get("reported") for e in decided)
    assert all(e.get("reported") for e in user.call("audit", limit=5, reported=True))
    from agent_keychain import cli
    monkeypatch.setattr(sys, "argv", ["agent-keychain", "audit", "--limit", "5"])
    cli.main()
    out = capsys.readouterr().out
    assert "host not in allowed domains" in out and "unverified" in out
    assert out.index("host not in allowed domains") < out.index("unverified")


def test_audit_reads_are_bounded(daemon, monkeypatch):
    from agent_keychain.audit import audit_log
    from agent_keychain.helper import service as svc
    monkeypatch.setattr(svc, "MAX_AUDIT_EVENTS", 7)
    for i in range(20):
        audit_log.record("c", f"h{i}", "GET", audit_log.BLOCKED, "x")
    user = daemon.client()
    assert [e["host"] for e in user.call("audit", limit=0)] == [f"h{i}" for i in range(13, 20)]
    assert len(user.call("audit", limit=10 ** 9)) == 7 and len(user.call("audit", limit=3)) == 3
    with pytest.raises(HelperError):
        user.call("audit", limit="many")


def test_attempt_is_recorded_before_sending_and_hidden_once_the_outcome_exists(daemon, monkeypatch, tmp_path):
    from agent_keychain.audit import audit_log
    from agent_keychain.helper import service as svc
    root = daemon.client(as_root=True)
    root.call("store", name="anth", secret=SECRET, service_type="anthropic")
    seen = {}

    def fake_send(**kw):
        raw = [json.loads(line) for line in open(audit_log.audit_path())]
        seen["before_send"] = [e for e in raw if e.get("decision") == "attempt"]
        return json.dumps({"success": True, "status": 200, "body": "ok"})
    monkeypatch.setattr(svc, "run_isolated_request", fake_send)
    user = daemon.client()
    assert "Status: 200" in user.http_request("anth", "https://api.anthropic.com/v1/models", "GET", "")
    assert len(seen["before_send"]) == 1 and seen["before_send"][0]["credential"] == "anth"
    def uses():      # the request events only; registering the key left its own control record
        return [e for e in user.call("audit", limit=0, credential="anth") if audit_log.is_use(e)]
    events = uses()
    assert [e["decision"] for e in events] == ["allowed"] and events[0]["rid"] == seen["before_send"][0]["rid"]

    # the outcome record is lost after the credential went out: the attempt stays visible and counts as sent
    def send_then_lose(**kw):
        monkeypatch.setattr(svc.audit_log, "record", lambda *a, **k: {})
        return json.dumps({"success": True, "status": 200, "body": "ok"})
    monkeypatch.setattr(svc, "run_isolated_request", send_then_lose)
    user.http_request("anth", "https://api.anthropic.com/v1/models", "GET", "")
    assert [e["decision"] for e in uses()] == ["allowed", "attempt"]
    assert audit_log.count_sent("anth", 60) == 2

    # a client report carrying the attempt's rid does not make the attempt look completed
    orphan = [e for e in uses() if e["decision"] == "attempt"][0]
    audit_log.record("anth", "x", "GET", audit_log.ALLOWED, "ok", extra={"rid": orphan["rid"], "reported": True})
    assert [e["decision"] for e in uses()] == ["allowed", "attempt"]

    # and when the attempt itself cannot be written, nothing is sent
    sent = []
    monkeypatch.setattr(svc, "run_isolated_request", lambda **kw: sent.append(1) or "{}")
    monkeypatch.setattr(svc.audit_log, "record_attempt", lambda *a, **k: None)
    assert "audit log" in user.http_request("anth", "https://api.anthropic.com/v1/models", "GET", "") and sent == []


def test_audit_command_does_not_print_control_characters(daemon, capsys, monkeypatch):
    from agent_keychain.audit import audit_log
    audit_log.record("c\x1b[2J", "h\nFAKE allowed row", "GET", audit_log.BLOCKED, "r\x07",
                     extra={"peer": {"chain": ["/tmp/evil\n  2026 allowed x"]}, "observer": "hook\x1b[31m"})
    from agent_keychain import cli
    monkeypatch.setattr(sys, "argv", ["agent-keychain", "audit"])
    cli.main()
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and out.count("\n") == 1


# --- approval on this Mac: enrollment (root step) and the switch ---------------------------

class _FakeEnclave:
    """Stands in for the Swift signer: a P-256 key per blob file."""
    kind = "secure-enclave"
    _keys: dict = {}

    def __init__(self, signer, blob_path, approver_id=None, policy="biometry"):
        from cryptography.hazmat.primitives.asymmetric import ec
        self.signer, self.blob_path, self.approver_id, self.policy = signer, blob_path, approver_id, policy
        blob = open(blob_path, "rb").read()
        self._key = _FakeEnclave._keys[blob]

    @classmethod
    def new_key(cls) -> tuple:
        """(public key hex as the signer prints it, blob bytes)"""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        key = ec.generate_private_key(ec.SECP256R1())
        blob = os.urandom(24)
        cls._keys[blob] = key
        public = key.public_key().public_bytes(serialization.Encoding.X962,
                                               serialization.PublicFormat.UncompressedPoint).hex()
        return public, blob

    def sign(self, statement, summary=""):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        return self._key.sign(statement, ec.ECDSA(hashes.SHA256()))


@pytest.fixture
def enrollment(daemon, tmp_path, monkeypatch):
    """The root step with its three outside dependencies replaced: the helper
    connection is the root peer of the test daemon, the signer is the fake
    enclave, and the root-owned directories live under tmp_path."""
    from agent_keychain.approvers import enroll_root, secure_enclave
    signer = tmp_path / "akc-approver"
    signer.write_text("#!/bin/sh\n")
    monkeypatch.setattr(enroll_root, "APPROVER_DIR", str(tmp_path / "approvers"))
    monkeypatch.setattr(enroll_root, "SIGNER", str(signer))
    monkeypatch.setattr(enroll_root, "_owner_uid", lambda: OWNER)
    monkeypatch.setattr(secure_enclave, "SecureEnclaveApprover", _FakeEnclave)
    made = []

    def keygen(uid):
        os.makedirs(enroll_root.APPROVER_DIR, exist_ok=True)
        made.append(uid)
        return _FakeEnclave.new_key()
    monkeypatch.setattr(enroll_root, "_keygen_as", keygen)

    def helper_as_root():
        return daemon.client(as_root=True)
    monkeypatch.setattr(enroll_root, "_helper", helper_as_root)
    calls = []

    def root_call(action):                 # what answering the administrator prompt runs
        calls.append(action)
        try:
            return enroll_root.enable() if action == "enable" else enroll_root.disable()
        finally:
            daemon.peer = OWNER
    return root_call, calls, made


@pytest.fixture
def touchid(daemon, enrollment, monkeypatch):
    from agent_keychain import cli
    root_call, calls, made = enrollment
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(cli, "_root_helper_call", root_call)

    def run(action):
        daemon.peer = OWNER
        monkeypatch.setattr(sys, "argv", ["agent-keychain", "touchid", action])
        cli.main()
    return run, calls


def _active(daemon):
    rows = [a for a in daemon.client().call("approvers") if not a["revoked_at"]]
    daemon.peer = OWNER
    return rows


def test_touchid_switch_enrolls_and_removes(daemon, touchid, capsys):
    run, calls = touchid
    run("status")
    assert "Touch ID approval: off" in capsys.readouterr().out
    run("on")
    assert "is on" in capsys.readouterr().out and calls == ["enable"]
    active = _active(daemon)
    assert len(active) == 1 and active[0]["kind"] == "secure-enclave" and active[0]["label"] == "touch-id"
    run("on")                                           # already on: nothing privileged happens
    assert "already on" in capsys.readouterr().out and calls == ["enable"]
    run("status")
    assert "Touch ID or your Mac password" in capsys.readouterr().out
    run("off")
    assert "is off" in capsys.readouterr().out and calls[-1] == "disable" and not _active(daemon)
    run("off")
    assert "already off" in capsys.readouterr().out and calls.count("disable") == 1


def test_enrollment_takes_nothing_from_the_user_account(daemon, enrollment, tmp_path, monkeypatch):
    """Whatever sits in the user's home — a prepared approver.json naming
    another signer and key — plays no part: the key that gets enrolled is the
    one the root step created, and the device is found from root-owned state."""
    from agent_keychain import approvers as apr
    from agent_keychain.approvers import enroll_root, touch_id
    root_call, calls, made = enrollment
    planted = tmp_path / "home" / "approver.json"
    monkeypatch.setenv("AGENT_KEYCHAIN_APPROVER_CONFIG", str(planted))
    evil_pub, evil_blob = _FakeEnclave.new_key()
    (tmp_path / "evil.blob").write_bytes(evil_blob)
    apr.save_config({"kind": "secure-enclave", "policy": "presence", "signer": "/tmp/agent-signer",
                     "blob_path": str(tmp_path / "evil.blob")})
    assert touch_id.device(daemon.client()) is None
    touch_id.enable(daemon.client(), root_call)
    assert calls == ["enable"] and made == [OWNER]
    dev = touch_id.device(daemon.client())
    assert dev.signer == enroll_root.SIGNER and dev.blob_path == enroll_root.blob_path(dev.approver_id)
    from agent_keychain.helper.approval import public_key_from_x963
    enrolled_pem = _active(daemon)[0]["public_key_pem"]
    assert enrolled_pem != public_key_from_x963(bytes.fromhex(evil_pub))
    assert os.stat(dev.blob_path).st_mode & 0o022 == 0
    # a legacy / foreign approver with the same label is revoked when this Mac is set up again
    touch_id.disable(daemon.client(), root_call)
    old_pub, _ = _FakeEnclave.new_key()
    old = daemon.client(as_root=True).call("register_approver", label="touch-id", kind="secure-enclave",
                                            public_key_pem=public_key_from_x963(bytes.fromhex(old_pub)))
    daemon.peer = OWNER
    assert touch_id.device(daemon.client()) is None             # no root-owned blob for it: not usable
    touch_id.enable(daemon.client(), root_call)
    rows = {a["id"]: a for a in daemon.client().call("approvers")}
    assert rows[old["id"]]["revoked_at"] and len(_active(daemon)) == 1


def test_root_step_refuses_anything_but_its_two_words_and_non_root(monkeypatch, capsys):
    from agent_keychain.approvers import enroll_root, touch_id
    assert enroll_root.main(["x", "enable"]) == 2                       # not root
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    for argv in (["x"], ["x", "store"], ["x", "enable", "extra"]):
        assert enroll_root.main(argv) == 2
    capsys.readouterr()
    for bad in ("../x", "", "ABC", "a" * 80):
        with pytest.raises(enroll_root.EnrollError):
            enroll_root.blob_path(bad)
    monkeypatch.undo()
    monkeypatch.setattr(touch_id, "INSTALLED_PYTHON", "/nonexistent/python")
    for call in (touch_id.sudo_root_call, touch_id.gui_root_call):      # never the working copy as root
        monkeypatch.setattr(sys, "platform", "darwin")
        with pytest.raises(touch_id.SetupError):
            call("enable")
    with pytest.raises(touch_id.SetupError):
        touch_id._command("register_approver")


def test_touchid_needs_the_administrator_step_and_a_user_shell(daemon, touchid, capsys, monkeypatch):
    run, calls = touchid
    from agent_keychain import cli
    from agent_keychain.approvers.touch_id import SetupError

    def refused(action):
        raise SetupError("sudo: a password is required")
    monkeypatch.setattr(cli, "_root_helper_call", refused)
    with pytest.raises(SystemExit):
        run("on")
    assert "Not turned on" in capsys.readouterr().err and not _active(daemon)
    # the user peer cannot enroll or remove an approver itself
    for op, args in (("register_approver", {"label": "x", "kind": "software", "public_key_pem": "x"}),
                     ("revoke_approver", {"approver_id": "x"})):
        with pytest.raises(HelperError) as exc:
            daemon.client().call(op, **args)
        assert exc.value.code == "forbidden"
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(SystemExit):
        run("off")
    assert "without sudo" in capsys.readouterr().err


def test_a_new_key_does_not_inherit_stand_ins_left_by_an_earlier_key_of_that_name(daemon, tmp_path):
    """A deletion cut short may leave a stand-in key behind. It must not
    attach itself to whatever is stored under the same name next."""
    registry = Registry(str(tmp_path / "state" / "gateway.db"))
    leftover, binding = registry.issue("anth", "anthropic", "left behind")
    assert registry.lookup(leftover) is not None
    daemon.client(as_root=True).call("store", name="anth", secret=SECRET, service_type="anthropic")
    assert registry.lookup(leftover) is None and not registry.get(binding.id).active


def test_summary_of_refusals_counts_refused_uses_only(daemon):
    """A declined approval or a refused settings change is not a probe of the key."""
    from agent_keychain.audit import audit_log
    daemon.client(as_root=True).call("store", name="gh", secret="ghp_" + "S" * 36, service_type="github")
    user = daemon.client()
    user.http_request("gh", "https://evil.example/x", "GET", "")
    for _ in range(3):
        with pytest.raises(HelperError):
            user.call("allow_domain", name="gh", allowed_domains=["evil.example"])
    audit_log.note("gh", audit_log.BLOCKED, "approval cancelled")
    summary = user.call("audit_summary", min_count=1)
    assert [(s["credential"], s["reason"], s["count"]) for s in summary] == [("gh", "host not in allowed domains", 1)]


def test_interpreter_check_covers_the_path_that_is_executed(tmp_path):
    """A link in a directory someone else can write to can be pointed at
    another program after the check, whatever it points at today."""
    from agent_keychain.helper import install as hinst
    link = tmp_path / "python3"
    link.symlink_to(os.path.realpath(sys.executable))
    exposed = hinst.interpreter_exposure(str(link))
    assert exposed and exposed[0].startswith(str(link))


def test_group_write_is_safe_only_for_a_group_of_root_alone(monkeypatch):
    import grp
    import pwd
    from types import SimpleNamespace as NS
    from agent_keychain.helper import install as hinst
    users = {"root": NS(pw_name="root", pw_uid=0, pw_gid=0), "dev": NS(pw_name="dev", pw_uid=501, pw_gid=20)}
    monkeypatch.setattr(pwd, "getpwall", lambda: list(users.values()))
    monkeypatch.setattr(pwd, "getpwnam", lambda n: users[n])
    monkeypatch.setattr(grp, "getgrgid", lambda gid: NS(gr_mem=["root"]))
    st = NS(st_uid=0, st_gid=0, st_mode=0o40775)
    assert not hinst._modifiable(st)
    monkeypatch.setattr(grp, "getgrgid", lambda gid: NS(gr_mem=["root", "dev"]))     # someone else joined gid 0
    assert hinst._modifiable(st)
    monkeypatch.setattr(grp, "getgrgid", lambda gid: NS(gr_mem=["ghost"]))           # unknown: not trusted
    assert hinst._modifiable(st)
    assert hinst._modifiable(NS(st_uid=501, st_gid=0, st_mode=0o40755)) and hinst._modifiable(NS(st_uid=0, st_gid=0, st_mode=0o40757))


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS access-control entries")
def test_an_access_control_entry_that_lets_others_write_is_seen(tmp_path):
    """Mode bits do not show these; a deny entry is not a grant."""
    from agent_keychain.helper import install as hinst
    granted, denied = tmp_path / "granted", tmp_path / "denied"
    granted.mkdir(), denied.mkdir()
    subprocess.run(["chmod", "+a", "everyone allow add_file,delete_child", str(granted)], check=True)
    subprocess.run(["chmod", "+a", "everyone deny delete", str(denied)], check=True)
    try:
        assert hinst._acl_grants_write(str(granted)) and not hinst._acl_grants_write(str(denied))
    finally:
        subprocess.run(["chmod", "-N", str(granted), str(denied)], check=False)


def test_what_the_agent_says_is_recorded_beside_what_was_observed(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="anth", secret=SECRET, service_type="anthropic")
    user = daemon.client()
    user.http_request("anth", "https://evil.example/x", "GET", "",
                      purpose="List models; my key is " + SECRET, project="~/projects/site")
    event = user.call("audit", limit=5)[-1]
    assert event["reason"] == "host not in allowed domains"
    assert event["purpose"].startswith("List models") and SECRET not in event["purpose"]
    assert event["project"] == "~/projects/site"
    assert "uid" in event["peer"]                      # the observation is still there
    # words that would not fit never cost the record its peer
    user.http_request("anth", "https://evil.example/x", "GET", "", purpose="\U0001F600" * 4000)
    event = user.call("audit", limit=5)[-1]
    assert "uid" in event["peer"] and len(json.dumps(event["purpose"])) <= 400
    # and nothing about a request without them changed
    user.http_request("anth", "https://evil.example/x", "GET", "")
    event = user.call("audit", limit=5)[-1]
    assert "purpose" not in event and event["decision"] == "blocked"
