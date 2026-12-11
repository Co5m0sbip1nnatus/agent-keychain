"""Per-key Touch ID approval from the local app (helper mode).

The daemon is the real one on a temporary socket; the Secure Enclave signer
is replaced by an in-memory P-256 key that signs like it (DER ECDSA/SHA-256)
and counts how often a "fingerprint" was asked for."""
import asyncio
import json
import threading

import pytest
from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from agent_keychain.helper.proxy import VaultProxy
from agent_keychain.ui import server as ui
from tests.test_helper_daemon import daemon, enrollment, OWNER, SECRET  # noqa: F401  (fixtures)

TOKEN = "tok"
AUTH = {ui.TOKEN_HEADER: TOKEN}


class FakeTouchId:
    kind = "secure-enclave"
    policy = "presence"

    def __init__(self):
        self._key = ec.generate_private_key(ec.SECP256R1())
        self.approver_id = None
        self.prompts = []          # summaries shown to the "human"
        self.cancel = False

    def public_key_pem(self):
        return self._key.public_key().public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def sign(self, statement, summary=""):
        self.prompts.append(summary)
        if self.cancel:
            raise PermissionError("cancelled")
        return self._key.sign(statement, ec.ECDSA(hashes.SHA256()))


@pytest.fixture
def app(daemon):
    device = FakeTouchId()
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "T" * 36, service_type="github")
    daemon.peer = OWNER

    def enroll():
        device.approver_id = daemon.client(as_root=True).call(
            "register_approver", label="touch-id", kind="secure-enclave", public_key_pem=device.public_key_pem())["id"]
        daemon.peer = OWNER

    def run(scenario):
        async def main():
            cfg = ui.UiConfig(token=TOKEN, allowed_hosts=set(),
                              backend_label="Helper account", vault_factory=lambda: VaultProxy(daemon.client()),
                              helper_factory=daemon.client, approver_loader=lambda: device,
                              root_call=getattr(run, "root_call", None),
                              events_reader=lambda: daemon.client().call("audit", limit=0))
            client = TestClient(TestServer(ui.create_app(cfg)))
            await client.start_server()
            cfg.allowed_hosts.add(f"{client.host}:{client.port}")
            try:
                return await scenario(client)
            finally:
                await client.close()
        return asyncio.run(main())
    return daemon, device, enroll, run


def _mode(daemon, name="gh"):
    return daemon.client().call("get", name=name).get("approval_mode")


def test_toggle_needs_touch_id_to_be_enrolled(app):
    daemon, device, enroll, run = app

    async def scenario(c):
        state = await (await c.get("/api/state", headers=AUTH)).json()
        r = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "per-request"})
        return state, r.status, await r.json()
    state, status, body = run(scenario)
    assert state["touch_id"] == {"supported": True, "enabled": False, "enrolled": False, "reason": ui._TOUCH_ID_OFF}
    enroll()
    device.policy = "biometry"            # enrolled, but with a fingerprint-only key: set up again on next change
    state = run(scenario)[0]
    assert state["touch_id"]["enabled"] is False                # a fingerprint-only key does not count as set up
    device.policy = "presence"
    daemon.client(as_root=True).call("revoke_approver", approver_id=device.approver_id)
    daemon.peer = OWNER
    assert status == 428 and "administrator" in body["error"] and _mode(daemon) is None


def test_first_use_sets_approval_up_from_the_app(daemon, enrollment):
    """No terminal: once the human has answered the administrator prompt, the
    root step creates and enrolls the key; the app then finds the device from
    root-owned state and can use it."""
    from agent_keychain.approvers import touch_id
    root_call, calls, made = enrollment
    daemon.client(as_root=True).call("store", name="gh", secret="ghp_" + "T" * 36, service_type="github")
    daemon.peer = OWNER
    cancel = {"on": True}

    def admin_dialog(action):
        if cancel["on"]:
            calls.append("cancelled")
            raise touch_id.SetupError("Cancelled: the administrator password was not entered.")
        return root_call(action)

    async def main():
        cfg = ui.UiConfig(token=TOKEN, allowed_hosts=set(), backend_label="Helper account",
                          vault_factory=lambda: VaultProxy(daemon.client()), helper_factory=daemon.client,
                          approver_loader=lambda: touch_id.device(daemon.client()), root_call=admin_dialog)
        c = TestClient(TestServer(ui.create_app(cfg)))
        await c.start_server()
        cfg.allowed_hosts.add(f"{c.host}:{c.port}")
        try:
            before = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "per-request"})
            cancelled = await c.post("/api/touch-id/enable", headers=AUTH)
            cancelled_body = await cancelled.json()
            cancel["on"] = False
            first = await c.post("/api/touch-id/enable", headers=AUTH)
            again = await c.post("/api/touch-id/enable", headers=AUTH)
            no_token = await c.post("/api/touch-id/enable")
            on = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "per-request"})
            off = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "off"})     # signed by the new key
            return (before.status, cancelled.status, cancelled_body, first.status, (await first.json())["touch_id"],
                    again.status, no_token.status, on.status, off.status)
        finally:
            await c.close()
    before, cancelled, cancelled_body, first, state, again, no_token, on, off = asyncio.run(main())
    assert before == 428 and cancelled == 409 and "Cancelled" in cancelled_body["error"]
    assert first == 200 and state == {"supported": True, "enabled": True, "enrolled": True, "reason": ""}
    assert (again, no_token, on, off) == (200, 401, 200, 200)
    assert calls == ["cancelled", "enable"] and made == [OWNER]          # set up exactly once
    assert _mode(daemon) == "quiet"


def test_admin_dialog_runs_only_the_installed_copy_with_no_input(monkeypatch, tmp_path):
    from agent_keychain.approvers import touch_id
    monkeypatch.setattr("sys.platform", "darwin")
    py = tmp_path / "py thon"                                      # a path with a space, like the real one
    py.write_text("")
    monkeypatch.setattr(touch_id, "INSTALLED_PYTHON", str(py))
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"], seen["kw"] = argv, kw

        class P:
            returncode, stdout, stderr = 0, '{"id": "abc123"}', ""
        return P()
    monkeypatch.setattr(touch_id.subprocess, "run", fake_run)
    assert touch_id.gui_root_call("enable") == {"id": "abc123"}
    script = seen["argv"][2]
    assert seen["argv"][:2] == ["/usr/bin/osascript", "-e"] and "with administrator privileges" in script
    assert script.count("agent_keychain.approvers.enroll_root enable") == 1 and " -I " in script
    assert "input" not in seen["kw"] and "base64" not in script     # nothing travels with the request
    assert touch_id.PROMPT in script


def test_a_signature_is_not_submitted_once_the_helper_stopped_waiting(app, monkeypatch):
    """The helper gives up on a change before its challenge expires. A human
    who answers the prompt after that must not be told it worked."""
    daemon, device, enroll, run = app
    enroll()
    daemon.client().call("set_approval_mode", name="gh", mode="per-request")
    from agent_keychain.helper import daemon as helper_daemon
    monkeypatch.setattr(helper_daemon, "APPROVAL_WAIT_SECONDS", 0.3)
    real_sign = device.sign

    def slow_sign(statement, summary=""):
        threading.Event().wait(1.2)                  # the human takes longer than the helper waits
        return real_sign(statement, summary)
    device.sign = slow_sign

    async def scenario(c):
        r = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "off"})
        return r.status, await r.json()
    status, body = run(scenario)
    assert status == 408 and "Nothing was changed" in body["error"]
    assert _mode(daemon) == "per-request" and daemon.client().call("pending_approvals") == []


def test_turning_on_is_immediate_and_turning_off_takes_a_fingerprint(app):
    daemon, device, enroll, run = app
    enroll()

    async def scenario(c):
        on = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "per-request"})
        on_body = await on.json()
        prompts_after_on = len(device.prompts)
        relax = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "window"})
        relax_body = await relax.json()
        off = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "off"})
        return on.status, on_body, prompts_after_on, relax.status, relax_body, off.status, await off.json()
    on, on_body, prompts_after_on, relax, relax_body, off, off_body = run(scenario)
    assert on == 200 and on_body["key"]["approval_mode"] == "per-request" and prompts_after_on == 0
    assert relax == 200 and relax_body["key"]["approval_mode"] == "window"
    assert off == 200 and off_body["key"]["approval_mode"] == "off" and _mode(daemon) == "quiet"
    assert len(device.prompts) == 2 and all("set_approval_mode" in p and '"gh"' in p for p in device.prompts)
    assert "ghp_" not in json.dumps([on_body, relax_body, off_body])


def test_cancelled_fingerprint_changes_nothing_and_leaves_nothing_waiting(app):
    daemon, device, enroll, run = app
    enroll()
    daemon.client().call("set_approval_mode", name="gh", mode="per-request")
    device.cancel = True

    async def scenario(c):
        r = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "off"})
        return r.status, await r.json()
    status, body = run(scenario)
    assert status == 403 and "Not approved" in body["error"]
    assert _mode(daemon) == "per-request" and daemon.client().call("pending_approvals") == []


def test_only_the_requested_change_is_signed_even_if_another_is_waiting(app):
    daemon, device, enroll, run = app
    enroll()
    daemon.client().call("set_approval_mode", name="gh", mode="per-request")
    # something else in the account asks for a different change on the same key and waits
    rogue = threading.Thread(target=lambda: _swallow(lambda: daemon.client().call(
        "allow_domain", name="gh", allowed_domains=["evil.example"])), daemon=True)
    rogue.start()
    for _ in range(100):
        if daemon.client().call("pending_approvals"):
            break
        threading.Event().wait(0.05)

    async def scenario(c):
        r = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "off"})
        return r.status
    assert run(scenario) == 200 and _mode(daemon) == "quiet"
    assert len(device.prompts) == 1 and "set_approval_mode" in device.prompts[0]
    assert "evil.example" not in daemon.client().call("get", name="gh")["allowed_domains"]
    waiting = daemon.client().call("pending_approvals")
    assert len(waiting) == 1 and "allow_domain" in waiting[0]["summary"]      # still waiting, unsigned
    daemon.client().call("deny", challenge_id=waiting[0]["id"])
    rogue.join(5)


def _swallow(fn):
    try:
        fn()
    except Exception:
        pass


def test_a_waiting_request_is_listed_and_approved_or_denied_from_the_app(app, monkeypatch):
    daemon, device, enroll, run = app
    enroll()
    from agent_keychain.helper import service as svc
    monkeypatch.setattr(svc, "run_isolated_request",
                        lambda **kw: json.dumps({"success": True, "status": 200, "body": "ok"}))
    daemon.client().call("set_approval_mode", name="gh", mode="per-request")
    results = []

    def agent_request():
        results.append(daemon.client().http_request("gh", "https://api.github.com/user", "GET", ""))

    async def scenario(c):
        out = []
        for decision in ("approve", "deny"):
            t = threading.Thread(target=agent_request, daemon=True)
            t.start()
            item = None
            for _ in range(100):
                pending = (await (await c.get("/api/state", headers=AUTH)).json())["pending"]
                if pending:
                    item = pending[0]
                    break
                await asyncio.sleep(0.05)
            r = await c.post(f"/api/approvals/{item['id']}/{decision}", headers=AUTH)
            await asyncio.to_thread(t.join, 10)
            out.append((item, r.status, await r.json()))
        gone = await c.post("/api/approvals/nope/approve", headers=AUTH)
        return out, gone.status
    out, gone = run(scenario)
    (item, status, body), (item2, status2, body2) = out
    assert item["kind"] == "request" and item["credential"] == "gh" and "api.github.com" in item["summary"]
    assert "statement" not in item and status == 200 and body["status"] == "approved"
    assert status2 == 200 and body2["status"] == "denied" and gone == 404
    assert "Status: 200" in results[0] and "denied" in results[1]
    assert len(device.prompts) == 1


def test_add_disable_enable_delete_from_the_app_in_helper_mode(app):
    """The whole key lifecycle without a terminal. What takes access away is
    immediate; what gives it (or destroys the key) waits for the human."""
    daemon, device, enroll, run = app
    enroll()
    new_secret = "ghp_" + "N" * 36

    async def scenario(c):
        steps = {}
        r = await c.post("/api/keys", headers=AUTH, json={"name": "fresh", "service_type": "github", "secret": new_secret})
        steps["add"] = (r.status, await r.json(), len(device.prompts))
        r = await c.post("/api/keys", headers=AUTH, json={"name": "fresh", "service_type": "github", "secret": "x1"})
        steps["dup"] = (r.status, len(device.prompts))
        r = await c.put("/api/keys/fresh/disabled", headers=AUTH, json={"disabled": True})
        steps["off"] = (r.status, (await r.json())["key"]["disabled"], len(device.prompts))
        r = await c.put("/api/keys/fresh/disabled", headers=AUTH, json={"disabled": False})
        steps["on"] = (r.status, (await r.json())["key"]["disabled"], len(device.prompts))
        r = await c.delete("/api/keys/fresh", headers=AUTH)
        steps["delete"] = (r.status, len(device.prompts))
        r = await c.delete("/api/keys/fresh", headers=AUTH)
        steps["gone"] = r.status
        return steps
    steps = run(scenario)
    status, body, prompts = steps["add"]
    assert status == 201 and body["key"]["name"] == "fresh" and body["key"]["allowed_domains"] and prompts == 1
    assert new_secret not in json.dumps(body) and all(new_secret not in p for p in device.prompts)
    assert "store" in device.prompts[0] and "fresh" in device.prompts[0] and "<provided>" in device.prompts[0]
    assert steps["dup"] == (409, 1)
    assert steps["off"] == (200, True, 1)                      # off: no prompt
    assert steps["on"] == (200, False, 2) and "set_disabled" in device.prompts[1]
    assert steps["delete"] == (200, 3) and "delete" in device.prompts[2] and steps["gone"] == 404
    assert [c["name"] for c in daemon.client().call("list")] == ["gh"]
    assert new_secret not in json.dumps(daemon.client().call("audit", limit=0))


def test_a_disabled_key_is_refused_and_the_account_cannot_switch_it_back_on(app):
    daemon, device, enroll, run = app
    user = daemon.client()
    assert user.call("set_disabled", name="gh", disabled=True) is True
    assert "disabled" in user.http_request("gh", "https://api.github.com/user", "GET", "")
    from tests.test_helper_daemon import HelperError
    with pytest.raises(HelperError) as exc:                    # no approver enrolled: only sudo could
        user.call("set_disabled", name="gh", disabled=False)
    assert exc.value.code == "forbidden"
    assert daemon.client().call("get", name="gh")["disabled"] is True


def test_cancelled_prompts_change_nothing(app):
    daemon, device, enroll, run = app
    enroll()
    daemon.client().call("set_disabled", name="gh", disabled=True)
    device.cancel = True

    async def scenario(c):
        add = await c.post("/api/keys", headers=AUTH, json={"name": "nope", "service_type": "github", "secret": "ghp_" + "Z" * 36})
        on = await c.put("/api/keys/gh/disabled", headers=AUTH, json={"disabled": False})
        rm = await c.delete("/api/keys/gh", headers=AUTH)
        return add.status, on.status, rm.status
    assert run(scenario) == (403, 403, 403)
    row = daemon.client().call("get", name="gh")
    assert row["disabled"] is True and [c["name"] for c in daemon.client().call("list")] == ["gh"]
    assert daemon.client().call("pending_approvals") == []


def test_changes_ask_for_set_up_first_and_everything_needs_the_token(app):
    daemon, device, enroll, run = app

    async def scenario(c):
        return [(await c.post("/api/keys", headers=AUTH, json={"name": "a1", "service_type": "github", "secret": "ghp_" + "Q" * 36})).status,
                (await c.delete("/api/keys/gh", headers=AUTH)).status,
                (await c.put("/api/keys/gh/disabled", headers=AUTH, json={"disabled": True})).status,   # off needs nothing
                (await c.put("/api/keys/gh/disabled", headers=AUTH, json={"disabled": False})).status,
                (await c.put("/api/keys/gh/approval", json={"mode": "off"})).status,
                (await c.post("/api/approvals/x/approve")).status,
                (await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "sometimes"})).status,
                (await c.delete("/api/keys/none", headers=AUTH)).status]
    assert run(scenario) == [428, 428, 200, 428, 401, 401, 400, 404]
    assert not device.prompts and [c["name"] for c in daemon.client().call("list")] == ["gh"]


def test_an_approved_change_still_being_applied_is_reported_as_neither_done_nor_failed(app, monkeypatch):
    daemon, device, enroll, run = app
    enroll()
    root = daemon.client(as_root=True)
    root.call("set_disabled", name="gh", disabled=True)
    root.call("set_approval_mode", name="gh", mode="per-request")
    daemon.peer = OWNER

    def slow(*a, **k):
        raise ui._StillApplying()
    monkeypatch.setattr(ui, "_approved_change", slow)

    async def scenario(c):
        out = []
        for call in (c.post("/api/keys", headers=AUTH, json={"name": "slow", "service_type": "github", "secret": "ghp_" + "P" * 36}),
                     c.put("/api/keys/gh/disabled", headers=AUTH, json={"disabled": False}),
                     c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "off"}),
                     c.delete("/api/keys/gh", headers=AUTH)):
            r = await call
            out.append((r.status, await r.json()))
        return out
    for status, body in run(scenario):
        assert status == 202 and body["pending"] is True and body["message"]
        assert "key" not in body and "deleted" not in body and "error" not in body


def test_a_key_the_device_cannot_use_is_replaced_once_and_never_in_a_loop(app, monkeypatch):
    """A key that loads but cannot sign shows no prompt at all. That is not
    the human saying no: set approval up again, once, and say so plainly if
    that did not help."""
    from agent_keychain.approvers import touch_id
    daemon, device, enroll, run = app
    enroll()
    daemon.client().call("set_approval_mode", name="gh", mode="per-request")
    monkeypatch.setattr(ui, "_rekeyed", False)
    ui._replace_key.clear()

    def broken(statement, summary=""):
        raise PermissionError("biometric approval failed or was cancelled: sign: Error Domain=CryptoTokenKit "
                              "Code=-3 \"unable to sign digest\"")
    monkeypatch.setattr(device, "sign", broken)
    setups = []
    cancel = [True]

    def enable(helper, root_call, replace=False):
        setups.append(replace)
        if cancel[0]:
            raise touch_id.SetupError("The administrator prompt was cancelled.")
        return {"id": "x"}
    monkeypatch.setattr(touch_id, "enable", enable)
    run.root_call = lambda action: {"id": "x"}

    async def scenario(c):
        out = []
        r = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "off"})
        out.append(r.status)
        r = await c.post("/api/touch-id/enable", headers=AUTH)          # administrator dialog cancelled
        assert r.status == 409
        r = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "off"})
        assert r.status == 428                                          # still offered, not stuck until restart
        cancel[0] = False
        r = await c.post("/api/touch-id/enable", headers=AUTH)
        out.append(r.status)
        r = await c.put("/api/keys/gh/approval", headers=AUTH, json={"mode": "off"})
        out.append((r.status, (await r.json())["error"]))
        r = await c.post("/api/touch-id/enable", headers=AUTH)
        out.append(r.status)
        return out
    first, setup, second, again = run(scenario)
    assert first == 428 and setup == 200
    assert second[0] == 409 and "could not use its approval key" in second[1]
    assert setups == [True, True, False]                       # a new key once; afterwards set-up keeps what is there
    assert _mode(daemon) == "per-request" and daemon.client().call("pending_approvals") == []


def test_replacing_a_value_in_helper_mode_takes_the_humans_approval(app):
    """The helper holds the key. A new value goes in only as a signed change,
    and a cancelled prompt leaves the old value in place."""
    from agent_keychain.vault.keychain_vault import fingerprint
    daemon, device, enroll, run = app
    enroll()
    replacement = "tok_" + "N3wV4lu3" * 5
    sha, length = fingerprint(replacement)

    def held():
        return daemon.client().call("lookup_by_fingerprint", sha256=sha, length=length, service_type="github")

    async def replace(c):
        r = await c.put("/api/keys/gh/secret", headers=AUTH, json={"secret": replacement})
        return r.status, await r.json()
    device.cancel = True
    status, _ = run(replace)
    assert status == 403 and held() is None and daemon.client().call("pending_approvals") == []
    device.cancel = False
    before = daemon.client().call("get", name="gh")
    status, answer = run(replace)
    after = daemon.client().call("get", name="gh")
    assert status == 200 and replacement not in str(answer) and held() == "gh"
    assert after["allowed_domains"] == before["allowed_domains"] and after["version"] > before["version"]


def test_rules_in_helper_mode_narrowing_is_immediate_and_widening_is_signed(app):
    """Removing a domain or lowering a limit needs nobody. Adding a domain, or
    lifting a limit, is a signed change; cancelled, nothing changes."""
    daemon, device, enroll, run = app
    enroll()

    def rules():
        got = daemon.client().call("get", name="gh")
        return got["allowed_domains"], got["allowed_methods"], got["rate_limit_per_min"]
    start = rules()[0]

    async def put(c, body):
        r = await c.put("/api/keys/gh/rules", headers=AUTH, json=body)
        return r.status

    async def narrow(c):
        return [await put(c, {"allowed_methods": ["GET"]}), await put(c, {"rate_limit_per_min": 30})]
    device.cancel = True                      # a prompt would fail: these must not need one
    assert run(narrow) == [200, 200] and rules()[1:] == (["GET"], 30)

    async def widen(c):
        return [await put(c, {"allowed_domains": start + ["extra.example.com"]}),
                await put(c, {"allowed_methods": ["GET", "POST"]}),
                await put(c, {"rate_limit_per_min": None})]
    assert run(widen) == [403, 403, 403] and rules() == (start, ["GET"], 30)
    assert daemon.client().call("pending_approvals") == []
    device.cancel = False
    assert run(widen) == [200, 200, 200]
    assert rules() == (start + ["extra.example.com"], ["GET", "POST"], None)


def test_adding_and_removing_domains_at_once_is_one_approved_change(app):
    """Declined, the list is exactly as it was: never the old domains and the
    new ones together. Approved, it is exactly the new list."""
    daemon, device, enroll, run = app
    enroll()
    start = daemon.client().call("get", name="gh")["allowed_domains"]
    wanted = ["other.example.com"]                      # drops what was there, adds something else

    async def put(c):
        r = await c.put("/api/keys/gh/rules", headers=AUTH, json={"allowed_domains": wanted})
        return r.status
    device.cancel = True
    assert run(put) == 403 and daemon.client().call("get", name="gh")["allowed_domains"] == start
    device.cancel = False
    seen = []
    real = device.sign

    def sign(statement, summary=""):
        seen.append(summary)
        return real(statement, summary)
    device.sign = sign
    assert run(put) == 200 and daemon.client().call("get", name="gh")["allowed_domains"] == wanted
    assert seen == ['set_domains: "gh" may be sent to: other.example.com']      # one prompt, saying where it may go
