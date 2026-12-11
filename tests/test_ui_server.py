"""Local UI server: the API is closed without the per-launch token, refuses a
foreign Host or Origin, never returns a secret, and a key disabled here is
refused on every request path."""
import asyncio
import io
import json
import os
import sys

import pytest
from aiohttp.test_utils import TestClient, TestServer

from agent_keychain import policy
from agent_keychain.audit import audit_log
from agent_keychain import exec_runner
from agent_keychain.ui import server as ui
from agent_keychain.vault.keychain_vault import KeychainVault

TOKEN = "test-token-123"
SECRET = "ghp_" + "a1B2" * 9


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_KEYCHAIN_BACKEND", "file")
    monkeypatch.setenv("AGENT_KEYCHAIN_STORE", str(tmp_path / "store.json"))
    monkeypatch.setenv("AGENT_KEYCHAIN_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def run(scenario, read_only=False):
    async def main():
        cfg = ui.UiConfig(token=TOKEN, vault_factory=KeychainVault, allowed_hosts=set(),
                          read_only=read_only, read_only_reason="helper mode", backend_label="File store")
        client = TestClient(TestServer(ui.create_app(cfg)))
        await client.start_server()
        cfg.allowed_hosts.add(f"{client.host}:{client.port}")
        try:
            return await scenario(client)
        finally:
            await client.close()
    return asyncio.run(main())


AUTH = {ui.TOKEN_HEADER: TOKEN}


def test_api_requires_token(env):
    async def scenario(c):
        none = await c.get("/api/keys")
        wrong = await c.get("/api/keys", headers={ui.TOKEN_HEADER: "nope"})
        ok = await c.get("/api/keys", headers=AUTH)
        page = await c.get("/")
        return none.status, wrong.status, ok.status, page.status, page.headers["Content-Security-Policy"]
    none, wrong, ok, page, csp = run(scenario)
    assert (none, wrong, ok, page) == (401, 401, 200, 200)
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp


def test_foreign_host_and_origin_are_refused(env):
    async def scenario(c):
        rebind = await c.get("/api/keys", headers={**AUTH, "Host": "evil.example.com"})
        cross = await c.post("/api/keys", headers={**AUTH, "Origin": "https://evil.example.com"}, json={})
        same = await c.get("/api/keys", headers={**AUTH, "Origin": f"http://{c.host}:{c.port}"})
        return rebind.status, cross.status, same.status
    assert run(scenario) == (403, 403, 200)


def test_add_list_disable_delete_never_returns_secret(env):
    async def scenario(c):
        seen = []
        r = await c.post("/api/keys", headers=AUTH, json={"name": "gh", "service_type": "GitHub", "secret": SECRET})
        seen.append(await r.text()); created = r.status
        dup = await c.post("/api/keys", headers=AUTH, json={"name": "gh", "service_type": "github", "secret": "x1"})
        r = await c.get("/api/keys", headers=AUTH)
        seen.append(await r.text()); keys = json.loads(seen[-1])["keys"]
        r = await c.put("/api/keys/gh/disabled", headers=AUTH, json={"disabled": True})
        seen.append(await r.text()); assert r.status == 200, seen[-1]
        disabled = json.loads(seen[-1])["key"]["disabled"]
        missing = await c.put("/api/keys/nope/disabled", headers=AUTH, json={"disabled": True})
        r = await c.delete("/api/keys/gh", headers=AUTH)
        seen.append(await r.text())
        again = await c.delete("/api/keys/gh", headers=AUTH)
        return created, dup.status, keys, disabled, missing.status, again.status, seen
    created, dup, keys, disabled, missing, again, seen = run(scenario)
    assert (created, dup, disabled, missing, again) == (201, 409, True, 404, 404)
    assert keys[0]["name"] == "gh" and keys[0]["allowed_domains"] == ["github.com", "githubusercontent.com"]
    assert "secret_sha256" not in keys[0]
    assert all(SECRET not in body for body in seen)
    assert KeychainVault().get("gh") is None


@pytest.mark.parametrize("body", [
    {"name": "../x", "service_type": "github", "secret": "s3cret"},
    {"name": "ok", "service_type": "github", "secret": ""},
    {"name": "ok", "service_type": "github", "secret": "s3cret", "allowed_domains": ["*"]},
    {"name": "ok", "service_type": "github", "secret": "s3cret", "allowed_domains": ["https://a.com/x"]},
    {"name": "ok", "service_type": "internal-tool", "secret": "s3cret"},   # unknown type, no domain
])
def test_add_rejects_bad_input(env, body):
    async def scenario(c):
        return (await c.post("/api/keys", headers=AUTH, json=body)).status
    assert run(scenario) == 400
    assert KeychainVault().list_credentials() == []


def test_read_only_mode_refuses_changes(env):
    KeychainVault().store("gh", SECRET, "github", allowed_domains=["github.com"])

    async def scenario(c):
        add = await c.post("/api/keys", headers=AUTH, json={"name": "a", "service_type": "github", "secret": "s3cret"})
        off = await c.put("/api/keys/gh/disabled", headers=AUTH, json={"disabled": True})
        rm = await c.delete("/api/keys/gh", headers=AUTH)
        ls = await c.get("/api/keys", headers=AUTH)
        return add.status, off.status, rm.status, ls.status
    assert run(scenario, read_only=True) == (403, 403, 403, 200)
    assert KeychainVault().get("gh").disabled is False


def test_events_newest_first_filtered_and_counted_per_key(env):
    audit_log.record("gh", "api.github.com", "GET", audit_log.ALLOWED, "ok", status=200, success=True)
    audit_log.record("gh", "evil.example.com", "POST", audit_log.BLOCKED, "host not in allowed domains")
    audit_log.record("oa", "api.openai.com", "POST", audit_log.ALLOWED, "ok", status=200, success=True)
    KeychainVault().store("gh", SECRET, "github", allowed_domains=["github.com"])

    async def scenario(c):
        everything = await (await c.get("/api/monitor", headers=AUTH)).json()
        blocked = await (await c.get("/api/monitor?key=gh&result=blocked", headers=AUTH)).json()
        keys = (await (await c.get("/api/keys", headers=AUTH)).json())["keys"]
        return everything, blocked, keys
    everything, blocked, keys = run(scenario)
    assert sorted(e["key"] for e in everything["rows"]) == ["gh", "gh", "oa"]
    assert [e["ts"] for e in everything["rows"]] == sorted((e["ts"] for e in everything["rows"]), reverse=True)
    assert [e["host"] for e in blocked["rows"]] == ["evil.example.com"]
    assert (keys[0]["week"], keys[0]["blocked"]) == (2, 1) and keys[0]["last_used"] is not None


def test_disabled_key_is_refused_by_policy_and_exec(env):
    vault = KeychainVault()
    vault.store("gh", SECRET, "github", allowed_domains=["github.com"], allowed_commands=["echo"])
    assert policy.evaluate(vault, "gh", "https://api.github.com/user", "GET", "")[0] is None
    assert vault.set_disabled("gh", True)

    rejection, _, _, _ = policy.evaluate(KeychainVault(), "gh", "https://api.github.com/user", "GET", "")
    assert rejection is not None and rejection.audit_reason == "credential disabled" and rejection.audited
    result = exec_runner.run(KeychainVault(), "gh", ["TOKEN"], ["echo", "hi"])
    assert result["ok"] is False and result["blocked"] is True and "disabled" in result["error"]

    assert vault.set_disabled("gh", False)
    assert policy.evaluate(KeychainVault(), "gh", "https://api.github.com/user", "GET", "")[0] is None


def test_gateway_worker_refuses_a_key_disabled_after_the_gateway_check(env):
    from agent_keychain.gateway import worker
    vault = KeychainVault()
    vault.store("oa", SECRET, "openai", allowed_domains=["api.openai.com"])
    vault.set_disabled("oa", True)
    out = io.BytesIO()
    asyncio.run(worker._run({"credential": "oa", "origin": "https://api.openai.com", "path": "/v1/models",
                             "method": "GET"}, out))
    assert b"credential is disabled" in out.getvalue() and SECRET.encode() not in out.getvalue()


def test_migration_leaves_a_disabled_key_in_user_mode(env, capsys):
    """Storing it in the helper would silently switch it back on."""
    from agent_keychain.helper import migrate
    vault = KeychainVault()
    vault.store("on", SECRET, "github", allowed_domains=["github.com"])
    vault.store("off", SECRET + "x", "github", allowed_domains=["github.com"])
    vault.set_disabled("off", True)

    class FakeHelper:
        stored = []
        def hello(self):
            return {"owner_uid": os.getuid()}
        def call(self, op, **kw):
            if op == "store":
                self.stored.append(kw["name"])
            return [{"name": n} for n in self.stored] if op == "list" else {}

    helper = FakeHelper()
    code = migrate.run_migration(delete_source=False, client=helper, uid=os.getuid(),
                                 exporter_cmd=[sys.executable, "-m", "agent_keychain.helper.migrate", "--export"])
    assert code == 0 and helper.stored == ["on"]
    assert "off" in capsys.readouterr().out
    assert KeychainVault().get("off").disabled is True


def test_port_zero_is_refused(env, capsys):
    assert ui.run(port=0, open_browser=False) == 2


def test_events_come_from_the_configured_reader(env):
    """Helper mode: the audit log belongs to the daemon, not to this process."""
    audit_log.record("local", "local.example.com", "GET", audit_log.ALLOWED, "ok")
    remote = [{"ts": "2026-01-01T00:00:00Z", "credential": "gh", "host": "api.github.com", "method": "GET",
               "decision": "blocked", "reason": "credential disabled"}]

    async def main():
        cfg = ui.UiConfig(token=TOKEN, vault_factory=KeychainVault, allowed_hosts=set(), read_only=True,
                          events_reader=lambda: remote)
        client = TestClient(TestServer(ui.create_app(cfg)))
        await client.start_server()
        cfg.allowed_hosts.add(f"{client.host}:{client.port}")
        try:
            return await (await client.get("/api/monitor?range=all", headers=AUTH)).json()
        finally:
            await client.close()
    assert [e["key"] for e in asyncio.run(main())["rows"]] == ["gh"]


def test_background_server_binds_a_real_port_and_stops(env):
    """The app window's server: port 0 becomes a real port that the URL and
    the Host check both use; stopping it frees the port."""
    import urllib.request, urllib.error
    from agent_keychain.ui.app import BackgroundServer
    srv = BackgroundServer(0)
    srv.start()
    try:
        assert srv.port != 0 and srv.url.startswith(f"http://127.0.0.1:{srv.port}/#t=")
        req = urllib.request.Request(f"http://127.0.0.1:{srv.port}/api/state", headers={ui.TOKEN_HEADER: srv.cfg.token})
        assert json.load(urllib.request.urlopen(req, timeout=5))["read_only"] is False
        with pytest.raises(urllib.error.HTTPError) as denied:
            urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/api/state", timeout=5)
        assert denied.value.code == 401
    finally:
        srv.stop()
    with pytest.raises(OSError):
        urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/", timeout=2)


def test_app_without_the_window_toolkit_says_how_to_get_it(env, monkeypatch, capsys):
    from agent_keychain.ui import app
    monkeypatch.setitem(sys.modules, "webview", None)
    assert app.run_app() == 1
    assert "agent-keychain[app]" in capsys.readouterr().out


def test_background_server_that_fails_to_start_leaves_nothing_running(env, monkeypatch):
    from agent_keychain.ui import app

    def boom(cfg):
        raise RuntimeError("boom")
    monkeypatch.setattr(app.ui_server, "create_app", boom)
    srv = app.BackgroundServer(0)
    with pytest.raises(RuntimeError, match="boom"):
        srv.start()
    assert not srv._thread.is_alive() and srv._sock.fileno() == -1


def test_background_server_stopped_before_it_started_never_serves(env):
    from agent_keychain.ui.app import BackgroundServer
    srv = BackgroundServer(0)
    srv._cancel.set()
    with pytest.raises(RuntimeError):
        srv.start(timeout=3)
    assert not srv._thread.is_alive()


def test_replacing_a_value_keeps_the_key_and_its_rules(env):
    KeychainVault().store("gh", SECRET, "github", allowed_domains=["api.github.com"], allowed_methods=["GET"])
    replacement = "tok_" + "N3wV4lu3" * 5

    async def scenario(c):
        ok = await c.put("/api/keys/gh/secret", headers=AUTH, json={"secret": replacement})
        missing = await c.put("/api/keys/nope/secret", headers=AUTH, json={"secret": replacement})
        empty = await c.put("/api/keys/gh/secret", headers=AUTH, json={"secret": ""})
        padded = await c.put("/api/keys/gh/secret", headers=AUTH, json={"secret": " " + replacement})
        return ok.status, await ok.json(), missing.status, empty.status, padded.status
    status, answer, missing, empty, padded = run(scenario)
    assert (status, missing, empty, padded) == (200, 404, 400, 400)
    assert replacement not in str(answer) and answer["key"]["allowed_domains"] == ["api.github.com"]
    vault = KeychainVault()
    entry = vault.get("gh")
    assert entry.allowed_methods == ["GET"] and entry.last_rotated_at is not None
    from agent_keychain.vault.keychain_vault import fingerprint
    assert (entry.secret_sha256, entry.secret_len) == fingerprint(replacement)


def test_read_only_app_cannot_replace_a_value(env):
    KeychainVault().store("gh", SECRET, "github", allowed_domains=["api.github.com"])

    async def scenario(c):
        return (await c.put("/api/keys/gh/secret", headers=AUTH, json={"secret": "tok_" + "N3wV4lu3" * 5})).status
    assert run(scenario, read_only=True) == 403
