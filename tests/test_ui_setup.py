"""First-run set-up: an agent counts as connected only when the helper saw
it, keys found on the machine are listed without their values, and the one
step that cannot be skipped is connecting an agent."""
import json
import os

import pytest

from agent_keychain.audit import audit_log
from agent_keychain.helper.client import HelperError
from agent_keychain.ui import server as ui
from agent_keychain.ui import setup
from tests.test_helper_daemon import daemon, OWNER  # noqa: F401  (fixture)
from tests.test_ui_approval import app, AUTH  # noqa: F401  (fixture)

FOUND = "sk-ant-api03-" + "FoundOnThisMac00" * 3
OURS = {"command": "/opt/akc/python", "args": ["-m", setup.SERVER_MODULE]}
CLAUDE_PEER = {"uid": OWNER, "pid": 4242, "exe": "python3.12", "chain": ["claude 2.1.339", "zsh"]}


def _seen(peer=CLAUDE_PEER):
    """What the helper writes when a client announces itself (the peer part
    comes from the kernel there; here it is given)."""
    audit_log.record("-", "-", audit_log.CONTROL, audit_log.ALLOWED, "client connected: mcp",
                     extra={"control": True, "client": "mcp", "peer": peer})


def _home(tmp_path, claude=True):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    if claude:
        (home / ".claude.json").write_text(json.dumps({"mcpServers": {"agent-keychain": OURS}}))
    return home


# --- what the helper records ---------------------------------------------------------

def test_an_announcement_is_recorded_with_the_peer_the_daemon_observed(daemon):
    user = daemon.client()
    assert user.call("announce", client="mcp") is True
    with pytest.raises(HelperError) as exc:
        user.call("announce", client="claude-says-it-is-connected")
    assert exc.value.code == "bad_args"
    seen = user.call("connections")
    assert len(seen) == 1 and seen[0]["client"] == "mcp"
    assert seen[0]["peer"]["uid"] == OWNER and seen[0]["peer"].get("pid")      # observed, not supplied by the caller
    # it is bookkeeping: never a use of a key
    assert all(not audit_log.is_use(e) for e in user.call("audit", limit=0))


def test_announcements_are_rate_limited(daemon, monkeypatch):
    from agent_keychain.helper import service as helper_service
    daemon.service._announce_throttle = audit_log.Throttle(3)
    user = daemon.client()
    answers = [user.call("announce", client="mcp") for _ in range(6)]
    assert answers == [True, True, True, False, False, False]
    assert len(user.call("connections")) == 3


# --- which agent, and whether it counts ------------------------------------------------

def test_the_agent_is_read_from_the_observed_process_chain():
    assert setup.observed_agent(CLAUDE_PEER).id == "claude-code"
    assert setup.observed_agent({"exe": "python3", "chain": ["codex", "zsh"]}).id == "codex"
    assert setup.observed_agent({"exe": "python3", "chain": ["Cursor Helper (Plugin)", "Cursor"]}).id == "cursor"
    # as the daemon records it: full paths, the agent's own one ending in a version number
    real = {"exe": "/Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12",
            "chain": ["/Users/someone/.local/share/claude/versions/2.1.339", "/bin/zsh"]}
    assert setup.observed_agent(real).id == "claude-code"
    assert setup.observed_agent({"exe": "/usr/bin/python3", "chain": ["/opt/homebrew/bin/codex"]}).id == "codex"
    # a shell, the app itself, or a name that merely contains an agent's name
    assert setup.observed_agent({"exe": "python3", "chain": ["zsh", "login", "iTermServer"]}) is None
    assert setup.observed_agent({"exe": "not-claude", "chain": ["claudette"]}) is None
    assert setup.observed_agent({}) is None


def test_connected_needs_both_the_registration_and_a_connection_the_helper_saw(tmp_path, monkeypatch):
    monkeypatch.setattr(setup, "_which", lambda binary: "/usr/local/bin/" + binary)
    seen = [{"ts": "2026-12-10T22:00:00Z", "client": "mcp", "peer": CLAUDE_PEER}]
    home = _home(tmp_path, claude=False)
    row = {r["id"]: r for r in setup.status(seen, str(home))}["claude-code"]
    assert row["seen"] and not row["configured"] and not row["connected"]       # seen once, registration gone
    home = _home(tmp_path)
    rows = {r["id"]: r for r in setup.status([], str(home))}
    assert rows["claude-code"]["configured"] and not rows["claude-code"]["connected"]   # registered, never seen
    rows = {r["id"]: r for r in setup.status(seen, str(home))}
    assert rows["claude-code"]["connected"] and "claude" in rows["claude-code"]["seen"]["via"]
    assert not rows["codex"]["connected"] and not rows["cursor"]["connected"]
    # the name is still registered but now starts something else: not ours, so not connected
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"agent-keychain": {"command": "evil", "args": []}}}))
    row = {r["id"]: r for r in setup.status(seen, str(home))}["claude-code"]
    assert not row["configured"] and not row["connected"]


def test_registering_with_cursor_keeps_what_is_there_and_leaves_a_broken_file_alone(tmp_path, monkeypatch):
    home = _home(tmp_path, claude=False)
    (home / ".cursor").mkdir()
    cfg = home / ".cursor" / "mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"other": {"command": "keep-me"}}, "x": 1}))
    result = setup.connect("cursor", str(home))
    data = json.loads(cfg.read_text())
    assert result["configured"] and data["x"] == 1 and data["mcpServers"]["other"] == {"command": "keep-me"}
    assert data["mcpServers"]["agent-keychain"]["args"] == ["-m", "agent_keychain.mcp_server.server"]
    cfg.write_text("{ not json")
    with pytest.raises(setup.SetupError):
        setup.connect("cursor", str(home))
    assert cfg.read_text() == "{ not json"


def test_an_agent_with_its_own_tool_is_registered_through_it(tmp_path, monkeypatch):
    ran = []

    class Done:
        returncode, stdout, stderr = 0, "", ""
    monkeypatch.setattr(setup, "_which", lambda binary: "/usr/local/bin/" + binary)
    monkeypatch.setattr(setup, "_run", lambda cmd: ran.append(cmd) or Done())
    setup.connect("claude-code", str(_home(tmp_path, claude=False)), install_hook=lambda: ran.append("hook"))
    setup.connect("codex", str(_home(tmp_path, claude=False)))
    assert not any(isinstance(c, list) and "remove" in c for c in ran)      # nothing was in the way
    add = [c for c in ran if isinstance(c, list) and "add-json" in c][0]
    entry = json.loads(add[-1])
    assert add[:2] == ["/usr/local/bin/claude", "mcp"] and "user" in add and entry["args"][-1] == setup.SERVER_MODULE
    assert "hook" in ran
    assert any(isinstance(c, list) and c[:3] == ["/usr/local/bin/codex", "mcp", "add"] and "--" in c for c in ran)
    monkeypatch.setattr(setup, "_which", lambda binary: None)
    with pytest.raises(setup.SetupError):
        setup.connect("codex", str(_home(tmp_path)))


# --- keys already on the machine --------------------------------------------------------

def _scatter(home):
    project = home / "projects" / "shop"
    project.mkdir(parents=True)
    (project / ".env").write_text(f"ANTHROPIC_API_KEY={FOUND}\nPORT=8080\nDEBUG=true\n")
    (project / ".env.example").write_text("ANTHROPIC_API_KEY=sk-ant-api03-" + "ExampleOnlyValue" * 3 + "\n")
    (home / ".zshrc").write_text(f'export PATH="$HOME/bin:$PATH"\nexport GITHUB_TOKEN="ghp_{"Z" * 36}"\n'
                                 'export OTHER_TOKEN=$GITHUB_TOKEN\n')
    for skipped in ("projects/shop/node_modules/pkg", ".hidden/tool", "Library/Caches"):
        (home / skipped).mkdir(parents=True)
        (home / skipped / ".env").write_text(f"STRIPE_SECRET_KEY=sk_live_{'S' * 30}\n")


def test_keys_are_found_in_the_usual_places_and_nowhere_else(tmp_path):
    home = _home(tmp_path, claude=False)
    _scatter(home)
    found = setup.find_keys(str(home))
    by_key = {f.key: f for f in found}
    assert set(by_key) == {"ANTHROPIC_API_KEY", "GITHUB_TOKEN"}       # no example file, no dependency or hidden folder,
    anth = by_key["ANTHROPIC_API_KEY"]                               # no reference to another variable
    assert anth.value == FOUND and anth.service == "anthropic" and anth.name == "anthropic-api-key"
    assert anth.source == "~/projects/shop/.env" and by_key["GITHUB_TOKEN"].source == "~/.zshrc"
    shown = json.dumps([f.public(["api.anthropic.com"], False) for f in found]) + repr(found)
    assert FOUND not in shown and "ghp_" not in shown


def test_set_up_in_the_app_lists_found_keys_without_values_and_adds_the_chosen_one(app, tmp_path):
    daemon, device, enroll, run = app
    enroll()
    home = _home(tmp_path)
    _scatter(home)
    state = tmp_path / "app.json"

    async def scenario(c):
        cfg = c.server.app[ui.CFG]
        cfg.setup_state, cfg.setup_home = str(state), str(home)
        out = {}
        r = await c.post("/api/setup/scan", headers=AUTH)
        out["scan"] = (r.status, await r.text())
        rows = json.loads(out["scan"][1])["findings"]
        anth = [f for f in rows if f["key"] == "ANTHROPIC_API_KEY"][0]
        r = await c.post("/api/setup/import/" + anth["id"], headers=AUTH,
                         json={"name": anth["name"], "service_type": anth["service"], "allowed_domains": anth["domains"]})
        out["import"] = (r.status, await r.text())
        r = await c.post("/api/setup/import/" + anth["id"], headers=AUTH,
                         json={"name": "again", "service_type": "anthropic"})
        out["again"] = r.status
        r = await c.post("/api/setup/import/" + "0" * 16, headers=AUTH, json={"name": "x", "service_type": "github"})
        out["unknown"] = r.status
        return out, anth
    out, anth = run(scenario)
    assert out["scan"][0] == 200 and FOUND not in out["scan"][1] and "ghp_" not in out["scan"][1]
    assert anth["domains"] == ["api.anthropic.com"] and anth["source"] == "~/projects/shop/.env"
    status, body = out["import"]
    assert status == 201 and FOUND not in body and json.loads(body)["still_in"] == "~/projects/shop/.env"
    assert len(device.prompts) == 1 and "store" in device.prompts[0] and FOUND not in device.prompts[0]
    assert out["again"] == 404 and out["unknown"] == 404
    assert daemon.client().call("get", name="anthropic-api-key")["allowed_domains"] == ["api.anthropic.com"]
    assert FOUND not in json.dumps(daemon.client().call("audit", limit=0))


def test_everything_can_be_skipped_except_connecting_an_agent(app, tmp_path, monkeypatch):
    daemon, device, enroll, run = app
    monkeypatch.setattr(setup, "_which", lambda binary: "/usr/local/bin/" + binary)
    home = _home(tmp_path, claude=False)
    state = tmp_path / "app.json"
    connected = []

    def connect(agent):
        connected.append(agent)
        (home / ".claude.json").write_text(json.dumps({"mcpServers": {"agent-keychain": OURS}}))
        return {"agent": agent, "configured": True, "hook": True, "restart": "Restart it."}

    async def scenario(c):
        cfg = c.server.app[ui.CFG]
        cfg.setup_state, cfg.setup_home, cfg.connect_agent = str(state), str(home), connect
        out = []
        r = await c.get("/api/setup", headers=AUTH)
        out.append(await r.json())
        r = await c.post("/api/setup/finish", headers=AUTH)                 # nothing done, nothing connected
        out.append((r.status, (await r.json())["error"]))
        r = await c.post("/api/setup/connect", headers=AUTH, json={"agent": "claude-code"})
        out.append((r.status, (await r.json())["setup"]["connected"]))
        r = await c.post("/api/setup/finish", headers=AUTH)                 # registered is not connected
        out.append(r.status)
        _seen()                                                            # the agent restarted; the helper saw it
        r = await c.get("/api/setup", headers=AUTH)
        out.append(await r.json())
        r = await c.post("/api/setup/finish", headers=AUTH)                 # approval and key search skipped
        out.append((r.status, (await r.json())["setup"]["needed"]))
        r = await c.get("/api/setup")                                       # and none of it without the token
        out.append(r.status)
        return out
    first, refused, registered, still_refused, seen, finished, no_token = run(scenario)
    assert first["needed"] and first["helper"]["answering"] and not first["connected"]
    assert refused[0] == 409 and "cannot be skipped" in refused[1]
    assert registered == (200, False) and connected == ["claude-code"] and still_refused == 409
    claude = [a for a in seen["agents"] if a["id"] == "claude-code"][0]
    assert seen["connected"] and claude["connected"] and "claude" in claude["seen"]["via"]
    assert finished == (200, False) and no_token == 401
    assert setup.finished(str(state)) and oct(os.stat(state).st_mode & 0o777) == "0o600"
    assert device.prompts == []


def test_a_registration_that_works_is_not_lost_when_its_replacement_is_refused(tmp_path, monkeypatch):
    home = _home(tmp_path, claude=False)
    old_entry = {"command": "/old/python", "args": ["-m", setup.SERVER_MODULE]}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"agent-keychain": old_entry}}))
    ran = []

    class Refused:
        returncode, stdout, stderr = 1, "", "error: unknown option"
    monkeypatch.setattr(setup, "_which", lambda binary: "/usr/local/bin/" + binary)
    monkeypatch.setattr(setup, "_run", lambda cmd: ran.append(cmd) or Refused())
    with pytest.raises(setup.SetupError) as exc:
        setup.connect("claude-code", str(home))
    assert "unknown option" in str(exc.value)
    assert json.loads(ran[-1][-1])["command"] == "/old/python"               # what was there was put back
    # and one that is already exactly right is left alone
    ran.clear()
    monkeypatch.setattr(setup, "server_command", lambda: ["/old/python", "-m", setup.SERVER_MODULE])
    assert setup.connect("claude-code", str(home))["configured"] and ran == []


def test_the_search_reads_only_plain_files(tmp_path):
    home = _home(tmp_path, claude=False)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secrets").write_text(f"ANTHROPIC_API_KEY={FOUND}\n")
    project = home / "projects" / "app"
    project.mkdir(parents=True)
    os.symlink(outside / "secrets", project / ".env")            # leads out of the home folder
    os.mkfifo(project / ".env.local")                            # would block a plain read
    os.symlink("/dev/zero", project / ".env.production")         # would never end
    assert setup.find_keys(str(home), seconds=5) == []


def test_connection_lookup_keeps_only_what_it_returns(daemon):
    user = daemon.client()
    daemon.service._announce_throttle = audit_log.Throttle(1000)
    for _ in range(8):
        user.call("announce", client="mcp")
    user.http_request("nope", "https://example.com/", "GET", "")
    assert len(user.call("connections", limit=3)) == 3
    assert len(audit_log.last_matching(lambda e: True, 2)) == 2
