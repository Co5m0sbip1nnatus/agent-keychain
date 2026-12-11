"""Connect confirms the registration at once, where the agent has a way to."""

import subprocess

from agent_keychain.ui import setup


def _agent(agent_id):
    return next(a for a in setup.AGENTS if a.id == agent_id)


def test_claude_code_is_asked_to_start_the_server_once(monkeypatch, tmp_path):
    ran = []

    def run(cmd, **kwargs):
        ran.append((cmd, kwargs.get("cwd")))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(setup, "_which", lambda name: "/fake/" + name)
    monkeypatch.setattr(setup.subprocess, "run", run)
    assert setup._check_now(_agent("claude-code"), str(tmp_path)) is True
    # from the home folder, so a project's own entry of the same name is not what gets checked
    assert ran == [(["/fake/claude", "mcp", "get", setup.SERVER_NAME], str(tmp_path))]


def test_a_failed_or_hanging_check_is_not_a_confirmation(monkeypatch, tmp_path):
    monkeypatch.setattr(setup, "_which", lambda name: "/fake/" + name)
    monkeypatch.setattr(setup.subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "failed"))
    assert setup._check_now(_agent("claude-code"), str(tmp_path)) is False

    def hang(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 45)

    monkeypatch.setattr(setup.subprocess, "run", hang)
    assert setup._check_now(_agent("claude-code"), str(tmp_path)) is False


def test_agents_without_a_status_command_are_not_run(monkeypatch, tmp_path):
    def run(cmd, **kw):
        raise AssertionError("nothing should be run")

    monkeypatch.setattr(setup, "_which", lambda name: "/fake/" + name)
    monkeypatch.setattr(setup.subprocess, "run", run)
    assert setup._check_now(_agent("codex"), str(tmp_path)) is False
    assert setup._check_now(_agent("cursor"), str(tmp_path)) is False


def test_a_connection_from_before_this_registration_does_not_count(monkeypatch, tmp_path):
    agent = _agent("claude-code")
    monkeypatch.setattr(setup, "configured", lambda a, home=None: a.id == agent.id)
    monkeypatch.setattr(setup, "installed", lambda a, home=None: True)
    peer = {"chain": ["/usr/bin/python3", "/Users/x/.local/share/claude/versions/2.1.340"]}
    old = [{"ts": "2026-01-01T00:00:00Z", "client": "mcp", "peer": peer}]
    state = str(tmp_path / "app.json")
    setup.note_registration(state, agent.id)
    since = setup.registrations(state)
    assert not setup.status(old, str(tmp_path), since)[0]["connected"]
    assert setup.status(old, str(tmp_path))[0]["connected"]            # registered outside the app: no mark
    new = old + [{"ts": "2999-01-01T00:00:00Z", "client": "mcp", "peer": peer}]
    assert setup.status(new, str(tmp_path), since)[0]["connected"]


def test_open_sessions_and_which_of_them_use_the_vault():
    claude = "/Users/x/.local/share/claude/versions/2.1.345"
    procs = [
        (100, 1, True, "2026-12-10T10:00:00Z", claude),        # opened after connecting
        (101, 100, False, "2026-12-10T10:00:01Z", "/opt/py/bin/python"),   # its server, announced
        (200, 1, True, "2026-12-09T10:00:00Z", claude),        # opened before: no server
        (300, 1, False, "2026-12-10T11:00:00Z", claude),       # a status check: no terminal
        (301, 300, False, "2026-12-10T11:00:01Z", "/opt/py/bin/python"),
        (400, 100, True, "2026-12-10T10:05:00Z", claude),      # started from inside a session
        (500, 1, True, "2026-12-10T09:00:00Z", "/bin/zsh"),
    ]
    seen = [{"client": "mcp", "ts": "t", "peer": {"pid": 101}}, {"client": "mcp", "ts": "t", "peer": {"pid": 301}}]
    rows = setup.sessions(seen, "/Users/x", processes=procs, folder=lambda pid, home: "~/p%d" % pid)
    assert [(r["pid"], r["connected"], r["folder"]) for r in rows] == [(100, True, "~/p100"), (200, False, "~/p200")]
    # a child that merely exists is not enough: the helper must have seen it
    assert not setup.sessions([], "/Users/x", processes=procs, folder=lambda pid, home: "")[0]["connected"]


def test_cancel_takes_the_registration_out_again(monkeypatch, tmp_path):
    ran, state = [], {"on": True}

    def run(cmd):
        ran.append(cmd)
        state["on"] = False
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(setup, "_which", lambda name: "/fake/" + name)
    monkeypatch.setattr(setup, "_run", run)
    monkeypatch.setattr(setup, "configured", lambda a, home=None: state["on"])
    assert setup.disconnect("codex", str(tmp_path)) == {"agent": "codex", "configured": False}
    assert ran == [["/fake/codex", "mcp", "remove", setup.SERVER_NAME]]
    # nothing of ours registered: nothing is run, so an entry someone else made stays
    assert setup.disconnect("claude-code", str(tmp_path)) == {"agent": "claude-code", "configured": False}
    assert len(ran) == 1
