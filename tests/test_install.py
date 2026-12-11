"""`agent-keychain install` / `uninstall`: both hook events registered through
an isolated-mode launcher, legacy bash hook removed, and other people's hooks
that share a settings entry survive."""
import json
import os
import sys

import pytest

from agent_keychain import cli


@pytest.fixture
def claude_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CLAUDE_DIR", str(tmp_path))
    monkeypatch.setattr(cli, "HOOK_INSTALL_DIR", str(tmp_path / "hooks"))
    monkeypatch.setattr(cli, "SETTINGS_PATH", str(tmp_path / "settings.json"))
    return tmp_path


def _settings(claude_dir):
    return json.loads((claude_dir / "settings.json").read_text())


def test_install_registers_both_events_with_isolated_launcher(claude_dir, capsys):
    legacy = claude_dir / "hooks" / cli.LEGACY_HOOK_SCRIPT_NAME
    legacy.parent.mkdir()
    legacy.write_text("#!/bin/bash\n")
    cli.cmd_install(None)
    launcher = (claude_dir / "hooks" / cli.HOOK_SCRIPT_NAME).read_text()
    assert f'"{sys.executable}" -I -m {cli.HOOK_MODULE}' in launcher
    assert os.access(claude_dir / "hooks" / cli.HOOK_SCRIPT_NAME, os.X_OK)
    assert not legacy.exists()
    s = _settings(claude_dir)
    assert set(s["hooks"]) == {"PreToolUse", "PostToolUse"}
    assert "Edit" in s["hooks"]["PreToolUse"][0]["matcher"]
    assert s["hooks"]["PostToolUse"][0]["matcher"] == ""   # every tool's output is scanned


def test_reinstall_is_idempotent_and_keeps_other_hooks(claude_dir, capsys):
    other = {"type": "command", "command": "/usr/local/bin/someone-elses-hook"}
    settings = {"hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [other, {"type": "command", "command": "/x/hooks/credential-guard.sh"}]},
    ]}}
    (claude_dir / "settings.json").write_text(json.dumps(settings))
    cli.cmd_install(None)
    cli.cmd_install(None)
    s = _settings(claude_dir)
    pre = s["hooks"]["PreToolUse"]
    ours = [e for e in pre if any(cli._is_our_hook(h) for h in e["hooks"])]
    theirs = [e for e in pre if any(h == other for h in e["hooks"])]
    assert len(ours) == 1 and len(theirs) == 1
    assert all(not cli._is_our_hook(h) for h in theirs[0]["hooks"])   # legacy entry of ours removed from their entry


def test_vendor_hook_with_similar_name_is_not_ours(claude_dir, capsys):
    vendor = {"type": "command", "command": "/opt/vendor/credential-guard-audit --strict"}
    (claude_dir / "settings.json").write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [vendor]}]}}))
    cli.cmd_install(None)
    cli.cmd_uninstall(None)
    s = _settings(claude_dir)
    assert s["hooks"]["PreToolUse"] == [{"matcher": "Bash", "hooks": [vendor]}]
    assert cli._is_our_hook({"command": "/home/u/.claude/hooks/credential-guard"})
    assert cli._is_our_hook({"command": "/home/u/.claude/hooks/credential-guard.sh"})
    assert not cli._is_our_hook({"command": "/opt/vendor/credential-guard-audit"})
    assert cli._is_our_hook({"command": "/x/python -I -m agent_keychain.hooks.credential_guard"})
    assert not cli._is_our_hook({"command": "/x/python -m agent_keychain.hooks.credential_guard_audit"})


def test_uninstall_removes_only_ours(claude_dir, capsys):
    cli.cmd_install(None)
    s = _settings(claude_dir)
    s["hooks"]["PostToolUse"][0]["hooks"].append({"type": "command", "command": "/bin/other"})
    (claude_dir / "settings.json").write_text(json.dumps(s))
    cli.cmd_uninstall(None)
    s = _settings(claude_dir)
    assert "PreToolUse" not in s.get("hooks", {})
    assert s["hooks"]["PostToolUse"][0]["hooks"] == [{"type": "command", "command": "/bin/other"}]
    assert not (claude_dir / "hooks" / cli.HOOK_SCRIPT_NAME).exists()
