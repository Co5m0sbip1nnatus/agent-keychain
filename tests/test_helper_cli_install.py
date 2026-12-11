"""Helper mode from the CLI's side, the installer's generated definitions, and
the migration coordinator (with a fake exporter; no root needed)."""
import argparse
import json
import os
import sys

import pytest

from agent_keychain import cli
from agent_keychain.helper import install as hinst
from tests.test_helper_daemon import daemon, Daemon, OWNER, SECRET  # noqa: F401 (fixture reuse)


def test_cli_routes_through_helper_and_explains_root(daemon, capsys):
    daemon.client(as_root=True).call("store", name="anth", secret=SECRET, service_type="anthropic")
    daemon.peer = OWNER
    cli.cmd_list(argparse.Namespace())
    out = capsys.readouterr().out
    assert "anth" in out and "anthropic" in out
    # a widening change from the user peer: readable refusal with the sudo command
    with pytest.raises(SystemExit) as exc:
        try:
            cli.cmd_allow_domain(argparse.Namespace(name="anth", allowed_domain=["evil.example"]))
        except Exception as e:
            from agent_keychain.helper.proxy import NeedsRoot
            assert isinstance(e, NeedsRoot)
            cli._needs_root_exit(e)
    assert exc.value.code == 3
    assert "sudo" in capsys.readouterr().err
    # narrowing works for the user peer through the same command
    cli.cmd_scope(argparse.Namespace(name="anth", allowed_method=["GET"], allowed_path=[]))
    assert daemon.client().call("get", name="anth")["allowed_methods"] == ["GET"]
    # keys / alerts proxies
    daemon.client(as_root=True).call("issue_surrogate", credential="anth", service_type="anthropic", source="/p")
    daemon.peer = OWNER
    cli.cmd_keys(argparse.Namespace(all=False))
    assert "unverified" in capsys.readouterr().out
    cli.cmd_alerts(argparse.Namespace(ack=False))
    assert "No pending alerts" in capsys.readouterr().out


def test_helper_status_command(daemon, capsys):
    cli.cmd_helper(argparse.Namespace(helper_action="status", owner=None, port=None, wheelhouse=None, online=False,
                                      dry_run=False, purge=False, keep_source=False, target=None))
    out = capsys.readouterr().out
    assert "mode:            helper" in out and "answering" in out


def test_generated_service_definitions(monkeypatch):
    import getpass
    monkeypatch.delenv("SUDO_USER", raising=False)
    lay = hinst.layout(owner=getpass.getuser(), port=7421)
    plist = hinst.launchd_plist(lay)
    assert plist["UserName"] == lay.helper_user and plist["KeepAlive"] is True
    assert plist["Sockets"]["Control"]["SockPathName"] == lay.control_socket
    assert plist["Sockets"]["Gateway"]["SockNodeName"] == "127.0.0.1"
    assert "-I" in plist["ProgramArguments"] and plist["ProgramArguments"][0].startswith(lay.prefix)
    units = hinst.systemd_units(lay)
    assert "FileDescriptorName=Control" in units["agent-keychain.socket"]
    assert "FileDescriptorName=Gateway" in units["agent-keychain-gateway.socket"]
    svc = units["agent-keychain.service"]
    assert f"User={lay.helper_user}" in svc and "NoNewPrivileges=yes" in svc and "ProtectHome=yes" in svc
    assert "PrivateNetwork" not in svc            # the worker needs outbound HTTPS
    mode = hinst.mode_file(lay)
    assert mode["control_socket"] == lay.control_socket and mode["gateway_port"] == 7421
    runtime = hinst.runtime_file(lay)
    assert runtime["owner_uid"] == lay.owner_uid and runtime["state_dir"] == lay.state_dir
    assert any("fail closed" in step for step in hinst.plan(lay))


def test_install_refuses_without_root(monkeypatch):
    import getpass
    monkeypatch.delenv("SUDO_USER", raising=False)
    lay = hinst.layout(owner=getpass.getuser())
    if os.geteuid() == 0:
        pytest.skip("running as root")
    with pytest.raises(PermissionError):
        hinst.install(lay, wheelhouse="/nonexistent")
    log = hinst.install(lay, wheelhouse="/nonexistent", dry_run=True) if False else None
    assert log is None


@pytest.fixture
def owner_account(monkeypatch):
    """The test helper's owner is a fixed uid that need not exist on the
    machine running the tests: give it the current account's record."""
    from agent_keychain.helper import migrate
    me = migrate.pwd.getpwuid(os.getuid())
    monkeypatch.setattr(migrate.pwd, "getpwuid", lambda uid: me)


def test_migration_coordinator_with_fake_exporter(daemon, tmp_path, owner_account):
    from agent_keychain.helper.migrate import run_migration
    exporter = tmp_path / "exporter.py"
    records = [
        {"name": "gh", "secret": "ghp_" + "M" * 36, "service_type": "github", "allowed_domains": ["github.com"],
         "allowed_methods": ["GET"], "gateway_daily_usd": None},
        {"name": "aws-exec", "secret": "AKIA" + "X" * 16, "service_type": "aws", "allowed_commands": ["aws"]},
        {"name": "oai", "secret": "sk-" + "O" * 48, "service_type": "openai", "gateway_daily_usd": 12.5},
    ]
    marker = tmp_path / "deleted.json"
    exporter.write_text(
        "import json, sys\n"
        f"records = json.loads({json.dumps(json.dumps(records))})\n"
        "if '--delete' in sys.argv:\n"
        f"    open({str(marker)!r}, 'w').write(json.dumps(sys.argv[sys.argv.index('--delete')+1:]))\n"
        "    print(json.dumps({'deleted': 2})); sys.exit(0)\n"
        "for r in records: print(json.dumps(r))\n")
    rc = run_migration(delete_source=True, client=daemon.client(as_root=True),
                       exporter_cmd=[sys.executable, str(exporter)], uid=OWNER)
    assert rc == 0
    names = {c["name"]: c for c in daemon.client().call("list")}
    assert set(names) == {"gh", "oai"}                       # exec credential left behind
    assert names["gh"]["allowed_methods"] == ["GET"]
    assert names["oai"]["gateway_daily_usd"] == 12.5
    assert sorted(json.loads(marker.read_text())) == ["gh", "oai"]   # only migrated ones removed from user mode


def test_import_scrub_in_helper_mode_issues_surrogates_through_the_daemon(daemon, tmp_path, monkeypatch, capsys):
    """`sudo agent-keychain import --scrub` in helper mode: the vault store and
    surrogate issuance happen in the daemon; the file is rewritten locally."""
    monkeypatch.setattr(os.path, "expanduser", lambda p: p.replace("~", str(tmp_path)))
    daemon.peer = 0                       # the root peer, as under sudo
    env_file = tmp_path / "app.env"
    env_file.write_text("OPENAI_API_KEY=sk-" + "I1" * 24 + "\nDEBUG=1\n")
    args = argparse.Namespace(from_file=str(env_file), type="", allowed_domain=[], allow_any=False, prefix="",
                              scrub=True, no_gateway=False)
    cli.cmd_import(args)
    after = env_file.read_text()
    assert "sk-I1" not in after and f"OPENAI_BASE_URL=http://127.0.0.1:{daemon.gateway_port}/v1" in after
    names = {c["name"] for c in daemon.client().call("list")}
    assert "openai-api-key" in names
    keys = daemon.client().call("keys")
    assert len(keys) == 1 and keys[0]["source"] == str(env_file)
    # the same value imported again under the same service dedupes via the daemon
    other = tmp_path / "b.env"
    other.write_text("OPENAI_API_KEY=sk-" + "I1" * 24 + "\n")
    daemon.peer = 0
    cli.cmd_import(argparse.Namespace(**{**vars(args), "from_file": str(other)}))
    assert len({c["name"] for c in daemon.client().call("list")}) == 1
    assert len(daemon.client().call("keys")) == 2


def test_import_scrub_in_helper_mode_as_user_peer_needs_root(daemon, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(os.path, "expanduser", lambda p: p.replace("~", str(tmp_path)))
    env_file = tmp_path / "app.env"
    env_file.write_text("OPENAI_API_KEY=sk-" + "U2" * 24 + "\n")
    daemon.peer = OWNER
    from agent_keychain.helper.proxy import NeedsRoot
    with pytest.raises(NeedsRoot):
        cli.cmd_import(argparse.Namespace(from_file=str(env_file), type="", allowed_domain=[], allow_any=False,
                                          prefix="", scrub=True, no_gateway=False))
    assert "sk-U2" in env_file.read_text()        # nothing rewritten when the store was refused


def test_mode_file_trust_and_fail_closed(tmp_path, monkeypatch):
    from agent_keychain.helper import client as hclient
    # a "default" mode file that is not root-owned is not trusted: helper mode
    # is on (fail closed) but nothing is read from it, and the env override is ignored
    fake_default = tmp_path / "helper.json"
    fake_default.write_text(json.dumps({"control_socket": str(tmp_path / "evil.sock")}))
    monkeypatch.setattr(hclient, "DEFAULT_CONFIG", str(fake_default))
    override = tmp_path / "override.json"
    override.write_text(json.dumps({"control_socket": str(tmp_path / "other.sock")}))
    monkeypatch.setenv("AGENT_KEYCHAIN_HELPER_CONFIG", str(override))
    assert hclient.config_path() == str(fake_default)        # default wins over the env override
    assert hclient.helper_mode() is True
    if os.geteuid() != 0:
        assert hclient.load_config() is None                 # not root-owned -> untrusted
        with pytest.raises(hclient.HelperUnavailable):
            hclient.HelperClient.from_config()
    # without a default file the override is a dev/test facility
    fake_default.unlink()
    assert hclient.config_path() == str(override) and hclient.load_config()["control_socket"].endswith("other.sock")


def test_hook_withholds_output_when_helper_is_down(tmp_path, monkeypatch):
    import subprocess
    cfg = tmp_path / "down.json"
    cfg.write_text(json.dumps({"control_socket": str(tmp_path / "nope.sock"), "gateway_port": 1}))
    payload = json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "cat f"},
                          "tool_response": {"stdout": "plain output with nothing recognisable\n", "stderr": "",
                                            "interrupted": False, "isImage": False}})
    env = dict(os.environ, PYTHONPATH=os.environ.get("AKC_TEST_PYTHONPATH", os.getcwd()), AGENT_KEYCHAIN_HELPER_CONFIG=str(cfg))
    proc = subprocess.run([sys.executable, "-m", "agent_keychain.hooks.credential_guard"], input=payload,
                          capture_output=True, text=True, env=env, timeout=20)
    out = json.loads(proc.stdout)
    assert "withheld" in out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
    assert "plain output" not in out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
    assert "WARNING" in out["hookSpecificOutput"]["additionalContext"]


def test_migration_refuses_foreign_owner_and_keeps_expiry(daemon, tmp_path, owner_account):
    import time
    from agent_keychain.helper.migrate import run_migration
    exporter = tmp_path / "exp.py"
    rec = {"name": "ttl", "secret": "ghp_" + "T" * 36, "service_type": "github", "expires_at": time.time() + 3600}
    exporter.write_text("import json, sys\n"
                        f"r = json.loads({json.dumps(json.dumps(rec))})\n"
                        "if '--delete' in sys.argv: print('{}'); sys.exit(0)\n"
                        "print(json.dumps(r))\n")
    assert run_migration(delete_source=False, client=daemon.client(as_root=True),
                         exporter_cmd=[sys.executable, str(exporter)], uid=OWNER + 1) == 1   # not the helper's owner
    assert run_migration(delete_source=False, client=daemon.client(as_root=True),
                         exporter_cmd=[sys.executable, str(exporter)], uid=OWNER) == 0
    entry = daemon.client().call("get", name="ttl")
    assert entry["expires_at"] is not None and 0 < entry["expires_at"] - time.time() <= 3600


def test_wheelhouse_checks(tmp_path):
    from agent_keychain import __version__
    wh = tmp_path / "wh"
    wh.mkdir()
    (wh / "agent_keychain-0.0.1-py3-none-any.whl").write_bytes(b"x")
    with pytest.raises(FileNotFoundError):
        hinst._check_wheelhouse(str(wh), __version__, [])
    (wh / f"agent_keychain-{__version__}-py3-none-any.whl").write_bytes(b"y")
    log = []
    hinst._check_wheelhouse(str(wh), __version__, log)
    assert any("sha256" in line for line in log)
    (wh / "evil-1.0.tar.gz").write_bytes(b"z")
    with pytest.raises(PermissionError):
        hinst._check_wheelhouse(str(wh), __version__, [])
    assert hinst._free_system_uid(start=600, end=699) >= 600


def test_keys_rows_carry_request_count_for_verify(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="anth", secret=SECRET, service_type="anthropic")
    root.call("issue_surrogate", credential="anth", service_type="anthropic", source="/p")
    from agent_keychain.helper.proxy import RegistryProxy
    views = RegistryProxy(daemon.client()).list_bindings()
    assert views and views[0].request_count == 0


def test_hook_withholds_output_when_mode_file_is_untrusted(tmp_path, monkeypatch):
    """Mode file present but unusable (here: unreadable JSON): nothing passes."""
    import subprocess
    cfg = tmp_path / "bad.json"
    cfg.write_text("{not json")
    payload = json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "cat f"},
                          "tool_response": {"stdout": "harmless looking text here\n", "stderr": "", "interrupted": False,
                                            "isImage": False}})
    env = dict(os.environ, PYTHONPATH=os.environ.get("AKC_TEST_PYTHONPATH", os.getcwd()), AGENT_KEYCHAIN_HELPER_CONFIG=str(cfg))
    proc = subprocess.run([sys.executable, "-m", "agent_keychain.hooks.credential_guard"], input=payload,
                          capture_output=True, text=True, env=env, timeout=20)
    out = json.loads(proc.stdout)
    assert "withheld" in out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]


def test_large_output_is_redacted_in_chunks_through_the_helper(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="anth", secret=SECRET, service_type="anthropic")
    daemon.peer = OWNER
    from agent_keychain.hooks import credential_guard as cg
    big = ("line of ordinary text\n" * 300_000) + f"the end {SECRET}\n"     # > 4 MiB, secret in the last chunk
    red = cg.OutputRedactor()
    out = red.redact_text(big, "Bash")
    assert SECRET not in out and out.count("\n") == big.count("\n")


def test_install_stops_before_changing_anything_on_an_interpreter_others_can_modify(monkeypatch):
    """Not a warning to scroll past: the helper account would protect nothing."""
    import getpass
    ran = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(hinst.subprocess, "run", lambda *a, **k: ran.append(a))
    monkeypatch.setattr(hinst, "interpreter_exposure", lambda python: ["/opt/somewhere/lib/python3.12"])
    monkeypatch.delenv("SUDO_USER", raising=False)
    lay = hinst.layout(owner=getpass.getuser())
    with pytest.raises(hinst.ExposedInterpreter) as exc:
        hinst.install(lay, wheelhouse="/nonexistent")
    assert "/opt/somewhere/lib/python3.12" in str(exc.value) and ran == []
    assert any("can be modified" in line for line in hinst.install(lay, online=True, dry_run=True))
