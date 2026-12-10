"""`import --scrub` end to end: secrets go to the vault, the file is rewritten
with a surrogate and a base URL, no backup is left, duplicates dedupe to one
credential with distinct surrogates, and the sweep reports other copies
without editing histories."""
import argparse
import os

import pytest

from agent_keychain import cli
from agent_keychain.gateway import service as gw_service
from agent_keychain.gateway.registry import Registry
from agent_keychain.vault.keychain_vault import KeychainVault

OPENAI_KEY = "sk-" + "A1b2" * 12          # matches the OpenAI pattern (48 chars after sk-)
GITHUB_KEY = "ghp_" + "G" * 36


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("AGENT_KEYCHAIN_BACKEND", "file")
    monkeypatch.setenv("AGENT_KEYCHAIN_STORE", str(tmp_path / "store.json"))
    monkeypatch.setenv("AGENT_KEYCHAIN_GATEWAY_DB", str(tmp_path / "gateway.db"))
    monkeypatch.setenv("AGENT_KEYCHAIN_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    # never touch launchd/systemd from tests
    monkeypatch.setattr(gw_service, "is_installed", lambda: True)
    monkeypatch.setattr(gw_service, "port", lambda: 7421)
    monkeypatch.setattr(os.path, "expanduser", lambda p: p.replace("~", str(tmp_path)))
    return tmp_path


def _args(path, scrub=True, **kw):
    base = dict(from_file=str(path), type="", allowed_domain=[], allow_any=False, prefix="",
                scrub=scrub, no_gateway=False)
    base.update(kw)
    return argparse.Namespace(**base)


def test_import_scrub_rewrites_with_surrogate_and_base_url(home, capsys):
    proj = home / "proj"
    proj.mkdir()
    env_file = proj / "app.env"
    env_file.write_text(f"OPENAI_API_KEY={OPENAI_KEY}\nGITHUB_TOKEN={GITHUB_KEY}\nDEBUG=1\n")

    cli.cmd_import(_args(env_file))
    out = capsys.readouterr().out
    after = env_file.read_text()

    assert OPENAI_KEY not in after and GITHUB_KEY not in after
    assert "DEBUG=1" in after
    assert "OPENAI_BASE_URL=http://127.0.0.1:7421/v1" in after
    assert "<scrubbed-by-agent-keychain>" in after          # non-gateway secret: marker
    assert sorted(p.name for p in proj.iterdir()) == ["app.env"]   # no .bak

    vault = KeychainVault()
    names = {c.name: c for c in vault.list_credentials()}
    assert names["openai-api-key"].service_type == "openai"
    assert names["github-token"].service_type == "github"
    with vault.retrieve("openai-api-key") as s:
        assert s.value == OPENAI_KEY

    registry = Registry()
    (binding,) = registry.list_bindings()
    surrogate_line = [l for l in after.splitlines() if l.startswith("OPENAI_API_KEY=")][0]
    surrogate = surrogate_line.split("=", 1)[1]
    assert registry.lookup(surrogate).id == binding.id
    assert binding.source == str(env_file) and binding.verified_at is None
    assert "surrogate" in out and "no backup" in out


def test_import_dedupes_same_secret_and_sweeps_other_copies(home, capsys):
    a = home / "a"; a.mkdir()
    b = home / "b"; b.mkdir()
    (a / "app.env").write_text(f"OPENAI_API_KEY={OPENAI_KEY}\n")
    (b / "app.env").write_text(f"OPENAI_API_KEY={OPENAI_KEY}\n")
    history = home / ".zsh_history"
    history.write_text(f"export OPENAI_API_KEY={OPENAI_KEY}\n")

    cli.cmd_import(_args(a / "app.env"))
    out = capsys.readouterr().out

    vault = KeychainVault()
    assert len(vault.list_credentials()) == 1                      # one credential for one value
    registry = Registry()
    bindings = registry.list_bindings()
    assert len(bindings) == 2 and {bb.source for bb in bindings} == {str(a / "app.env"), str(b / "app.env")}
    assert OPENAI_KEY not in (a / "app.env").read_text()
    assert OPENAI_KEY not in (b / "app.env").read_text()           # dotenv copy rewritten (own surrogate)
    assert OPENAI_KEY in history.read_text()                       # history reported, never edited
    assert "REVIEW" in out and ".zsh_history" in out


def test_import_without_scrub_leaves_file_and_says_so(home, capsys):
    env_file = home / "app.env"
    env_file.write_text(f"OPENAI_API_KEY={OPENAI_KEY}\n")
    cli.cmd_import(_args(env_file, scrub=False))
    assert OPENAI_KEY in env_file.read_text()
    assert "Re-run with --scrub" in capsys.readouterr().out


def test_keys_and_revoke_key(home, capsys):
    env_file = home / "app.env"
    env_file.write_text(f"OPENAI_API_KEY={OPENAI_KEY}\n")
    cli.cmd_import(_args(env_file))
    capsys.readouterr()
    cli.cmd_keys(argparse.Namespace(all=False))
    out = capsys.readouterr().out
    assert "unverified" in out and "openai-api-key" in out
    handle = Registry().list_bindings()[0].handle
    cli.cmd_revoke_key(argparse.Namespace(handle=handle))
    assert "Revoked" in capsys.readouterr().out
    assert Registry().list_bindings() == []
    assert KeychainVault().has("openai-api-key")                    # real credential untouched


def test_same_bytes_under_another_service_get_their_own_credential(home):
    """Dedupe must not let an OPENROUTER_API_KEY line reuse an OpenAI-bound entry
    (the binding would send the key to a host the entry may not reach)."""
    env_file = home / "app.env"
    env_file.write_text(f"OPENAI_API_KEY={OPENAI_KEY}\nOPENROUTER_API_KEY={OPENAI_KEY}\n")
    cli.cmd_import(_args(env_file))
    creds = {c.name: c for c in KeychainVault().list_credentials()}
    assert len(creds) == 2
    assert {c.service_type for c in creds.values()} == {"openai", "openrouter"}
    bindings = Registry().list_bindings()
    assert {b.service_type for b in bindings} == {"openai", "openrouter"}
    for b in bindings:
        assert creds[b.credential].service_type == b.service_type


def test_equal_values_in_two_assignments_get_their_own_surrogates(home):
    env_file = home / "app.env"
    env_file.write_text(f"OPENAI_API_KEY={OPENAI_KEY}\nOPENROUTER_API_KEY={OPENAI_KEY}\n")
    cli.cmd_import(_args(env_file))
    lines = dict(l.split("=", 1) for l in env_file.read_text().splitlines() if "=" in l)
    assert lines["OPENAI_API_KEY"] != lines["OPENROUTER_API_KEY"]
    registry = Registry()
    assert registry.lookup(lines["OPENAI_API_KEY"]).service_type == "openai"
    assert registry.lookup(lines["OPENROUTER_API_KEY"]).service_type == "openrouter"
    creds = {c.name: c for c in KeychainVault().list_credentials()}
    assert creds["openrouter-api-key"].allowed_domains == ["openrouter.ai"]


def test_budget_command_overrides_and_resets(home, capsys):
    env_file = home / "app.env"
    env_file.write_text(f"OPENAI_API_KEY={OPENAI_KEY}\n")
    cli.cmd_import(_args(env_file))
    capsys.readouterr()
    cli.cmd_budget(argparse.Namespace(name="openai-api-key", daily_usd=20.0, daily_tokens=None, rpm=None,
                                      rpm_credential=None, max_output=65536, reset=False))
    out = capsys.readouterr().out
    assert "$20.00" in out and "custom" in out and "65,536" in out
    from agent_keychain.gateway.profiles import profile_for, limits_for
    lim = limits_for(profile_for("openai"), KeychainVault().get("openai-api-key"))
    assert lim.daily_usd == 20.0 and lim.max_output_tokens == 65536 and lim.daily_tokens == 250_000
    cli.cmd_budget(argparse.Namespace(name="openai-api-key", daily_usd=None, daily_tokens=None, rpm=None,
                                      rpm_credential=None, max_output=None, reset=True))
    lim = limits_for(profile_for("openai"), KeychainVault().get("openai-api-key"))
    assert lim.daily_usd == 5.0 and lim.max_output_tokens == 32768


def test_budget_zero_is_a_real_limit_and_nan_is_rejected(home):
    import math
    import pytest
    from agent_keychain.gateway.profiles import profile_for, limits_for
    env_file = home / "app.env"
    env_file.write_text(f"OPENAI_API_KEY={OPENAI_KEY}\n")
    cli.cmd_import(_args(env_file))
    vault = KeychainVault()
    vault.set_budget("openai-api-key", daily_tokens=0, rpm=0)
    lim = limits_for(profile_for("openai"), vault.get("openai-api-key"))
    assert lim.daily_tokens == 0 and lim.rpm_per_surrogate == 0          # not swallowed by a default
    assert lim.rpm_per_credential == 60                                    # independent of --rpm
    with pytest.raises(ValueError):
        vault.set_budget("openai-api-key", daily_usd=math.nan)
    with pytest.raises(ValueError):
        vault.set_budget("openai-api-key", daily_usd=-1)
