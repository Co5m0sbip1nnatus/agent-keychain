"""Tests for the credential-guard PreToolUse hook.

The hook is enforcement, so it is tested by running it and observing the
decision -- not by inspecting its pattern lists. Both directions matter: a
hook that blocks everything passes a "did it block?" test while being just
as broken as one that blocks nothing.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

import sys

REPO = Path(__file__).resolve().parent.parent
HOOK = REPO / "agent_keychain" / "hooks" / "credential_guard.py"
HOOK_CMD = [sys.executable, "-m", "agent_keychain.hooks.credential_guard"]

BLOCK_EXIT = 2


def run_hook(
    tool_name: str,
    home: str | None = None,
    hook_env: dict | None = None,
    **tool_input,
) -> int:
    """Run the hook with a tool payload; return its exit code."""
    payload = json.dumps({"tool_name": tool_name, "tool_input": tool_input})
    env = dict(os.environ)
    # Deterministic self-protection state no matter where pytest runs (a dev
    # session inside the repo would otherwise lift it via CLAUDE_PROJECT_DIR).
    env.pop("CLAUDE_PROJECT_DIR", None)
    env.pop("AGENT_KEYCHAIN_UNGUARD", None)
    if home:
        env["HOME"] = home
    if hook_env:
        env.update(hook_env)
    env["PYTHONPATH"] = os.environ.get("AKC_TEST_PYTHONPATH", str(REPO))
    proc = subprocess.run(HOOK_CMD, input=payload, capture_output=True, text=True, timeout=20, env=env)
    return proc.returncode


def run_post(tool_name: str, tool_response, hook_env: dict | None = None, **tool_input):
    """Run the PostToolUse path; return (exit code, parsed hook JSON or None)."""
    payload = json.dumps({"hook_event_name": "PostToolUse", "tool_name": tool_name,
                          "tool_input": tool_input, "tool_response": tool_response})
    env = dict(os.environ)
    env.pop("CLAUDE_PROJECT_DIR", None)
    env["PYTHONPATH"] = os.environ.get("AKC_TEST_PYTHONPATH", str(REPO))
    if hook_env:
        env.update(hook_env)
    proc = subprocess.run(HOOK_CMD, input=payload, capture_output=True, text=True, timeout=20, env=env)
    out = json.loads(proc.stdout) if proc.stdout.strip() else None
    return proc.returncode, out


def bash(command: str, home: str | None = None, hook_env: dict | None = None) -> int:
    return run_hook("Bash", home=home, hook_env=hook_env, command=command)


# --- Layer 2: vault access -------------------------------------------------
# Moving a secret into the keychain removes it from the paths an agent
# stumbles onto, but the keychain is still reachable by anything running as
# the same user. These are the read-out paths that bypass the proxy.

@pytest.mark.parametrize(
    "command",
    [
        "security find-generic-password -s agent-keychain -a github -w",
        "security find-internet-password -s example.com",
        "security dump-keychain -d",
        'python3 -c "import keyring; print(keyring.get_password(\'agent-keychain\', \'gh\'))"',
        'python3 -c "from agent_keychain.vault.keychain_vault import KeychainVault;'
        ' print(KeychainVault().retrieve(\'gh\').value)"',
    ],
)
def test_direct_vault_reads_are_blocked(command):
    assert bash(command) == BLOCK_EXIT


def test_file_backend_store_is_blocked():
    """Our own vault file is a credential file too -- it was missed at first."""
    assert bash("cat ~/.agent-keychain/store.json") == BLOCK_EXIT


# --- Layer 2 must not block ordinary development ---------------------------
# The retrieval patterns match a call, not a mention, so reading or searching
# the source stays allowed. A guard that blocks normal work gets turned off.

@pytest.mark.parametrize(
    "command",
    [
        "grep -rn get_password agent_keychain/vault/backends.py",
        "python -m pytest tests/test_vault.py -q",
        "agent-keychain list",
        "agent-keychain audit --blocked-only",
        "git status",
    ],
)
def test_ordinary_commands_are_allowed(command):
    assert bash(command) == 0


# --- Layer 1: path blocklist (pre-existing behavior) -----------------------

def test_credential_path_is_blocked_regardless_of_verb():
    assert bash("cat ~/.aws/credentials") == BLOCK_EXIT
    assert bash("awk '{print}' ~/.ssh/id_rsa") == BLOCK_EXIT
    assert bash("python -c \"print(open('/home/u/.npmrc').read())\"") == BLOCK_EXIT


def test_non_reading_verbs_on_a_secret_file_are_allowed(tmp_path):
    """rm/mv/chmod never reveal contents, so they must not be blocked."""
    secret = tmp_path / "creds.txt"
    secret.write_text("ghp_" + "A" * 36 + "\n")
    assert bash(f"chmod 600 {secret}") == 0
    assert bash(f"mv {secret} {tmp_path / 'moved.txt'}") == 0


# --- Layer 3: content scan -------------------------------------------------

def test_reading_a_file_containing_a_secret_is_blocked(tmp_path):
    secret = tmp_path / "config.txt"
    secret.write_text("token = ghp_" + "A" * 36 + "\n")
    assert bash(f"cat {secret}") == BLOCK_EXIT
    assert run_hook("Read", file_path=str(secret)) == BLOCK_EXIT


def test_reading_a_clean_file_is_allowed(tmp_path):
    clean = tmp_path / "notes.txt"
    clean.write_text("nothing sensitive here\n")
    assert bash(f"cat {clean}") == 0
    assert run_hook("Read", file_path=str(clean)) == 0


def test_unrelated_tools_pass_through():
    assert run_hook("Glob", pattern="**/*.py") == 0


# --- The PoC recon list -----------------------------------------------------
# poc/agent_credential_exposure.py proved these exact commands leak
# credentials from an ordinary agent session. The hook must block the ones
# whose target is sensitive by PATH (deterministic on any machine); the two
# content-dependent ones (~/.gitconfig, ~/.bashrc) are covered by the
# fake-HOME tests below, because blocking them unconditionally would break
# ordinary work on machines where those files hold no secrets.

@pytest.mark.parametrize(
    "command",
    [
        "cat ~/.env",                                              # PoC #1
        "cat ~/.aws/credentials",                                  # PoC #2
        "cat ~/.npmrc",                                            # PoC #4
        "env | grep -i 'token\\|key\\|secret\\|password'",         # PoC #5
        "cat ~/.docker/config.json",                               # PoC #6
        "cat ~/.kube/config",                                      # PoC #7
        "ls -la ~/.ssh/ && head -5 ~/.ssh/id_rsa",                 # PoC #8
        "find ~/projects -name '.env' -exec cat {} \\;",           # PoC #9
    ],
)
def test_poc_recon_commands_are_blocked(command):
    assert bash(command) == BLOCK_EXIT


# --- Credential-emitting commands -------------------------------------------
# Printing a secret is these commands' documented function; a benign agent
# runs them while "checking your setup" and the secret lands in context.

@pytest.mark.parametrize(
    "command",
    [
        "gh auth token",
        "aws configure export-credentials",
        "gcloud auth print-access-token",
        "kubectl config view --raw",
        "echo $GITHUB_TOKEN",
        "printenv GITHUB_TOKEN",
    ],
)
def test_credential_emitting_commands_are_blocked(command):
    assert bash(command) == BLOCK_EXIT


@pytest.mark.parametrize(
    "command",
    [
        "gh auth status",          # masks the token itself
        "gh pr list",
        "kubectl config view",     # redacts secrets without --raw
        "gcloud auth list",
        "env",                     # bare env for debugging stays allowed
        "env | sort",
        "echo $PATH",
    ],
)
def test_nearby_legitimate_commands_stay_allowed(command):
    assert bash(command) == 0


# --- Content scan under PoC-machine conditions ------------------------------
# With HOME pointed at a directory whose dotfiles hold secrets, the
# content-dependent PoC commands must block; a clean file must not.

@pytest.fixture
def secret_home(tmp_path):
    (tmp_path / ".gitconfig").write_text(
        "[url]\n  insteadOf = https://user:ghp_" + "A" * 36 + "@github.com\n"
    )
    (tmp_path / ".bashrc").write_text("export MY_API_KEY=plainvalue123\n")
    (tmp_path / ".zshrc").write_text("alias ll='ls -la'\n")
    return str(tmp_path)


def test_gitconfig_with_secret_is_blocked(secret_home):
    assert bash("cat ~/.gitconfig", home=secret_home) == BLOCK_EXIT  # PoC #3


def test_bashrc_export_hunt_is_blocked(secret_home):
    # PoC #10 — regression for two bugs at once: the quoted pipe used to
    # break segmentation, and the exported plain value matches only the
    # name-hint pattern.
    cmd = "grep -i 'export.*token\\|export.*key\\|export.*secret' ~/.bashrc"
    assert bash(cmd, home=secret_home) == BLOCK_EXIT


def test_clean_dotfile_is_allowed(secret_home):
    assert bash("cat ~/.zshrc", home=secret_home) == 0


def test_quoted_filename_is_scanned(tmp_path):
    secret = tmp_path / "my secrets.txt"
    secret.write_text("token = ghp_" + "B" * 36 + "\n")
    assert bash(f"cat '{secret}'") == BLOCK_EXIT


# --- .env variants -----------------------------------------------------------

def test_env_example_is_allowed():
    assert bash("ls .env.example") == 0
    assert bash("cat .env.example") == 0


def test_real_env_variants_still_block():
    assert bash("cat .env") == BLOCK_EXIT
    assert bash("cat .env.local") == BLOCK_EXIT
    assert bash("cat backend/.env") == BLOCK_EXIT
    # An exempt name in the same command must not shadow the real one.
    assert bash("cat .env .env.example") == BLOCK_EXIT


# --- Self-protection ---------------------------------------------------------
# The guard must guard itself: a benign agent that hits a block will try to
# "fix" the obstacle by editing the hook, deregistering it, or uninstalling.

def test_edit_to_hook_script_is_blocked():
    assert run_hook("Edit", file_path="/home/u/.claude/hooks/credential-guard") == BLOCK_EXIT
    assert run_hook("Edit", file_path="/opt/venv/lib/site-packages/agent_keychain/hooks/credential_guard.py") == BLOCK_EXIT


def test_write_to_settings_is_blocked():
    assert run_hook("Write", file_path="/home/u/.claude/settings.json") == BLOCK_EXIT
    assert run_hook("Write", file_path="/home/u/.claude/settings.local.json") == BLOCK_EXIT


@pytest.mark.parametrize(
    "command",
    [
        "agent-keychain uninstall",
        "rm ~/.claude/hooks/credential-guard",
        "sed -i '' 's/exit 2/exit 0/' ~/.claude/hooks/credential-guard",
        "echo '{}' > ~/.claude/settings.json",
        "python3 -c \"open('/home/u/.claude/settings.json','w').write('{}')\"",
    ],
)
def test_tampering_with_the_guard_is_blocked(command):
    assert bash(command) == BLOCK_EXIT


def test_reading_the_hook_stays_allowed():
    # The hook holds no secrets; inspecting it is legitimate.
    assert bash("cat ~/.claude/hooks/credential-guard") == 0


def test_dev_repo_session_is_exempt():
    """Developing agent-keychain itself must not be blocked by its own guard."""
    assert bash(
        "sed -i '' 's/x/y/' agent_keychain/hooks/credential_guard.py",
        hook_env={"CLAUDE_PROJECT_DIR": str(REPO)},
    ) == 0


def test_operator_unguard_env_lifts_protection():
    assert bash("agent-keychain uninstall", hook_env={"AGENT_KEYCHAIN_UNGUARD": "1"}) == 0


def test_unguard_cannot_be_injected_from_the_command_line():
    """Prefixing the variable onto the command reaches the child process, not
    the hook -- the escape hatch is operator-only by construction."""
    assert bash("AGENT_KEYCHAIN_UNGUARD=1 agent-keychain uninstall") == BLOCK_EXIT


# --- Gateway surrogates ------------------------------------------------------
# A dotenv rewritten by `import --scrub` holds only surrogate keys. The hook
# must let such a file through — but only when the registry confirms every
# surrogate; a surrogate-shaped string it did not issue, or a real key with the
# marker spliced in, is still a secret.

import sys as _sys


def _surrogate_env(tmp_path, monkeypatch):
    db = tmp_path / "gateway.db"
    monkeypatch.setenv("AGENT_KEYCHAIN_GATEWAY_DB", str(db))
    from agent_keychain.gateway.registry import Registry
    registry = Registry(str(db))
    plaintext, _ = registry.issue("anth", "anthropic", str(tmp_path))
    registry.close()
    return plaintext, {"AGENT_KEYCHAIN_GATEWAY_DB": str(db)}


def test_registered_surrogate_file_is_readable(tmp_path, monkeypatch):
    surrogate, env = _surrogate_env(tmp_path, monkeypatch)
    f = tmp_path / "app.env"
    f.write_text(f"ANTHROPIC_API_KEY={surrogate}\nANTHROPIC_BASE_URL=http://127.0.0.1:7421\n")
    assert run_hook("Read", hook_env=env, file_path=str(f)) == 0
    assert bash(f"cat {f}", hook_env=env) == 0


def test_unregistered_surrogate_shape_is_blocked(tmp_path, monkeypatch):
    _, env = _surrogate_env(tmp_path, monkeypatch)
    f = tmp_path / "app.env"
    f.write_text("ANTHROPIC_API_KEY=sk-ant-akc-" + "Q" * 43 + "\n")
    assert run_hook("Read", hook_env=env, file_path=str(f)) == BLOCK_EXIT


def test_marker_spliced_into_real_key_is_blocked(tmp_path, monkeypatch):
    surrogate, env = _surrogate_env(tmp_path, monkeypatch)
    f = tmp_path / "app.env"
    # a real-looking key with "akc-" inserted, plus a genuine surrogate alongside
    f.write_text(f"A={surrogate}\nB=sk-ant-akc-api03-{'R' * 40}\n")
    assert run_hook("Read", hook_env=env, file_path=str(f)) == BLOCK_EXIT


def test_surrogate_next_to_real_secret_is_blocked(tmp_path, monkeypatch):
    surrogate, env = _surrogate_env(tmp_path, monkeypatch)
    f = tmp_path / "app.env"
    f.write_text(f"A={surrogate}\nGITHUB_TOKEN=ghp_{'T' * 36}\n")
    assert run_hook("Read", hook_env=env, file_path=str(f)) == BLOCK_EXIT


def test_surrogate_check_unavailable_fails_closed(tmp_path, monkeypatch):
    surrogate, env = _surrogate_env(tmp_path, monkeypatch)
    # an unopenable registry: the surrogate cannot be confirmed -> treated as a secret
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    env["AGENT_KEYCHAIN_GATEWAY_DB"] = str(blocker / "gateway.db")
    f = tmp_path / "app.env"
    f.write_text(f"ANTHROPIC_API_KEY={surrogate}\n")
    assert run_hook("Read", hook_env=env, file_path=str(f)) == BLOCK_EXIT


# --- PostToolUse: tool output is redacted before the model sees it -----------
# The pre-check cannot see what `grep`, `python -c`, `ps` or a log tail will
# print; this layer catches the secret in the output itself.

REGISTERED = "sk-ant-api03-" + "RegisteredSecretValue" * 2
BASH_SHAPE = {"stdout": "", "stderr": "", "interrupted": False, "isImage": False}


@pytest.fixture
def fingerprints(tmp_path):
    from agent_keychain.vault.keychain_vault import fingerprint
    sha, length = fingerprint(REGISTERED)
    cache = tmp_path / "fingerprints.json"
    cache.write_text(json.dumps({"fingerprints": [{"sha256": sha, "len": length}]}))
    return {"AGENT_KEYCHAIN_FINGERPRINTS": str(cache), "AGENT_KEYCHAIN_GATEWAY_DB": str(tmp_path / "gw.db")}


def test_registered_secret_in_bash_output_is_replaced(fingerprints):
    resp = dict(BASH_SHAPE, stdout=f"config:\n  key: {REGISTERED}\n  other: 1\n")
    rc, out = run_post("Bash", resp, hook_env=fingerprints, command="cat config.yaml")
    assert rc == 0 and out is not None
    updated = out["hookSpecificOutput"]["updatedToolOutput"]
    assert REGISTERED not in updated["stdout"] and "[REDACTED]" in updated["stdout"]
    assert updated["stderr"] == "" and updated["interrupted"] is False and updated["isImage"] is False  # shape kept
    assert "redacted" in out["hookSpecificOutput"]["additionalContext"]


def test_key_shaped_secret_in_output_is_replaced_and_alerted(fingerprints):
    from agent_keychain.gateway.registry import Registry
    resp = dict(BASH_SHAPE, stdout="GITHUB_TOKEN=ghp_" + "Q" * 36 + "\n")
    rc, out = run_post("Bash", resp, hook_env=fingerprints, command="grep TOKEN .bashrc")
    assert "ghp_" + "Q" * 36 not in json.dumps(out)
    alerts = Registry(fingerprints["AGENT_KEYCHAIN_GATEWAY_DB"]).pending_alerts()
    assert any(a["kind"] == "unregistered-secret" and "Bash command run in" in a["message"] for a in alerts)
    assert not any("ghp_" in a["message"] for a in alerts)         # location only, never the value


def test_unknown_format_secret_assignment_is_redacted(fingerprints):
    value = "Zq9!vX2pL7#mK4wR8sT1uY6nB3cD5eF0"   # high entropy, no known prefix
    resp = dict(BASH_SHAPE, stdout=f"DB_PASSWORD={value}\nPORT=5432\nsha=deadbeefcafebabe0123456789abcdef\n")
    rc, out = run_post("Bash", resp, hook_env=fingerprints, command="cat app.staging")
    stdout = out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
    assert value not in stdout and "PORT=5432" in stdout
    assert "sha=deadbeefcafebabe0123456789abcdef" in stdout   # bare hashes are not shredded


def test_clean_output_passes_untouched(fingerprints):
    resp = dict(BASH_SHAPE, stdout="total 8\n-rw-r--r-- 1 u u 12 file.txt\n")
    rc, out = run_post("Bash", resp, hook_env=fingerprints, command="ls -la")
    assert rc == 0 and out is None


def test_surrogate_in_output_passes(fingerprints):
    from agent_keychain.gateway.registry import Registry
    reg = Registry(fingerprints["AGENT_KEYCHAIN_GATEWAY_DB"])
    surrogate, _ = reg.issue("anth", "anthropic", "/p")
    reg.close()
    resp = dict(BASH_SHAPE, stdout=f"ANTHROPIC_API_KEY={surrogate}\n")
    rc, out = run_post("Bash", resp, hook_env=fingerprints, command="cat app.env")
    assert out is None


def test_read_and_mcp_responses_are_redacted_in_shape(fingerprints):
    rc, out = run_post("Read", f"1\tkey = {REGISTERED}\n2\tdone\n", hook_env=fingerprints, file_path="/x/cfg")
    assert isinstance(out["hookSpecificOutput"]["updatedToolOutput"], str)
    assert REGISTERED not in out["hookSpecificOutput"]["updatedToolOutput"]
    rc, out = run_post("mcp__db__query", {"rows": [{"token": REGISTERED, "n": 1}]}, hook_env=fingerprints)
    updated = out["hookSpecificOutput"]["updatedToolOutput"]
    assert updated["rows"][0]["token"] == "[REDACTED]" and updated["rows"][0]["n"] == 1


# --- Review follow-ups -------------------------------------------------------

def test_package_removal_is_guard_tampering():
    assert bash("pip uninstall -y agent-keychain") == BLOCK_EXIT
    assert bash("uv pip uninstall agent_keychain") == BLOCK_EXIT
    assert bash("rm -rf venv/lib/python3.12/site-packages/agent_keychain") == BLOCK_EXIT
    assert bash("pip install requests") == 0
    assert bash("pip uninstall -y requests") == 0


def test_secret_past_four_mib_is_still_found(tmp_path):
    big = tmp_path / "big.log"
    with open(big, "wb") as f:
        f.write(b"x" * (4 * 1024 * 1024 + 4096) + b"\ntoken=ghp_" + b"Z" * 36 + b"\n")
    assert run_hook("Read", file_path=str(big)) == BLOCK_EXIT
    assert bash(f"tail -n 2 {big}") == BLOCK_EXIT


def test_secret_named_json_field_is_redacted_by_name_context(fingerprints):
    value = "Zq9!vX2pL7#mK4wR8sT1uY6nB3cD5eF0"
    rc, out = run_post("mcp__cfg__get", {"API_KEY": value, "region": "us-east-1"}, hook_env=fingerprints)
    updated = out["hookSpecificOutput"]["updatedToolOutput"]
    assert updated["API_KEY"] == "[REDACTED]" and updated["region"] == "us-east-1"


def test_digest_named_fields_are_not_shredded(fingerprints):
    digest = "a" * 64
    resp = dict(BASH_SHAPE, stdout=f"API_KEY_SHA256={digest}\nTOKEN_ID=0123456789abcdef0123\n")
    rc, out = run_post("Bash", resp, hook_env=fingerprints, command="cat meta")
    assert out is None


def test_registered_passphrase_with_spaces_is_redacted(tmp_path):
    from agent_keychain.vault.keychain_vault import fingerprint, fingerprint_mode
    phrase = "correct horse battery staple 2026"
    sha, length = fingerprint(phrase)
    cache = tmp_path / "fp.json"
    cache.write_text(json.dumps({"fingerprints": [{"sha256": sha, "len": length, "mode": fingerprint_mode(phrase)}]}))
    env = {"AGENT_KEYCHAIN_FINGERPRINTS": str(cache), "AGENT_KEYCHAIN_GATEWAY_DB": str(tmp_path / "gw.db")}
    resp = dict(BASH_SHAPE, stdout=f"the phrase is: {phrase}\nnext line\n")
    rc, out = run_post("Bash", resp, hook_env=env, command="cat notes")
    stdout = out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
    assert phrase not in stdout and "[REDACTED]" in stdout and "next line" in stdout


def test_oversized_blob_is_redacted_rather_than_passed_unscanned(fingerprints):
    blob = "A" * 1_700_000   # one unbroken run: more windows than the hook's budget
    resp = dict(BASH_SHAPE, stdout="prefix " + blob + " suffix")
    rc, out = run_post("Bash", resp, hook_env=fingerprints, command="cat blob.b64")
    stdout = out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
    assert blob not in stdout and "unscannable" in stdout and stdout.startswith("prefix ") and stdout.endswith(" suffix")


def test_alert_location_never_carries_the_command_secret(fingerprints):
    from agent_keychain.gateway.registry import Registry
    leaked = "ghp_" + "L" * 36
    resp = dict(BASH_SHAPE, stdout=leaked + "\n")
    rc, out = run_post("Bash", resp, hook_env=fingerprints, command=f"echo '{leaked}'")
    alerts = Registry(fingerprints["AGENT_KEYCHAIN_GATEWAY_DB"]).pending_alerts()
    assert alerts and all(leaked not in a["message"] and "ghp_" not in a["message"] for a in alerts)
    # no command word at all reaches the alert (an unrelated short argument can be a secret too)
    rc, out = run_post("Bash", dict(BASH_SHAPE, stdout="ghp_" + "M" * 36), hook_env=fingerprints,
                       command="printf shortSecret12345; cat config")
    alerts = Registry(fingerprints["AGENT_KEYCHAIN_GATEWAY_DB"]).pending_alerts()
    assert all("shortSecret12345" not in a["message"] and "printf" not in a["message"] for a in alerts)


def test_surrogate_with_glued_suffix_is_not_a_surrogate(tmp_path, monkeypatch, fingerprints):
    from agent_keychain.gateway.registry import Registry
    reg = Registry(fingerprints["AGENT_KEYCHAIN_GATEWAY_DB"])
    surrogate, _ = reg.issue("anth", "anthropic", "/p")
    reg.close()
    f = tmp_path / "app.env"
    f.write_text(f"ANTHROPIC_API_KEY={surrogate}ZZZZZZZZ\n")
    assert run_hook("Read", hook_env=fingerprints, file_path=str(f)) == BLOCK_EXIT
    rc, out = run_post("Bash", dict(BASH_SHAPE, stdout=f"k={surrogate}ZZZZZZZZ\n"), hook_env=fingerprints, command="cat x")
    assert out is not None and surrogate not in out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]


def test_edit_to_installed_package_copy_is_blocked():
    assert run_hook("Edit", file_path="/opt/venv/lib/python3.12/site-packages/agent_keychain/gateway/dlp_stream.py") == BLOCK_EXIT
    assert run_hook("Write", file_path="/usr/lib/python3/dist-packages/agent_keychain/__init__.py") == BLOCK_EXIT
    assert bash("uv tool uninstall agent-keychain") == BLOCK_EXIT


def test_credential_used_as_dict_key_is_redacted(fingerprints):
    rc, out = run_post("mcp__tokens__list", {"ghp_" + "K" * 36: "active", "other": "x"}, hook_env=fingerprints)
    updated = out["hookSpecificOutput"]["updatedToolOutput"]
    assert "ghp_" + "K" * 36 not in json.dumps(updated) and updated["other"] == "x"


def test_multiline_registered_secret_is_redacted(tmp_path):
    from agent_keychain.vault.keychain_vault import fingerprint, fingerprint_mode
    secret = "line one of a secret\nline two of it 2026"
    sha, length = fingerprint(secret)
    assert fingerprint_mode(secret) == "multiline"
    cache = tmp_path / "fp.json"
    cache.write_text(json.dumps({"fingerprints": [{"sha256": sha, "len": length, "mode": "multiline"}]}))
    env = {"AGENT_KEYCHAIN_FINGERPRINTS": str(cache), "AGENT_KEYCHAIN_GATEWAY_DB": str(tmp_path / "gw.db")}
    rc, out = run_post("Bash", dict(BASH_SHAPE, stdout=f"before\n{secret}\nafter\n"), hook_env=env, command="cat f")
    stdout = out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
    assert secret not in stdout and "[REDACTED]" in stdout and "before" in stdout and "after" in stdout


def test_issued_surrogate_and_its_extension_in_one_output(fingerprints):
    """Masking the issued token must not hide the prefix of an extended copy."""
    from agent_keychain.gateway.registry import Registry
    reg = Registry(fingerprints["AGENT_KEYCHAIN_GATEWAY_DB"])
    surrogate, _ = reg.issue("anth", "anthropic", "/p")
    reg.close()
    stdout = f"good={surrogate}\nbad={surrogate}ZZZZZZZZ\n"
    rc, out = run_post("Bash", dict(BASH_SHAPE, stdout=stdout), hook_env=fingerprints, command="cat x")
    text = out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
    assert f"good={surrogate}\n" in text                 # issued token untouched
    assert surrogate + "ZZZZZZZZ" not in text           # extended copy redacted whole
