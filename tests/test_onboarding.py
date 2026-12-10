"""Tests for file-based secret import and scrubbing."""
from agent_keychain.guard.credential_guard import find_secrets
from agent_keychain.onboarding import parse_secret_lines, scrub_file


def test_find_secrets_returns_values():
    token = "ghp_" + "A" * 36
    results = find_secrets(f"x = {token}")
    assert any(val == token and "GitHub" in typ for typ, val in results)


def test_parse_secret_lines_dotenv():
    content = "\n".join([
        "# comment",
        "PORT=8080",                       # not a secret
        "GITHUB_TOKEN=ghp_" + "A" * 36,    # secret by pattern + name
        "API_PASSWORD=hunter2hunter2",     # secret by name
        'QUOTED="ghp_' + "B" * 36 + '"',   # quoted secret
    ])
    found = parse_secret_lines(content)
    keys = {f["key"] for f in found}
    assert "GITHUB_TOKEN" in keys
    assert "API_PASSWORD" in keys
    assert "QUOTED" in keys
    assert "PORT" not in keys
    # service inferred from key name
    gh = next(f for f in found if f["key"] == "GITHUB_TOKEN")
    assert gh["service"] == "github"
    # quotes stripped
    q = next(f for f in found if f["key"] == "QUOTED")
    assert q["value"] == "ghp_" + "B" * 36


def test_scrub_file_replaces_values_without_backup(tmp_path):
    secret = "ghp_" + "C" * 36
    f = tmp_path / "app.env"
    f.write_text(f"TOKEN={secret}\nPORT=80\n")
    f.chmod(0o600)
    scrub_file(str(f), [secret])
    after = f.read_text()
    assert secret not in after
    assert "PORT=80" in after            # non-secret content untouched
    assert "<scrubbed-by-agent-keychain>" in after
    # no plaintext copy is left behind, and the file keeps its permissions
    assert sorted(p.name for p in tmp_path.iterdir()) == ["app.env"]
    assert (f.stat().st_mode & 0o777) == 0o600


def test_rewrite_file_surrogate_and_base_url(tmp_path):
    from agent_keychain.onboarding import rewrite_file
    secret = "sk-" + "D" * 48
    f = tmp_path / "app.env"
    f.write_text(f'# keys\nexport OPENAI_API_KEY="{secret}"\nOTHER=1\n')
    added = rewrite_file(str(f), {secret: "sk-akc-" + "x" * 43},
                         {"OPENAI_BASE_URL": "http://127.0.0.1:7421/v1"})
    after = f.read_text().split("\n")
    assert added == ["OPENAI_BASE_URL"]
    assert after[0] == "# keys"
    assert after[1] == 'export OPENAI_API_KEY="sk-akc-' + "x" * 43 + '"'   # quoting preserved
    assert after[2] == "OPENAI_BASE_URL=http://127.0.0.1:7421/v1"          # inserted next to its key
    assert after[3] == "OTHER=1"
    assert secret not in f.read_text()


def test_rewrite_file_replaces_existing_base_url(tmp_path):
    """An old proxy/provider base URL would send the surrogate to the wrong place."""
    from agent_keychain.onboarding import rewrite_file
    f = tmp_path / "app.env"
    f.write_text('export OPENAI_BASE_URL="http://proxy.local"\nOPENAI_API_KEY=abc\n')
    added = rewrite_file(str(f), {"abc": "sk-akc-" + "y" * 43}, {"OPENAI_BASE_URL": "http://127.0.0.1:7421/v1"})
    text = f.read_text()
    assert added == ["OPENAI_BASE_URL"] and text.count("OPENAI_BASE_URL") == 1
    assert text.splitlines()[0] == "export OPENAI_BASE_URL=http://127.0.0.1:7421/v1"


def test_rewrite_file_follows_symlink_to_target(tmp_path):
    from agent_keychain.onboarding import rewrite_file
    target = tmp_path / "real.env"
    target.write_text("TOKEN=abc\n")
    link = tmp_path / "link.env"
    link.symlink_to(target)
    rewrite_file(str(link), {"abc": "<x>"})
    assert link.is_symlink() and target.read_text() == "TOKEN=<x>\n"
