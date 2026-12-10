"""Tests for KeychainVault credential operations."""
import pytest
from agent_keychain.vault.keychain_vault import KeychainVault
from agent_keychain.vault.secure_string import SecureString

@pytest.fixture
def vault():
    """Create a vault instance and clean up test credentials after each test."""
    v = KeychainVault()
    yield v
    # Cleanup: delete test credentials
    for name in ["test-cred", "test-empty", "test-reload"]:
        v.delete(name)
    
def test_store_and_retrieve(vault):
    """Stored credential should be retrievable as a SecureString."""
    vault.store("test-cred", "secret123", "test", "Test credential")
    result = vault.retrieve("test-cred")
    assert isinstance(result, SecureString)
    assert result.value == "secret123"

def test_list_credentials(vault):
    """Stored credential should appear in the list."""
    vault.store("test-cred", "secret123", "test")
    creds = vault.list_credentials()
    names = [c.name for c in creds]
    assert "test-cred" in names

def test_delete_credential(vault):
    """Deleted credential should no longer be retrievable."""
    vault.store("test-cred", "secret123", "test")
    vault.delete("test-cred")
    assert vault.retrieve("test-cred") is None

def test_retrieve_nonexistent(vault):
    """Retrieving a non-existent credential should return None."""
    assert vault.retrieve("does-not-exist") is None

def test_store_empty_name_raises(vault):
    """Storing with empty name should raise ValueError."""
    with pytest.raises(ValueError):
        vault.store("", "secret123", "test")

def test_store_empty_secret_raises(vault):
    """Storing with empty secret should raise ValueError."""
    with pytest.raises(ValueError):
        vault.store("test-empty", "", "test")


def test_allowed_domains_round_trip(vault):
    """allowed_domains should persist through store and reload."""
    vault.store("test-cred", "secret123", "github", allowed_domains=["github.com"])
    entry = vault.get("test-cred")
    assert entry is not None
    assert entry.allowed_domains == ["github.com"]
    # A fresh vault reading the same keychain metadata sees the domains too.
    reloaded = KeychainVault().get("test-cred")
    assert reloaded.allowed_domains == ["github.com"]


def test_store_without_domains_defaults_empty(vault):
    """Storing without domains yields an empty (deny-by-default) list."""
    vault.store("test-cred", "secret123", "test")
    assert vault.get("test-cred").allowed_domains == []


def test_reload_picks_up_external_changes(vault):
    """A second vault instance (like a long-running server) sees new
    credentials only after reload() — mirroring the CLI/server split."""
    server_view = KeychainVault()  # constructed before the store, like a running server
    vault.store("test-reload", "secret", "github", allowed_domains=["github.com"])
    assert server_view.get("test-reload") is None      # stale cache
    server_view.reload()
    assert server_view.get("test-reload") is not None   # fresh after reload


def test_set_allowed_domains(vault):
    """set_allowed_domains updates an existing credential's domains."""
    vault.store("test-cred", "secret123", "test")
    assert vault.set_allowed_domains("test-cred", ["api.example.com"]) is True
    assert vault.get("test-cred").allowed_domains == ["api.example.com"]
    assert vault.set_allowed_domains("does-not-exist", ["x.com"]) is False

# --- fingerprint cache (read by the per-call hook) ----------------------------

def test_fingerprint_cache_is_atomic_private_and_rebuilt(tmp_path, monkeypatch):
    import json, os, stat
    from agent_keychain.vault.keychain_vault import KeychainVault, load_fingerprint_cache
    monkeypatch.setenv("AGENT_KEYCHAIN_BACKEND", "file")
    monkeypatch.setenv("AGENT_KEYCHAIN_STORE", str(tmp_path / "store.json"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENT_KEYCHAIN_FINGERPRINTS", "fp-relative.json")   # relative override must work
    cache = tmp_path / "fp-relative.json"
    cache.write_text("{}")
    cache.chmod(0o644)
    v = KeychainVault()
    v.store("gh", "ghp_" + "F" * 36, "github", allowed_domains=["github.com"])
    v.store("pw", "two words here!", "imported", allowed_domains=["example.com"])
    assert stat.S_IMODE(cache.stat().st_mode) == 0o600                     # permissions enforced on existing file
    fps = load_fingerprint_cache()
    assert {m for _, _, m in fps} == {"run", "any"} and len(fps) == 2
    assert "ghp_" not in cache.read_text()                                 # digests only
    assert not list(tmp_path.glob(".fingerprints.*.tmp"))                  # temp file replaced, not left behind
    cache.unlink()
    KeychainVault()                                                        # loading metadata rebuilds a missing cache
    assert cache.exists() and len(load_fingerprint_cache()) == 2


def test_stale_fingerprint_cache_is_rebuilt_on_load(tmp_path, monkeypatch):
    import json
    from agent_keychain.vault.keychain_vault import KeychainVault, load_fingerprint_cache
    monkeypatch.setenv("AGENT_KEYCHAIN_BACKEND", "file")
    monkeypatch.setenv("AGENT_KEYCHAIN_STORE", str(tmp_path / "store.json"))
    cache = tmp_path / "fp.json"
    monkeypatch.setenv("AGENT_KEYCHAIN_FINGERPRINTS", str(cache))
    v = KeychainVault()
    v.store("gh", "ghp_" + "S" * 36, "github", allowed_domains=["github.com"])
    assert v.fingerprint_cache_current()
    cache.write_text(json.dumps({"fingerprints": [{"sha256": "0" * 64, "len": 40, "mode": "run"}]}))   # stale
    assert not v.fingerprint_cache_current()
    KeychainVault()   # loading metadata notices the mismatch and rewrites the cache
    assert v.fingerprint_cache_current() and len(load_fingerprint_cache()) == 1
    cache.write_text("not json")
    KeychainVault()
    assert v.fingerprint_cache_current()


def test_malformed_cache_entries_do_not_break_vault_load(tmp_path, monkeypatch):
    import json
    from agent_keychain.vault.keychain_vault import KeychainVault, load_fingerprint_cache
    monkeypatch.setenv("AGENT_KEYCHAIN_BACKEND", "file")
    monkeypatch.setenv("AGENT_KEYCHAIN_STORE", str(tmp_path / "store.json"))
    cache = tmp_path / "fp.json"
    monkeypatch.setenv("AGENT_KEYCHAIN_FINGERPRINTS", str(cache))
    v = KeychainVault()
    v.store("gh", "ghp_" + "V" * 36, "github", allowed_domains=["github.com"])
    cache.write_text(json.dumps({"fingerprints": [None, 3, {"len": 1}]}))
    assert load_fingerprint_cache() == []
    v2 = KeychainVault()          # must not raise; repairs the cache
    assert v2.cache_repaired and v2.fingerprint_cache_current()
