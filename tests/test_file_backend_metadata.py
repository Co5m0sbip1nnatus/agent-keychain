"""The file backend keeps metadata beside the secrets so a metadata-only reader
(the gateway daemon) never parses a real key; legacy stores migrate on access."""
import json

from agent_keychain.vault.backends import FileBackend, METADATA_KEY


def test_metadata_lives_in_sidecar(tmp_path):
    store = tmp_path / "store.json"
    b = FileBackend(str(store))
    b.set("gh", "ghp_" + "S" * 36)
    b.set(METADATA_KEY, json.dumps({"gh": {"service_type": "github"}}))
    secrets = json.loads(store.read_text())
    assert METADATA_KEY not in secrets and "gh" in secrets
    assert "service_type" in (tmp_path / "store.json.meta").read_text()
    assert "ghp_" not in (tmp_path / "store.json.meta").read_text()
    assert json.loads(b.get(METADATA_KEY))["gh"]["service_type"] == "github"


def test_legacy_inline_metadata_is_migrated(tmp_path):
    store = tmp_path / "store.json"
    store.write_text(json.dumps({"gh": "ghp_" + "L" * 36, METADATA_KEY: json.dumps({"gh": {"service_type": "github"}})}))
    b = FileBackend(str(store))
    assert json.loads(b.get(METADATA_KEY))["gh"]["service_type"] == "github"
    assert METADATA_KEY not in json.loads(store.read_text())
    assert b.get("gh") == "ghp_" + "L" * 36


def test_metadata_only_reader_never_parses_legacy_store(tmp_path, monkeypatch):
    store = tmp_path / "store.json"
    store.write_text(json.dumps({"gh": "ghp_" + "M" * 36, METADATA_KEY: json.dumps({"gh": {}})}))
    monkeypatch.setenv("AGENT_KEYCHAIN_METADATA_ONLY", "1")
    b = FileBackend(str(store))
    assert b.get(METADATA_KEY) is None                       # refuses rather than parsing secrets
    assert METADATA_KEY in json.loads(store.read_text())     # untouched
    monkeypatch.delenv("AGENT_KEYCHAIN_METADATA_ONLY")
    assert b.get(METADATA_KEY) is not None                   # CLI path migrates
    monkeypatch.setenv("AGENT_KEYCHAIN_METADATA_ONLY", "1")
    assert b.get(METADATA_KEY) is not None                   # sidecar now exists


def test_corrupt_store_is_an_error_not_an_empty_vault(tmp_path):
    import pytest
    from agent_keychain.vault.backends import BackendError
    store = tmp_path / "store.json"
    store.write_text("{not json")
    b = FileBackend(str(store))
    with pytest.raises(BackendError):
        b.get("gh")
    with pytest.raises(BackendError):
        b.set("gh", "x")           # must not overwrite the damaged file with {}
    assert store.read_text() == "{not json"


def test_store_writes_are_atomic(tmp_path):
    store = tmp_path / "store.json"
    b = FileBackend(str(store))
    b.set("a", "1")
    b.set("b", "2")
    assert sorted(p.name for p in tmp_path.iterdir() if not p.name.endswith(".lock")) == ["store.json"]   # no temp files left
    assert json.loads(store.read_text()) == {"a": "1", "b": "2"}


def test_empty_existing_store_is_corrupt(tmp_path):
    import pytest
    from agent_keychain.vault.backends import BackendError
    store = tmp_path / "store.json"
    store.write_text("   \n")
    with pytest.raises(BackendError):
        FileBackend(str(store)).get("x")


def test_concurrent_writers_do_not_lose_updates(tmp_path):
    import threading
    store = tmp_path / "store.json"
    b = FileBackend(str(store))

    def writer(i):
        FileBackend(str(store)).set(f"k{i}", str(i))

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    data = json.loads(store.read_text())
    assert len(data) == 40 and all(data[f"k{i}"] == str(i) for i in range(40))
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
