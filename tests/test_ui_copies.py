"""A stored key that is still in one of the user's files is not protected.
The app finds such copies by fingerprint and takes them out: only the value,
only on a line it can rewrite without guessing, only if the file is exactly
what was looked at, and without ever writing the key anywhere."""
import os
import stat
import subprocess

import pytest

from agent_keychain.ui import copies
from agent_keychain.vault.keychain_vault import KeychainVault
from tests.test_ui_server import env, AUTH, TOKEN  # noqa: F401

VALUE = "tok_" + "A1b2C3d4" * 5                      # not shaped like any real provider's key
OTHER = "tok_" + "Z9y8X7w6" * 5


def _home(tmp_path):
    home = tmp_path / "home"
    (home / "projects" / "site").mkdir(parents=True)
    return home


def _match(value):
    return {VALUE: "service-key"}.get(value)


def test_finds_copies_of_stored_keys_and_nothing_else(tmp_path):
    home = _home(tmp_path)
    (home / ".zshrc").write_text(f"export PATH=/usr/bin\nexport SERVICE_TOKEN={VALUE}\n")
    (home / "projects" / "site" / ".env").write_text(f'# keys\nSERVICE_TOKEN="{VALUE}"\nUNRELATED={OTHER}\n')
    (home / "projects" / "site" / "notes.txt").write_text(f"token is {VALUE}\n")        # not a file that is checked
    found = copies.find(_match, str(home))
    assert found["checked"] == 2 and found["complete"] is True
    got = sorted((c.source, c.line, c.variable, c.name, c.fixable) for c in found["copies"])
    assert got == [("~/.zshrc", 2, "SERVICE_TOKEN", "service-key", True),
                   ("~/projects/site/.env", 2, "SERVICE_TOKEN", "service-key", True)]
    for c in found["copies"]:
        assert VALUE not in repr(c) and VALUE not in str(c.public())                    # the value stays inside


def test_removal_replaces_only_the_value_and_keeps_the_rest(tmp_path):
    home = _home(tmp_path)
    path = home / "projects" / "site" / ".env"
    path.write_text(f'# keys\nA=1\nexport SERVICE_TOKEN="{VALUE}"  \nUNRELATED={OTHER}\nLAST=x')
    os.chmod(path, 0o640)
    copy = copies.find(_match, str(home))["copies"][0]
    import hashlib
    assert copies.remove(copy) == hashlib.sha256(path.read_bytes()).hexdigest()        # the new contents' digest
    assert path.read_text() == f'# keys\nA=1\nexport SERVICE_TOKEN="{copies.MARKER}"  \nUNRELATED={OTHER}\nLAST=x'
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert path.stat().st_ino == copy.file_id[1]                                        # the same file, rewritten in place
    assert sorted(p.name for p in path.parent.iterdir()) == [".env"]                    # no backup, no temp file
    assert copies.find(_match, str(home))["copies"] == []
    # the marker is harmless in a shell file, unlike the older "<...>" one
    done = subprocess.run(["sh", "-c", f"X={copies.MARKER}; echo $X"], capture_output=True, text=True)
    assert done.stdout.strip() == copies.MARKER and done.returncode == 0


def test_windows_line_endings_survive(tmp_path):
    home = _home(tmp_path)
    path = home / "projects" / "site" / ".env"
    path.write_bytes(f"A=1\r\nSERVICE_TOKEN={VALUE}\r\nB=2\r\n".encode())
    copies.remove(copies.find(_match, str(home))["copies"][0])
    assert path.read_bytes() == f"A=1\r\nSERVICE_TOKEN={copies.MARKER}\r\nB=2\r\n".encode()


@pytest.mark.parametrize("line", [
    "SERVICE_TOKEN={v} # production",               # something after the value
    "SERVICE_TOKEN: {v}",                           # not KEY=value
    "export SERVICE_TOKEN={v}; echo done",          # a command on the same line
    "SERVICE_TOKEN = {v}",                          # spaces: valid in dotenv, an error in a shell file
])
def test_lines_it_cannot_rewrite_without_guessing_are_reported_not_changed(tmp_path, line):
    home = _home(tmp_path)
    path = home / ".zshrc"
    text = line.format(v=VALUE) + "\n"
    path.write_text(text)
    found = copies.find(_match, str(home))["copies"]
    assert len(found) == 1 and found[0].fixable is False and found[0].why_not
    with pytest.raises(copies.CopyError):
        copies.remove(found[0])
    assert path.read_text() == text


def test_a_file_that_changed_since_it_was_checked_is_left_alone(tmp_path):
    home = _home(tmp_path)
    path = home / "projects" / "site" / ".env"
    path.write_text(f"SERVICE_TOKEN={VALUE}\n")
    copy = copies.find(_match, str(home))["copies"][0]
    changed = f"NEW=1\nSERVICE_TOKEN={VALUE}\n"
    path.write_text(changed)                                           # edited in between
    with pytest.raises(copies.CopyError) as why:
        copies.remove(copy)
    assert "changed" in str(why.value) and path.read_text() == changed
    # the same bytes in a different file (replaced by something else) are not trusted either
    path.write_text(f"SERVICE_TOKEN={VALUE}\n")
    copy = copies.find(_match, str(home))["copies"][0]
    moved = path.with_name("elsewhere")
    path.rename(moved)
    path.write_text(f"SERVICE_TOKEN={VALUE}\n")
    with pytest.raises(copies.CopyError):
        copies.remove(copy)
    assert path.read_text() == f"SERVICE_TOKEN={VALUE}\n"


def test_links_and_files_with_two_names_are_not_read_or_written(tmp_path):
    home = _home(tmp_path)
    real = tmp_path / "outside.env"
    real.write_text(f"SERVICE_TOKEN={VALUE}\n")
    (home / ".env").symlink_to(real)                                   # a link out of the home folder
    hard = home / "projects" / "site" / ".env"
    os.link(real, hard)                                                # a second name for the same file
    found = copies.find(_match, str(home))
    assert found["copies"] == [] and found["checked"] == 0
    assert found["complete"] is False                                  # not looked at is not "nothing there"
    assert sorted(found["unread"]) == ["~/.env", "~/projects/site/.env"]          # said, not silently skipped
    assert real.read_text() == f"SERVICE_TOKEN={VALUE}\n"


def test_text_that_is_not_utf8_is_not_offered_for_rewriting(tmp_path):
    home = _home(tmp_path)
    (home / ".zshrc").write_bytes(b"NAME=caf\xe9\nSERVICE_TOKEN=" + VALUE.encode() + b"\n")
    found = copies.find(_match, str(home))
    assert found["copies"] == [] and found["unread"] == ["~/.zshrc"]


def test_a_file_tracked_by_git_is_flagged(tmp_path):
    home = _home(tmp_path)
    repo = home / "projects" / "site"
    path = repo / ".env"
    path.write_text(f"SERVICE_TOKEN={VALUE}\n")
    quiet = {"capture_output": True, "cwd": repo, "env": {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull}}
    if subprocess.run(["git", "init", "-q"], **quiet).returncode != 0:
        pytest.skip("git is not available")
    assert copies.find(_match, str(home))["copies"][0].tracked is False            # in a repository, but not added
    subprocess.run(["git", "add", "-f", ".env"], **quiet)
    copy = copies.find(_match, str(home))["copies"][0]
    assert copy.tracked is True and copy.fixable is True                           # still removable; the human is told


def test_every_line_that_holds_the_key_is_found_and_can_be_removed_in_turn(tmp_path):
    home = _home(tmp_path)
    path = home / ".zshrc"
    path.write_text(f"export SERVICE_TOKEN={VALUE}\nexport OTHER_NAME={VALUE}\nexport SERVICE_TOKEN={VALUE}\n")
    found = copies.find(_match, str(home))["copies"]
    assert [(c.line, c.variable) for c in found] == [(1, "SERVICE_TOKEN"), (2, "OTHER_NAME"), (3, "SERVICE_TOKEN")]
    digest = copies.remove(found[2])
    assert path.read_text().splitlines()[2] == f"export SERVICE_TOKEN={copies.MARKER}"
    with pytest.raises(copies.CopyError):                              # found[0] was read before that write
        copies.remove(found[0])
    found[0].digest = digest                                           # what the app does for results about the same file
    copies.remove(found[0])
    assert path.read_text().count(VALUE) == 1


def test_a_quoted_value_with_spaces_is_recognised_but_left_for_the_human(tmp_path):
    home = _home(tmp_path)
    spaced = "pass phrase with spaces 123"
    (home / ".zshrc").write_text(f'export SERVICE_PASSPHRASE="{spaced}"\n')
    found = copies.find(lambda v: "phrase" if v == spaced else None, str(home))["copies"]
    assert len(found) == 1 and found[0].fixable is False


def test_a_swapped_file_does_not_receive_the_write(tmp_path, monkeypatch):
    """The path is opened once. If the file is replaced right after that, the
    write goes to the file that was checked, never to the newcomer."""
    home = _home(tmp_path)
    path = home / "projects" / "site" / ".env"
    path.write_text(f"SERVICE_TOKEN={VALUE}\n")
    copy = copies.find(_match, str(home))["copies"][0]
    newcomer = f"SERVICE_TOKEN={VALUE}\nADDED_MEANWHILE=1\n"
    real_read = copies._read_fd

    def swap_then_read(fd):
        got = real_read(fd)
        other = path.with_name("incoming")
        other.write_text(newcomer)
        os.replace(other, path)                                        # someone replaces the file mid-way
        return got
    monkeypatch.setattr(copies, "_read_fd", swap_then_read)
    copies.remove(copy)                                                # succeeds, on the old file
    assert path.read_text() == newcomer                                # the new file is untouched


def test_the_account_of_what_was_checked_says_when_it_is_partial(tmp_path, monkeypatch):
    home = _home(tmp_path)
    for i in range(6):
        d = home / "projects" / f"p{i}"
        d.mkdir()
        (d / ".env").write_text(f"SERVICE_TOKEN={VALUE}\n")
    monkeypatch.setattr(copies, "MAX_FILES", 4)
    limited = copies.find(_match, str(home))
    assert limited["complete"] is False and limited["checked"] == 4
    monkeypatch.setattr(copies, "MAX_FILES", 300)
    assert copies.find(_match, str(home))["complete"] is True


# --- through the app -------------------------------------------------------------------

def _run(scenario, home):
    import asyncio
    from aiohttp.test_utils import TestClient, TestServer
    from agent_keychain.ui import server as ui

    async def main():
        cfg = ui.UiConfig(token=TOKEN, vault_factory=KeychainVault, allowed_hosts=set(), setup_home=str(home),
                          setup_state=str(home / ".agent-keychain" / "app.json"))
        client = TestClient(TestServer(ui.create_app(cfg)))
        await client.start_server()
        cfg.allowed_hosts.add(f"{client.host}:{client.port}")
        try:
            return await scenario(client)
        finally:
            await client.close()
    return asyncio.run(main())


def test_app_checks_by_fingerprint_and_removes_only_what_it_showed(env, tmp_path):
    home = _home(tmp_path)
    path = home / "projects" / "site" / ".env"
    path.write_text(f"SERVICE_TOKEN={VALUE}\nUNRELATED={OTHER}\n")
    KeychainVault().store("service-key", VALUE, "generic", allowed_domains=["api.example.com"])

    async def scenario(c):
        check = await (await c.post("/api/copies/check", headers=AUTH, json={"name": "service-key"})).json()
        unknown = (await c.post("/api/copies/0000000000000000/remove", headers=AUTH)).status
        done = await c.post(f"/api/copies/{check['copies'][0]['id']}/remove", headers=AUTH)
        again = (await c.post(f"/api/copies/{check['copies'][0]['id']}/remove", headers=AUTH)).status
        after = await (await c.post("/api/copies/check", headers=AUTH, json={})).json()
        return check, unknown, done.status, await done.json(), again, after
    check, unknown, status, done, again, after = _run(scenario, home)
    assert VALUE not in str(check) and OTHER not in str(check)
    assert [(x["source"], x["variable"], x["name"]) for x in check["copies"]] == [("~/projects/site/.env", "SERVICE_TOKEN", "service-key")]
    assert unknown == 404 and status == 200 and done["removed"] is True and again == 404
    assert path.read_text() == f"SERVICE_TOKEN={copies.MARKER}\nUNRELATED={OTHER}\n"      # the key not in the vault is untouched
    assert after["copies"] == [] and after["checked"] == 1


def test_first_run_import_stores_and_then_takes_the_original_out(env, tmp_path):
    home = _home(tmp_path)
    kept = home / "projects" / "site" / ".env"
    kept.write_text(f"FIRST_API_KEY={VALUE}\n")
    left = home / ".zshrc"
    left.write_text(f"export SECOND_API_KEY={OTHER}\n")

    async def scenario(c):
        found = (await (await c.post("/api/setup/scan", headers=AUTH)).json())["findings"]
        by = {f["key"]: f for f in found}
        fields = {"service_type": "generic", "allowed_domains": ["api.example.com"]}
        a = await (await c.post(f"/api/setup/import/{by['FIRST_API_KEY']['id']}", headers=AUTH,
                                json={"name": "first", "remove": True, **fields})).json()
        b = await (await c.post(f"/api/setup/import/{by['SECOND_API_KEY']['id']}", headers=AUTH,
                                json={"name": "second", **fields})).json()
        return a, b
    a, b = _run(scenario, home)
    assert a["original"]["removed"] is True and "still_in" not in a
    assert kept.read_text() == f"FIRST_API_KEY={copies.MARKER}\n"
    assert b["original"]["removed"] is False and b["still_in"] == "~/.zshrc"         # not asked for: said, not done
    assert left.read_text() == f"export SECOND_API_KEY={OTHER}\n"
    assert {c.name for c in KeychainVault().list_credentials()} == {"first", "second"}


def test_a_result_about_a_key_that_left_the_vault_removes_nothing(env, tmp_path):
    home = _home(tmp_path)
    path = home / "projects" / "site" / ".env"
    path.write_text(f"SERVICE_TOKEN={VALUE}\n")
    KeychainVault().store("service-key", VALUE, "generic", allowed_domains=["api.example.com"])

    async def scenario(c):
        check = await (await c.post("/api/copies/check", headers=AUTH, json={"name": "service-key"})).json()
        assert (await c.delete("/api/keys/service-key", headers=AUTH)).status == 200
        late = await c.post(f"/api/copies/{check['copies'][0]['id']}/remove", headers=AUTH)
        return late.status, await late.json()
    status, answer = _run(scenario, home)
    assert status == 409 and "no longer in the vault" in answer["error"]
    assert path.read_text() == f"SERVICE_TOKEN={VALUE}\n"             # possibly the last copy there is: kept


def test_two_keys_with_the_same_value_are_each_answered_for(env, tmp_path):
    home = _home(tmp_path)
    (home / ".zshrc").write_text(f"export SERVICE_TOKEN={VALUE}\n")
    KeychainVault().store("first", VALUE, "generic", allowed_domains=["a.example.com"])
    KeychainVault().store("second", VALUE, "other", allowed_domains=["b.example.com"])

    async def scenario(c):
        return [(await (await c.post("/api/copies/check", headers=AUTH, json={"name": n})).json())["copies"]
                for n in ("first", "second")]
    first, second = _run(scenario, home)
    assert [x["name"] for x in first] == ["first"] and [x["name"] for x in second] == ["second"]


def test_first_run_import_takes_two_keys_out_of_one_file_and_refuses_a_changed_file(env, tmp_path):
    home = _home(tmp_path)
    both = home / "projects" / "site" / ".env"
    both.write_text(f"FIRST_API_KEY={VALUE}\nSECOND_API_KEY={OTHER}\n")
    later = home / ".zshrc"
    third = "tok_" + "Q7r6S5t4" * 5
    later.write_text(f"export THIRD_API_KEY={third}\n")
    fields = {"service_type": "generic", "allowed_domains": ["api.example.com"], "remove": True}

    async def scenario(c):
        by = {f["key"]: f for f in (await (await c.post("/api/setup/scan", headers=AUTH)).json())["findings"]}
        a = await (await c.post(f"/api/setup/import/{by['FIRST_API_KEY']['id']}", headers=AUTH, json={"name": "first", **fields})).json()
        b = await (await c.post(f"/api/setup/import/{by['SECOND_API_KEY']['id']}", headers=AUTH, json={"name": "second", **fields})).json()
        later.write_text(later.read_text() + "# edited after the search\n")
        d = await (await c.post(f"/api/setup/import/{by['THIRD_API_KEY']['id']}", headers=AUTH, json={"name": "third", **fields})).json()
        return a, b, d
    a, b, d = _run(scenario, home)
    assert a["original"]["removed"] is True and b["original"]["removed"] is True      # the second knows the first rewrote the file
    assert both.read_text() == f"FIRST_API_KEY={copies.MARKER}\nSECOND_API_KEY={copies.MARKER}\n"
    assert d["original"]["removed"] is False and "changed" in d["original"]["why"] and d["still_in"] == "~/.zshrc"
    assert f"THIRD_API_KEY={third}" in later.read_text()                              # stored, but said to be still there


def test_a_folder_that_cannot_be_entered_is_named_and_the_check_is_not_called_complete(tmp_path):
    home = _home(tmp_path)
    closed = home / "projects" / "private"
    closed.mkdir()
    (closed / ".env").write_text(f"SERVICE_TOKEN={VALUE}\n")
    os.chmod(closed, 0)
    try:
        if os.access(closed, os.R_OK):
            pytest.skip("running with privileges that ignore permissions")
        found = copies.find(_match, str(home))
    finally:
        os.chmod(closed, 0o700)
    assert found["complete"] is False and found["copies"] == []
    assert found["unread"] == ["~/projects/private/"] and found["unread_count"] == 1


def test_one_file_with_more_copies_than_the_limit_is_reported_as_partial(tmp_path, monkeypatch):
    home = _home(tmp_path)
    (home / ".zshrc").write_text("".join(f"export NAME_{i}={VALUE}\n" for i in range(9)))
    monkeypatch.setattr(copies, "MAX_COPIES", 5)
    found = copies.find(_match, str(home))
    assert len(found["copies"]) == 5 and found["complete"] is False


def test_a_write_that_makes_no_progress_is_an_error_not_a_hang(tmp_path, monkeypatch):
    home = _home(tmp_path)
    (home / ".zshrc").write_text(f"export SERVICE_TOKEN={VALUE}\n")
    copy = copies.find(_match, str(home))["copies"][0]
    monkeypatch.setattr(copies.os, "pwrite", lambda fd, data, offset: 0)
    with pytest.raises(copies.CopyError):
        copies.remove(copy)


def test_two_removals_from_one_file_at_the_same_moment_both_hold(env, tmp_path):
    """Each removal rewrites the whole file from what it read. Run together
    unguarded, the second would write the first one's key back."""
    import asyncio
    home = _home(tmp_path)
    path = home / ".zshrc"
    path.write_text(f"export FIRST_NAME={VALUE}\nexport SECOND_NAME={VALUE}\n")
    KeychainVault().store("service-key", VALUE, "generic", allowed_domains=["api.example.com"])

    async def scenario(c):
        check = await (await c.post("/api/copies/check", headers=AUTH, json={})).json()
        ids = [x["id"] for x in check["copies"]]
        done = await asyncio.gather(*[c.post(f"/api/copies/{i}/remove", headers=AUTH) for i in ids])
        return [r.status for r in done]
    assert _run(scenario, home) == [200, 200]
    assert VALUE not in path.read_text() and path.read_text().count(copies.MARKER) == 2
