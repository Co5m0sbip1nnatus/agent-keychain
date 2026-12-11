"""The Status page: whether this installation is working, turning approval
off, stand-in keys, alerts, and removing Agent Keychain from the app."""
import json
import os

import pytest

from agent_keychain.approvers import touch_id
from agent_keychain.helper import install as hinst
from agent_keychain.helper import remove_root
from tests.test_helper_daemon import daemon, OWNER  # noqa: F401
from tests.test_ui_approval import app, AUTH  # noqa: F401


def test_status_says_the_vault_is_running_and_what_it_can_do(app):
    daemon, device, enroll, run = app

    async def scenario(c):
        return await (await c.get("/api/status", headers=AUTH)).json()
    status = run(scenario)
    assert status["mode"] == "helper" and status["helper"]["answering"] is True
    assert status["approval"]["enrolled"] is False
    assert status["helper"]["outdated"] is False and status["helper"]["keys"] == 1
    assert status["helper"]["version"] and status["approval"]["enabled"] is False
    assert status["standins"] == [] and status["alerts"] == []


def test_an_older_helper_is_named_as_such(app, monkeypatch):
    daemon, device, enroll, run = app
    from agent_keychain.helper import service
    real = service.HelperService.hello

    def older(self):
        answer = real(self)
        answer.pop("ops")                              # a helper from before it reported what it can do
        answer.pop("package")
        return answer
    monkeypatch.setattr(service.HelperService, "hello", older)

    async def scenario(c):
        return await (await c.get("/api/status", headers=AUTH)).json()
    status = run(scenario)
    assert status["helper"]["answering"] is True and status["helper"]["outdated"] is True


def test_a_vault_that_is_down_is_reported_not_raised(app):
    daemon, device, enroll, run = app

    async def scenario(c):
        from agent_keychain.ui import server as ui

        def gone():
            raise ConnectionRefusedError("no helper")
        c.app[ui.CFG].helper_factory = gone
        r = await c.get("/api/status", headers=AUTH)
        return r.status, await r.json()
    status, body = run(scenario)
    assert status == 200 and body["helper"]["answering"] is False


def test_a_stand_in_key_is_listed_and_revoked_without_approval(app):
    daemon, device, enroll, run = app
    root = daemon.client(as_root=True)
    root.call("store", name="oa", secret="tok_" + "A1b2C3d4" * 5, service_type="openai")
    issued = root.call("issue_surrogate", credential="oa", service_type="openai", source="/proj/app")
    daemon.peer = OWNER
    device.cancel = True                               # a prompt would fail: revoking must not need one

    async def scenario(c):
        before = (await (await c.get("/api/status", headers=AUTH)).json())["standins"]
        done = await c.post(f"/api/standins/{before[0]['handle']}/revoke", headers=AUTH)
        gone = await c.post("/api/standins/nothing-like-this/revoke", headers=AUTH)
        after = (await (await c.get("/api/status", headers=AUTH)).json())["standins"]
        return before, done.status, gone.status, after
    before, done, gone, after = run(scenario)
    assert len(before) == 1 and before[0]["key"] == "oa" and before[0]["source"] == "/proj/app"
    assert issued["surrogate"] not in json.dumps(before)          # the stand-in itself is never shown again
    assert (done, gone, after) == (200, 404, [])


def test_turning_approval_off_goes_through_the_administrator_step(app, monkeypatch):
    daemon, device, enroll, run = app
    enroll()
    calls = []
    monkeypatch.setattr(touch_id, "device", lambda helper: device)       # "this Mac's device" is the test's

    def root_call(action):                                               # what the administrator step does
        calls.append(action)
        daemon.client(as_root=True).call("revoke_approver", approver_id=device.approver_id)
        daemon.peer = OWNER
        return {"removed": 1}
    run.root_call = root_call

    async def scenario(c):
        before = (await (await c.get("/api/status", headers=AUTH)).json())["approval"]["enabled"]
        r = await c.post("/api/touch-id/disable", headers=AUTH)
        after = (await (await c.get("/api/status", headers=AUTH)).json())["approval"]["enabled"]
        return before, r.status, after
    before, status, after = run(scenario)
    assert (before, status, after) == (True, 200, False) and calls == ["disable"]


def test_removal_asks_for_delete_in_words_and_removes_the_helper_before_touching_agents(app):
    daemon, device, enroll, run = app
    order = []

    async def scenario(c):
        from agent_keychain.ui import server as ui
        cfg = c.app[ui.CFG]

        def root_call(action):
            order.append(action)
            if action == "remove" and len(order) == 1:
                raise touch_id.SetupError("Cancelled: the administrator password was not entered.")
            return {"removed": True, "purged": action == "remove-all"}
        cfg.root_call = root_call
        cfg.disconnect_agent = lambda agent: order.append("agent:" + agent)
        ui._remove_hook = lambda: order.append("hook")
        unconfirmed = await c.post("/api/uninstall", headers=AUTH, json={"delete_keys": True, "confirm": "delete"})
        cancelled = await c.post("/api/uninstall", headers=AUTH, json={})
        after_cancel = list(order)
        kept = await c.post("/api/uninstall", headers=AUTH, json={})
        purged = await c.post("/api/uninstall", headers=AUTH, json={"delete_keys": True, "confirm": "DELETE"})
        return unconfirmed.status, cancelled.status, after_cancel, await kept.json(), await purged.json()
    unconfirmed, cancelled, after_cancel, kept, purged = run(scenario)
    assert unconfirmed == 400 and cancelled == 403
    assert after_cancel == ["remove"]                  # cancelled: nothing was taken out of the agents
    assert kept == {"removed": True, "keys_deleted": False, "notes": []}
    assert purged["keys_deleted"] is True
    first = order.index("remove", 1)
    assert order[first + 1].startswith("agent:") and "hook" in order[first:]


# --- the root step itself ----------------------------------------------------------------

def test_the_administrator_dialog_runs_only_fixed_steps_of_the_installed_copy(monkeypatch, tmp_path):
    python = tmp_path / "python"
    python.write_text("")
    monkeypatch.setattr(touch_id, "INSTALLED_PYTHON", str(python))
    assert touch_id._command("remove") == [str(python), "-I", "-m", "agent_keychain.helper.remove_root", "keep"]
    assert touch_id._command("remove-all")[-1] == "purge"
    assert touch_id._command("disable") == [str(python), "-I", "-m", "agent_keychain.approvers.enroll_root", "disable"]
    for bad in ("purge", "remove --purge", "", "../x"):
        with pytest.raises(touch_id.SetupError):
            touch_id._command(bad)


def test_remove_root_takes_one_fixed_word_and_only_as_root(monkeypatch, capsys):
    assert remove_root.main(["remove_root", "keep"]) == 2                 # not root
    monkeypatch.setattr(remove_root.os, "geteuid", lambda: 0)
    for bad in (["remove_root"], ["remove_root", "all"], ["remove_root", "keep", "extra"]):
        assert remove_root.main(bad) == 2
    seen = {}
    monkeypatch.setattr(remove_root, "_owner", lambda: "someone")
    monkeypatch.setattr(hinst, "layout", lambda owner=None, port=0: ("layout", owner))
    monkeypatch.setattr(hinst, "uninstall", lambda lay, purge_state=False, remove_code=False:
                        seen.update(lay=lay, purge=purge_state, code=remove_code) or ["done"])
    assert remove_root.main(["remove_root", "purge"]) == 0
    assert seen == {"lay": ("layout", "someone"), "purge": True, "code": True}
    assert json.loads(capsys.readouterr().out)["purged"] is True


def test_uninstall_with_code_leaves_the_keys_unless_told_otherwise(monkeypatch, tmp_path):
    prefix = tmp_path / "prefix"
    for part in ("versions/1/venv", "python/3.12/bin", "approvers", "run", "state"):
        (prefix / part).mkdir(parents=True)
    (prefix / "state" / "store.json").write_text("{}")
    (prefix / "current").symlink_to(prefix / "versions" / "1")
    lay = hinst.Layout("darwin", "_agentkeychain", "agentkeychain", "someone", 501, str(prefix), str(prefix / "state"),
                       str(prefix / "run"), str(prefix / "run" / "control.sock"), 8787, "1")
    monkeypatch.setattr(hinst.os, "geteuid", lambda: 0)
    monkeypatch.setattr(hinst.subprocess, "run", lambda *a, **k: None)
    monkeypatch.setattr(hinst, "MODE_FILE", str(tmp_path / "helper.json"))
    monkeypatch.setattr(hinst, "RUNTIME_FILE", str(tmp_path / "runtime.json"))
    monkeypatch.setattr(hinst, "APP_BUNDLE", str(tmp_path / "Agent Keychain.app"))
    monkeypatch.setattr(hinst.os.path, "exists", lambda p: False if p.startswith("/Library/LaunchDaemons") else os.path.lexists(p))
    real_lstat = hinst.os.lstat

    def as_roots(path, **kw):                          # the temp folder is this test's; pretend root made the prefix
        st = real_lstat(path, **kw)
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size, 0, 0, 0)) \
            if not kw and str(path) == str(prefix) else st
    monkeypatch.setattr(hinst.os, "lstat", as_roots)
    hinst.uninstall(lay, remove_code=True)
    assert sorted(p.name for p in prefix.iterdir()) == ["state"]          # the keys, and nothing else
    assert (prefix / "state" / "store.json").exists()
    hinst.uninstall(lay, purge_state=True, remove_code=True)
    assert not prefix.exists()


def test_a_real_folder_where_the_current_link_belongs_is_removed_too(monkeypatch, tmp_path):
    prefix = tmp_path / "prefix"
    (prefix / "current" / "venv").mkdir(parents=True)            # not the link the installer makes: code all the same
    (prefix / "state").mkdir()
    lay = hinst.Layout("darwin", "_agentkeychain", "agentkeychain", "someone", 501, str(prefix), str(prefix / "state"),
                       str(prefix / "run"), str(prefix / "run" / "control.sock"), 8787, "1")
    monkeypatch.setattr(hinst.os, "geteuid", lambda: 0)
    monkeypatch.setattr(hinst.subprocess, "run", lambda *a, **k: None)
    monkeypatch.setattr(hinst, "MODE_FILE", str(tmp_path / "helper.json"))
    monkeypatch.setattr(hinst, "RUNTIME_FILE", str(tmp_path / "runtime.json"))
    monkeypatch.setattr(hinst, "APP_BUNDLE", str(tmp_path / "Agent Keychain.app"))
    monkeypatch.setattr(hinst.os.path, "exists", lambda p: False if p.startswith("/Library/LaunchDaemons") else os.path.lexists(p))
    real_lstat = hinst.os.lstat

    def as_roots(path, **kw):
        st = real_lstat(path, **kw)
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size, 0, 0, 0)) \
            if not kw and str(path) == str(prefix) else st
    monkeypatch.setattr(hinst.os, "lstat", as_roots)
    hinst.uninstall(lay, remove_code=True)
    assert sorted(p.name for p in prefix.iterdir()) == ["state"]


def test_removal_refuses_a_prefix_that_is_a_link_or_someone_elses(monkeypatch, tmp_path):
    """Deleting as root below a path is only safe if the path is the folder
    the installer made. A link there could aim the deletion at anything."""
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "versions" / "precious").mkdir(parents=True)
    link = tmp_path / "prefix"
    link.symlink_to(elsewhere)
    monkeypatch.setattr(hinst.os, "geteuid", lambda: 0)
    monkeypatch.setattr(hinst.subprocess, "run", lambda *a, **k: None)
    lay = hinst.Layout("darwin", "_agentkeychain", "agentkeychain", "someone", 501, str(link), str(link / "state"),
                       str(link / "run"), str(link / "run" / "control.sock"), 8787, "1")
    with pytest.raises(PermissionError):
        hinst.uninstall(lay, remove_code=True)
    assert (elsewhere / "versions" / "precious").is_dir()
    owned = tmp_path / "mine"                           # a real folder, but not root's
    (owned / "versions").mkdir(parents=True)
    lay = hinst.Layout("darwin", "_agentkeychain", "agentkeychain", "someone", 501, str(owned), str(owned / "state"),
                       str(owned / "run"), str(owned / "run" / "control.sock"), 8787, "1")
    with pytest.raises(PermissionError):
        hinst.uninstall(lay, remove_code=True)
    assert (owned / "versions").is_dir()


def test_status_reports_a_list_it_could_not_read_instead_of_showing_none(app, monkeypatch):
    daemon, device, enroll, run = app
    from agent_keychain.helper import service
    monkeypatch.setattr(service.HelperService, "keys", lambda self, include_revoked=False: 1 / 0)

    async def scenario(c):
        return await (await c.get("/api/status", headers=AUTH)).json()
    status = run(scenario)
    assert status["unread"] == ["stand-in keys"] and status["alerts"] == []


def test_approval_is_turned_off_even_if_this_macs_key_can_no_longer_be_loaded(app, monkeypatch):
    daemon, device, enroll, run = app
    enroll()
    monkeypatch.setattr(touch_id, "device", lambda helper: None)        # the local key has gone missing
    calls = []

    def root_call(action):
        calls.append(action)
        daemon.client(as_root=True).call("revoke_approver", approver_id=device.approver_id)
        daemon.peer = OWNER
        return {"removed": 1}
    run.root_call = root_call

    async def scenario(c):
        from agent_keychain.ui import server as ui
        c.app[ui.CFG].approver_loader = lambda: None                    # nothing can be loaded here any more
        seen = (await (await c.get("/api/status", headers=AUTH)).json())["approval"]
        return seen, (await c.post("/api/touch-id/disable", headers=AUTH)).status
    seen, status = run(scenario)
    assert (seen["enabled"], seen["enrolled"]) == (False, True)         # shown as its own state, with Turn Off
    assert status == 200 and calls == ["disable"]
    assert all(a.get("revoked_at") for a in daemon.client().call("approvers"))
