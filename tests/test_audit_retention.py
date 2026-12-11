"""Audit records can be removed after a chosen number of days. Nothing is
removed unless a number was chosen, no record is lost to a removal running at
the same moment, and with the helper only a human can make the period shorter."""
import json
import threading
import time

import pytest

from agent_keychain.audit import audit_log
from agent_keychain.helper.client import HelperError
from tests.test_helper_daemon import daemon, OWNER  # noqa: F401
from tests.test_helper_approval import _enroll, _approve
from tests.test_ui_server import env, run, AUTH  # noqa: F401

DAY = 86400


@pytest.fixture
def log(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AGENT_KEYCHAIN_AUDIT_LOG", str(path))
    return path


def _line(age_days, now, **fields):
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - age_days * DAY))
    return json.dumps({"ts": ts, "credential": "k", "host": "h.example", "method": "GET",
                       "decision": "allowed", "reason": "ok", **fields}) + "\n"


def _lines(path):
    return [json.loads(x) if x.startswith("{") else x for x in path.read_text().splitlines()]


def test_nothing_is_removed_until_a_period_is_chosen(log):
    now = time.time()
    log.write_text(_line(400, now) + _line(1, now))
    assert audit_log.get_retention() is None
    assert audit_log.prune(now=now) == 0
    assert len(_lines(log)) == 2


def test_prune_removes_only_what_is_older_and_says_so(log):
    now = time.time()
    log.write_text(_line(100, now) + _line(91, now) + "not json at all\n" + _line(89, now) + _line(0, now))
    audit_log.set_retention(90)
    assert audit_log.prune(now=now) == 2
    kept = _lines(log)
    assert kept[0] == "not json at all"                       # unreadable lines are never dropped
    assert len(kept) == 4
    note = kept[-1]
    assert note["control"] is True and note["removed"] == 2 and "kept for 90 days" in note["reason"]
    assert not audit_log.is_use(note)                         # the note is not a use of any key
    assert audit_log.prune(now=now) == 0                      # nothing left to do, nothing rewritten
    assert len(_lines(log)) == 4
    assert (log.stat().st_mode & 0o777) == 0o600


@pytest.mark.parametrize("bad", [0, 29, 3651, -1, True, "90", 90.0])
def test_out_of_bounds_values_are_refused(log, bad):
    assert not audit_log.valid_retention(bad)
    with pytest.raises(ValueError):
        audit_log.set_retention(bad)


def test_a_damaged_setting_means_keep_everything(log):
    now = time.time()
    log.write_text(_line(400, now))
    for content in ("{", '{"days": 1}', '{"days": "90"}', "[]"):
        with open(audit_log.retention_path(), "w") as f:
            f.write(content)
        assert audit_log.get_retention() is None
        assert audit_log.prune(now=now) == 0
    assert len(_lines(log)) == 1


def test_records_written_during_removal_are_not_lost(log):
    """Writers and the pruner share one lock taken before the log is opened,
    so no writer appends to the file that removal is about to replace."""
    if not audit_log.retention_supported():
        pytest.skip("no file locks on this platform")
    now = time.time()
    log.write_text("".join(_line(100, now) for _ in range(2000)))
    stop = threading.Event()

    def pruner():
        while not stop.is_set():
            with open(log, "a") as f:                         # something old to remove each round
                f.write(_line(100, now))
            audit_log.prune(days=90)
    t = threading.Thread(target=pruner)
    t.start()

    def writer(i):
        for n in range(150):
            audit_log.record(f"w{i}", "h.example", "GET", audit_log.ALLOWED, f"n{n}")
    writers = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
    for w in writers:
        w.start()
    for w in writers:
        w.join()
    stop.set()
    t.join()
    seen = [e for e in _lines(log) if isinstance(e, dict) and str(e.get("credential", "")).startswith("w")]
    assert len(seen) == 4 * 150
    assert all(isinstance(e, dict) for e in _lines(log))      # no torn or interleaved lines


def test_reading_spans_a_removal(log):
    now = time.time()
    log.write_text(_line(100, now) + _line(1, now, rid="a", decision="attempt") + _line(1, now, rid="a"))
    audit_log.set_retention(30)
    assert audit_log.prune(now=now) == 1
    events = audit_log.read_events(limit=0)
    assert [e["decision"] for e in events] == ["allowed", "allowed"]   # the outcome, then the removal note
    assert audit_log.oldest_ts() == events[0]["ts"]


# --- helper mode: who may change it --------------------------------------------------

def test_user_may_lengthen_but_not_shorten_without_approval(daemon):
    user = daemon.client()
    daemon.peer = OWNER
    assert user.call("audit_retention")["days"] is None
    with pytest.raises(HelperError) as denied:                # from "never" to a number deletes records
        user.call("set_audit_retention", days=90)
    assert denied.value.status == 403 and user.call("audit_retention")["days"] is None
    assert daemon.client(as_root=True).call("set_audit_retention", days=90)["days"] == 90
    daemon.peer = OWNER
    assert user.call("set_audit_retention", days=365)["days"] == 365     # longer: immediate
    with pytest.raises(HelperError):
        user.call("set_audit_retention", days=180)                       # shorter again: refused
    assert user.call("set_audit_retention", days=None)["days"] is None   # never delete: immediate
    with pytest.raises(HelperError) as bad:
        user.call("set_audit_retention", days=5)
    assert user.call("audit_retention")["days"] is None and bad.value.status in (400, 403)
    reasons = [e["reason"] for e in user.call("audit", limit=0) if e.get("host") == "audit:retention"]
    assert reasons[0] == "audit retention changed: records are now kept for 90 days (were never deleted)"
    assert reasons[-1] == "audit retention changed: records are now never deleted (were kept for 365 days)"


def test_shortening_is_a_signed_change_that_names_the_period(daemon, tmp_path):
    approver = _enroll(daemon, tmp_path)
    user = daemon.client()
    result = {}

    def shorten():
        try:
            result["r"] = user.call("set_audit_retention", days=30)
        except HelperError as exc:
            result["err"] = exc
    t = threading.Thread(target=shorten)
    t.start()
    pending = []
    for _ in range(50):
        pending = user.call("pending_approvals")
        if pending:
            break
        time.sleep(0.1)
    assert pending and pending[0]["kind"] == "policy_change"
    assert pending[0]["summary"] == ("set_audit_retention: keep audit records for 30 days; "
                                     "older records are deleted automatically")
    assert user.call("audit_retention")["days"] is None       # not applied before the signature
    _approve(daemon, approver, pending[0])
    t.join(30)
    assert "err" not in result and result["r"]["days"] == 30
    assert user.call("audit_retention")["days"] == 30


def test_an_approval_for_one_starting_point_is_void_after_the_setting_changes(daemon, tmp_path):
    approver = _enroll(daemon, tmp_path)
    user = daemon.client()
    result = {}

    def shorten():
        try:
            result["r"] = user.call("set_audit_retention", days=30)
        except HelperError as exc:
            result["err"] = exc
    t = threading.Thread(target=shorten)
    t.start()
    pending = []
    for _ in range(50):
        pending = user.call("pending_approvals")
        if pending:
            break
        time.sleep(0.1)
    audit_log.set_retention(365)          # the state the human was shown ("never") is no longer the state
    _approve(daemon, approver, pending[0])
    t.join(30)
    assert "err" in result and user.call("audit_retention")["days"] == 365


# --- the app without a helper ---------------------------------------------------------

def test_app_shows_and_changes_the_setting(env):
    now = time.time()
    (env / "audit.jsonl").write_text(_line(100, now) + _line(40, now) + _line(1, now))

    async def scenario(c):
        first = await (await c.get("/api/retention", headers=AUTH)).json()
        preview = await (await c.get("/api/retention?preview=30", headers=AUTH)).json()
        bad = await c.put("/api/retention", headers=AUTH, json={"days": 3})
        set90 = await (await c.put("/api/retention", headers=AUTH, json={"days": 90})).json()
        never = await (await c.put("/api/retention", headers=AUTH, json={"days": None})).json()
        return first, preview, bad.status, set90, never
    first, preview, bad, set90, never = run(scenario)
    assert first["days"] is None and first["protected"] is False and first["oldest"]
    assert preview["would_remove"] == 2 and preview["days"] is None       # a preview changes nothing
    assert bad == 400
    assert set90["days"] == 90 and never["days"] is None
    kept = _lines(env / "audit.jsonl")
    assert sum(1 for e in kept if e.get("reason") == "ok") == 2            # the 100-day-old record is gone
    assert any(e.get("removed") == 1 for e in kept)


def test_read_only_app_cannot_change_it(env):
    async def scenario(c):
        return (await c.put("/api/retention", headers=AUTH, json={"days": 90})).status
    assert run(scenario, read_only=True) == 403
    assert audit_log.get_retention() is None


def test_a_removal_that_waited_through_a_setting_change_removes_nothing(log, monkeypatch):
    """The daily removal reads the setting, then may wait. If the human has
    meanwhile chosen to keep records longer, the old period must not be used."""
    now = time.time()
    log.write_text(_line(100, now) + _line(1, now))
    audit_log.set_retention(30)
    real = audit_log._prune

    def changed_meanwhile(path, days, now_, saved):
        audit_log.set_retention(365)
        return real(path, days, now_, saved)
    monkeypatch.setattr(audit_log, "_prune", changed_meanwhile)
    assert audit_log.prune(now=now) == 0
    assert len(_lines(log)) == 2


def test_lines_that_are_not_text_are_kept_and_do_not_stop_removal(log):
    now = time.time()
    with open(log, "wb") as f:
        f.write(_line(100, now).encode() + b"\xff\xfe broken \x80\n" + _line(1, now).encode())
    audit_log.set_retention(30)
    assert audit_log.count_older(30, now=now) == 1
    assert audit_log.prune(now=now) == 1
    raw = log.read_bytes()
    assert b"\xff\xfe broken \x80\n" in raw and raw.count(b"\n") == 3
    assert len(audit_log.read_events(limit=0)) == 2            # readers get past the damaged line too
    assert audit_log.oldest_ts() is not None


def test_no_temporary_files_are_left_behind(log):
    now = time.time()
    log.write_text(_line(100, now) + _line(1, now))
    audit_log.set_retention(30)
    audit_log.prune(now=now)
    audit_log.prune(now=now)
    names = sorted(p.name for p in log.parent.iterdir())
    assert names == ["audit-retention.json", "audit.jsonl", "audit.jsonl.lock", "audit.jsonl.prune.lock"]


def test_without_the_lock_nothing_is_written_and_nothing_is_sent(log, monkeypatch):
    """A record written without the lock could land in a file that removal is
    replacing. So no lock means no record, and for a request that must be
    recorded before it is sent, no request."""
    if not audit_log.retention_supported():
        pytest.skip("no file locks on this platform")

    def no_lock(fd, op):
        raise OSError("locks unavailable")
    monkeypatch.setattr(audit_log.fcntl, "flock", no_lock)
    audit_log.record("k", "h.example", "GET", audit_log.ALLOWED, "ok")          # best-effort: no error, no line
    assert audit_log.record_attempt("k", "h.example", "GET") is None            # caller must not send
    assert audit_log.is_writable() is False
    assert not log.exists() or log.read_text() == ""
    with pytest.raises(OSError):
        audit_log.set_retention(90)
    assert audit_log.get_retention() is None
