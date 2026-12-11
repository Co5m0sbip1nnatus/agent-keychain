"""The Monitoring page's numbers, from audit events alone."""

import time

from agent_keychain.ui import monitor

NOW = 1_800_000_000.0
CLAUDE = "/Users/x/.local/share/claude/versions/2.1.345"


def iso(ago):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - ago))


def peer(pid=100, started=1_799_990_000, agent=CLAUDE):
    return {"uid": 501, "pid": pid + 1, "exe": "/opt/py/bin/python",
            "chain": ["/opt/py/bin/python", agent, "/bin/zsh"],
            "procs": [[pid + 1, started + 1], [pid, started], [50, 1_799_000_000]]}


def req(ago, key="gh", host="api.github.com", decision="allowed", reason="ok", **extra):
    e = {"ts": iso(ago), "credential": key, "host": host, "method": "GET", "decision": decision, "reason": reason,
         "peer": peer(), "project": "~/projects/site", "purpose": "Fetch open pull requests."}
    e.update(extra)
    return e


def test_three_results_and_three_kinds_are_kept_apart():
    events = [
        req(500),
        req(400, decision="blocked", reason="domain not allowed", host="evil.example"),
        req(300, decision="attempt", reason="about to send", rid="aa"),
        {"ts": iso(200), "credential": "gh", "host": "-", "method": "-", "decision": "allowed",
         "reason": "approval given", "note": True},
        {"ts": iso(100), "credential": "-", "host": "-", "method": "-", "decision": "blocked",
         "reason": "tried to read a key file", "reported": True, "observer": "hook"},
    ]
    v = monitor.view(events, now=NOW)
    assert v["summary"] == {"allowed": 1, "blocked": 1, "unknown": 1}        # the report's "blocked" is not the vault's
    assert [r["kind"] for r in v["rows"]] == ["control", "request", "request", "request"]
    assert [r.get("result") for r in v["rows"][1:]] == ["unknown", "blocked", "allowed"]
    assert v["report_count"] == 1 and v["reports"][0]["observer"] == "hook"
    assert sum(b["allowed"] + b["blocked"] + b["unknown"] for b in v["buckets"]) == 3
    assert any("no recorded outcome" in c["text"] for c in v["cues"])


def test_a_session_is_the_agent_process_the_kernel_showed():
    a = req(300)
    b = req(200, peer=peer(pid=200, started=1_799_995_000), project="~/projects/site")
    c = req(100, peer=peer(pid=300, started=1_799_996_000), project="~/work/shop")
    gateway = req(50, reason="gateway ok (h1)", peer=None, project=None, purpose=None)
    v = monitor.view([a, b, c, gateway], now=NOW)
    by = {s["id"]: s for s in v["sessions"]}
    assert set(by) == {"claude-code:100:1799990000", "claude-code:200:1799995000",
                       "claude-code:300:1799996000", "gateway"}
    # two sessions in the same project need their start time to be told apart; the third does not
    assert by["claude-code:100:1799990000"]["ambiguous"] and by["claude-code:200:1799995000"]["ambiguous"]
    assert not by["claude-code:300:1799996000"]["ambiguous"]
    assert by["claude-code:300:1799996000"]["project"] == "shop"
    row = next(r for r in v["rows"] if r["session"]["id"] == "gateway")
    assert row["purpose_state"] == "gateway" and row["purpose"] == ""
    only = monitor.view([a, b, c, gateway], now=NOW, session_id="claude-code:200:1799995000")
    assert only["summary"]["allowed"] == 1 and len(only["rows"]) == 1
    live = monitor.view([a, b], now=NOW, live={"claude-code:200:1799995000"})
    assert [s["live"] for s in live["sessions"]] == [True, False]            # open sessions first


def test_filters_apply_before_the_cap_and_search_reads_the_reason():
    events = [req(5000 - i, purpose="Routine sync.") for i in range(30)]
    events.insert(3, req(6000, key="stripe", host="api.stripe.com", purpose="Create a test refund for order 1042."))
    v = monitor.view(events, now=NOW, limit=5)
    assert v["shown"] == 5 and v["total"] == 31 and v["summary"]["allowed"] == 31
    found = monitor.view(events, now=NOW, limit=5, q="refund 1042")
    assert found["total"] == 1 and found["rows"][0]["key"] == "stripe"       # old, yet found
    assert monitor.view(events, now=NOW, key="stripe")["summary"]["allowed"] == 1
    assert monitor.view(events, now=NOW, rng="24h", since=NOW - 5500, until=NOW - 4990)["total"] == 10


def test_repeated_blocks_fold_only_as_neighbours_but_count_across_gaps():
    blocks = [req(900 - 60 * i, key="stripe", host=f"h{i % 3}.example", decision="blocked", reason="domain not allowed")
              for i in range(4)]
    allowed_between = req(900 - 60 * 3.5, key="gh")
    later = [req(600 - 60 * i, key="stripe", host="h9.example", decision="blocked", reason="domain not allowed")
             for i in range(2)]
    v = monitor.view(blocks + later + [allowed_between], now=NOW)
    # six blocks for this key and rule within ten minutes, whatever came in between
    assert v["cues"][0]["text"] == "6 requests for stripe were blocked in 10 minutes"
    kinds = [(r["kind"], r.get("count")) for r in v["rows"]]
    assert ("fold", 4) in kinds                      # the four neighbours before the allowed request
    assert sum(1 for k, _ in kinds if k == "request") == 3      # the allowed one, and two blocks too few to fold
    fold = next(r for r in v["rows"] if r["kind"] == "fold")
    assert fold["hosts"] == 3 and len(fold["events"]) == 4
    assert v["summary"]["blocked"] == 6


def test_first_recorded_host_needs_earlier_allowed_use():
    v = monitor.view([req(900), req(800, host="uploads.github.com"), req(700, key="new", host="x.example")], now=NOW)
    texts = [c["text"] for c in v["cues"]]
    assert "First recorded allowed request from gh to uploads.github.com" in texts
    assert not any("new" in t for t in texts)        # a key's very first use is not news


def test_breakdowns_count_what_the_summary_counts():
    events = [req(900), req(800), req(700, key="stripe", host="api.stripe.com"),
              req(600, key="stripe", host="evil.example", decision="blocked", reason="domain not allowed")]
    a = monitor.view(events, now=NOW)["analysis"]
    assert [(g["label"], g["allowed"], g["blocked"]) for g in a["keys"]] == [("gh", 2, 0), ("stripe", 1, 1)]
    assert a["reasons"] == [{"label": "domain not allowed", "filter": {"q": "domain not allowed", "result": "blocked"},
                             "allowed": 0, "blocked": 1, "unknown": 0}]
    assert a["sessions"][0]["label"] == "Claude Code · site" and a["sessions"][0]["allowed"] == 3
    assert {g["label"] for g in a["pairs"]} == {"gh → api.github.com", "stripe → api.stripe.com", "stripe → evil.example"}


def test_ids_are_stable_and_distinct_for_identical_lines():
    same = [req(100), req(100)]
    first = [r["id"] for r in monitor.view(same, now=NOW)["rows"]]
    assert len(set(first)) == 2
    assert first == [r["id"] for r in monitor.view(same, now=NOW)["rows"]]


def test_the_chart_covers_everything_the_summary_counts():
    # just inside the range, but before the first bucket boundary a naive chart would start at
    edge = req(7 * 24 * 3600 - 60)
    v = monitor.view([edge, req(100)], now=NOW)
    assert v["summary"]["allowed"] == 2
    assert sum(b["allowed"] for b in v["buckets"]) == 2
    again = monitor.view([edge, req(100)], now=NOW + 5)          # a poll later: same buckets
    assert [b["start"] for b in again["buckets"]] == [b["start"] for b in v["buckets"]]


def test_a_result_filter_narrows_the_charts_with_the_list():
    events = [req(900), req(800, decision="blocked", reason="domain not allowed", host="evil.example")]
    v = monitor.view(events, now=NOW, res="blocked")
    assert v["summary"] == {"allowed": 1, "blocked": 1, "unknown": 0}      # the three totals stay, as the legend
    assert sum(b["allowed"] for b in v["buckets"]) == 0 and sum(b["blocked"] for b in v["buckets"]) == 1
    assert [g["label"] for g in v["analysis"]["pairs"]] == ["gh → evil.example"]
    assert len(v["rows"]) == 1


def test_no_more_is_offered_at_the_cap_and_a_partial_log_is_called_partial():
    events = [req(5000 - i) for i in range(30)]
    assert monitor.view(events, now=NOW, limit=5)["more"] is True
    capped = monitor.view(events, now=NOW, limit=monitor.MAX_ROWS)
    assert capped["more"] is False
    old_cap, monitor.MAX_ROWS = monitor.MAX_ROWS, 10
    try:
        assert monitor.view(events, now=NOW, limit=10)["more"] is False     # 30 match, 10 is all that can be had
    finally:
        monitor.MAX_ROWS = old_cap
    assert monitor.view(events, now=NOW, partial=True)["partial"] is True


def test_an_allowed_request_that_failed_is_marked():
    """Allowed is the decision. A request that then got no answer, or an error
    from the destination, must not read like one that worked."""
    from agent_keychain.ui import monitor
    base = {"ts": "2026-12-10T10:00:00Z", "credential": "k", "host": "h.example", "method": "GET", "decision": "allowed"}
    ok = monitor.public({**base, "reason": "ok", "status": 200, "success": True}, "a")
    no_answer = monitor.public({**base, "reason": "Could not connect", "success": False}, "b")
    refused = monitor.public({**base, "reason": "HTTP Error: 404", "status": 404, "success": False}, "c")
    older = monitor.public({**base, "reason": "ok"}, "d")                 # written before success was recorded
    blocked = monitor.public({**base, "decision": "blocked", "reason": "domain", "success": False}, "e")
    assert [r["failed"] for r in (ok, no_answer, refused, older, blocked)] == [False, True, True, False, False]
    assert no_answer["result"] == refused["result"] == "allowed"
    assert no_answer["status"] is None and refused["status"] == 404
    cut_off = monitor.public({**base, "reason": "gateway stream aborted (h)", "status": 200, "success": False}, "f")
    assert [r["failure"] for r in (ok, no_answer, refused, cut_off)] == ["", "incomplete", "refused", "incomplete"]
