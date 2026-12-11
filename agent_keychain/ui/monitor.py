"""What the Monitoring page shows, worked out from the audit log.

Everything here is a pure function of the events handed in (plus "now"), so
the page's numbers can be tested without a browser or a helper. Three kinds
of record are kept apart throughout, because they deserve different trust:

  request   a decision the vault made about a use of a key
  control   an approval, a rule change, a connection — recorded by the vault
  report    something a tool running with the agent says it saw

A session is the agent process the kernel showed behind a request (its pid
and start time). The project folder and the reason for a request are what
that process said; they are shown, labelled, and never used to decide or to
identify.
"""

import hashlib
import json
import os
import time
from collections import Counter, OrderedDict
from typing import Optional

from agent_keychain.audit import audit_log

RANGES = {"24h": 24 * 3600, "7d": 7 * 24 * 3600, "30d": 30 * 24 * 3600, "all": None}
BUCKETS = {"24h": (24, 3600), "7d": (28, 6 * 3600), "30d": (30, 24 * 3600)}
RESULTS = ("allowed", "blocked", "unknown")
BURST_WINDOW = 600
BURST_MIN = 3
MAX_ROWS = 2000
MAX_REPORTS = 100
TOP = 6


def _ts(event: dict) -> Optional[float]:
    try:
        import calendar
        return float(calendar.timegm(time.strptime(str(event.get("ts", "")), "%Y-%m-%dT%H:%M:%SZ")))
    except (ValueError, TypeError):
        return None


def _iso(seconds) -> str:
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(seconds)))
    except (ValueError, TypeError, OverflowError, OSError):
        return ""


def _epoch(iso: str) -> int:
    import calendar
    try:
        return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return 0


def kind(event: dict) -> str:
    if event.get("reported"):
        return "report"
    if event.get("control") or event.get("note"):
        return "control"
    return "request"


def result(event: dict) -> str:
    """A request ends one of three ways. An attempt whose outcome was never
    written is not "allowed": the key may have been sent, and nobody knows."""
    decision = event.get("decision")
    if decision == audit_log.BLOCKED:
        return "blocked"
    if decision == audit_log.ATTEMPT:
        return "unknown"
    return "allowed"


def _via_gateway(event: dict) -> bool:
    return str(event.get("reason", "")).startswith("gateway")


def session(event: dict) -> dict:
    """Who a request came from, as far as the kernel showed: the nearest
    process in the chain that is an agent, with its pid and start time."""
    from agent_keychain.ui import setup
    peer = event.get("peer") if isinstance(event.get("peer"), dict) else {}
    chain = [str(c) for c in peer.get("chain")] if isinstance(peer.get("chain"), list) else []
    procs = peer.get("procs") if isinstance(peer.get("procs"), list) else []
    project = str(event.get("project") or "")
    name = os.path.basename(project.rstrip("/")) if project else ""
    for i, path in enumerate(chain):
        agent = setup.observed_agent({"exe": path})
        if agent is None:
            continue
        pid = started = None
        if i < len(procs) and isinstance(procs[i], list) and len(procs[i]) == 2:
            pid, started = procs[i]
        if isinstance(pid, int) and isinstance(started, int):
            return {"id": f"{agent.id}:{pid}:{started}", "agent": agent.label, "project": name,
                    "pid": pid, "started": _iso(started)}
        # an older record: the agent is known, which of its sessions is not
        return {"id": f"{agent.id}:", "agent": agent.label, "project": name, "pid": None, "started": ""}
    if _via_gateway(event):
        return {"id": "gateway", "agent": "Gateway", "project": "", "pid": None, "started": ""}
    if chain:
        label = audit_log.process_label(chain[0])
        return {"id": "proc:" + label, "agent": label, "project": "", "pid": None, "started": ""}
    actor = str(event.get("actor") or "")[:60]
    return {"id": "name:" + actor if actor else "", "agent": actor or "Unknown", "project": "", "pid": None,
            "started": ""}


def _event_id(event: dict, seen: Counter) -> str:
    rid = event.get("rid")
    base = hashlib.sha1(json.dumps(event, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]
    key = f"{rid}:{event.get('decision')}" if rid else base
    seen[key] += 1
    return key if seen[key] == 1 else f"{key}.{seen[key]}"


def _tech(event: dict) -> dict:
    peer = event.get("peer") if isinstance(event.get("peer"), dict) else {}
    chain = peer.get("chain") if isinstance(peer.get("chain"), list) else []
    procs = peer.get("procs") if isinstance(peer.get("procs"), list) else []
    out = []
    for i, path in enumerate(chain[:6]):
        pid = started = None
        if i < len(procs) and isinstance(procs[i], list) and len(procs[i]) == 2:
            pid, started = procs[i]
        out.append({"name": audit_log.process_label(path), "path": str(path)[:200],
                    "pid": pid if isinstance(pid, int) else None,
                    "started": _iso(started) if isinstance(started, int) else ""})
    return {"chain": out, "name_supplied": str(event.get("actor") or "")[:80],
            "project": str(event.get("project") or "")[:200], "rid": str(event.get("rid") or ""),
            "logged_reason": str(event.get("reason") or "")[:200]}


def public(event: dict, eid: str) -> dict:
    """One record as the page gets it. Only named fields: whatever else a log
    line holds stays in the log."""
    k = kind(event)
    out = {"id": eid, "ts": str(event.get("ts", "")), "kind": k,
           "key": str(event.get("credential", "")), "host": str(event.get("host", "")),
           "method": str(event.get("method", "")), "reason": str(event.get("reason", ""))[:200],
           "status": event.get("status") if isinstance(event.get("status"), int) else None}
    if k == "request":
        out["result"] = result(event)
        # Allowed is the vault's decision, not the request's fate: it may still
        # have failed on the way (no connection) or at the destination (an error).
        # "refused": the destination answered with an error status. "incomplete":
        # anything else, such as no connection or a response cut off part-way
        # (which can carry a 200).
        failed = out["result"] == "allowed" and event.get("success") is False
        out["failed"] = failed
        out["failure"] = ("refused" if (out["status"] or 0) >= 400 else "incomplete") if failed else ""
        purpose = str(event.get("purpose") or "")[:200]
        out["purpose"] = purpose
        out["purpose_state"] = "given" if purpose else ("gateway" if _via_gateway(event) else "none")
        out["session"] = session(event)
        out["tech"] = _tech(event)
    elif k == "report":
        out["observer"] = str(event.get("observer") or event.get("actor") or "")[:80]
    else:
        out["tech"] = _tech(event)
    return out


def _matches(row: dict, q: str) -> bool:
    if not q:
        return True
    s = row.get("session") or {}
    hay = " ".join([row["key"], row["host"], row["reason"], row.get("purpose", ""), s.get("agent", ""),
                    s.get("project", ""), (row.get("tech") or {}).get("rid", ""), row.get("observer", "")]).lower()
    return all(part in hay for part in q.lower().split())


def _fold(rows: list) -> list:
    """Newest first. Runs of blocked requests for the same key, for the same
    reason, from the same session, close together, become one line. Only
    neighbours are folded: anything that happened in between stays where it
    happened."""
    out, i = [], 0
    while i < len(rows):
        row = rows[i]
        j = i + 1
        if row["kind"] == "request" and row["result"] == "blocked":
            while j < len(rows):
                nxt = rows[j]
                if not (nxt["kind"] == "request" and nxt["result"] == "blocked" and nxt["key"] == row["key"]
                        and nxt["reason"] == row["reason"] and nxt["session"]["id"] == row["session"]["id"]
                        and abs((rows[j - 1]["_t"] or 0) - (nxt["_t"] or 0)) <= BURST_WINDOW):
                    break
                j += 1
        if j - i >= BURST_MIN:
            group = rows[i:j]
            out.append({"id": "fold:" + group[0]["id"], "kind": "fold", "ts": group[0]["ts"], "key": row["key"],
                        "reason": row["reason"], "session": row["session"], "count": len(group),
                        "hosts": len({g["host"] for g in group}), "first": group[-1]["ts"], "events": group,
                        "_t": group[0]["_t"]})
            i = j
        else:
            out.append(row)
            i += 1
    return out


def _bursts(requests: list) -> list:
    """Keys that hit the same rule several times in a short while — counted
    whatever else happened in between."""
    found = []
    by: dict = {}
    for r in requests:                       # oldest first
        if r["result"] != "blocked" or r["_t"] is None:
            continue
        by.setdefault((r["key"], r["reason"]), []).append(r["_t"])
    for (key, reason), times in by.items():
        best, start = 0, 0
        for end in range(len(times)):
            while times[end] - times[start] > BURST_WINDOW:
                start += 1
            best = max(best, end - start + 1)
        if best >= BURST_MIN:
            found.append({"text": f"{best} requests for {key} were blocked in 10 minutes",
                          "filter": {"key": key, "result": "blocked"}, "weight": best})
    found.sort(key=lambda c: -c["weight"])
    return found


def _first_hosts(all_requests: list, shown_ids: set) -> list:
    """An allowed request to a host this key had never been allowed to reach
    before, when the key did have earlier allowed use. "Recorded", because
    the comparison is with this log and nothing older."""
    seen: dict = {}
    out = []
    for r in all_requests:                   # oldest first, whole history
        if r["result"] != "allowed" or not r["host"]:
            continue
        hosts = seen.setdefault(r["key"], set())
        if hosts and r["host"] not in hosts and r["id"] in shown_ids:
            out.append({"text": f"First recorded allowed request from {r['key']} to {r['host']}",
                        "filter": {"key": r["key"], "q": r["host"]}, "weight": 0})
        hosts.add(r["host"])
    return out[-3:][::-1]


def _rank(requests: list, label_of, filter_of, only=None) -> list:
    groups: "OrderedDict[str, dict]" = OrderedDict()
    for r in requests:
        if only is not None and r["result"] != only:
            continue
        label = label_of(r)
        if not label:
            continue
        g = groups.setdefault(label, {"label": label, "filter": filter_of(r), "allowed": 0, "blocked": 0, "unknown": 0})
        g[r["result"]] += 1
    ranked = sorted(groups.values(), key=lambda g: -(g["allowed"] + g["blocked"] + g["unknown"]))
    if len(ranked) > TOP:
        rest = ranked[TOP - 1:]
        other = {"label": f"Other ({len(rest)})", "filter": None, "allowed": 0, "blocked": 0, "unknown": 0}
        for g in rest:
            for k in RESULTS:
                other[k] += g[k]
        ranked = ranked[:TOP - 1] + [other]
    return ranked


def session_label(s: dict) -> str:
    parts = [s.get("agent") or "Unknown"]
    if s.get("project"):
        parts.append(s["project"])
    return " · ".join(parts)


def view(events: list, now: Optional[float] = None, rng: str = "7d", key: str = "", session_id: str = "",
         res: str = "", q: str = "", since: Optional[float] = None, until: Optional[float] = None,
         limit: int = 200, live: Optional[set] = None, partial: bool = False) -> dict:
    """Everything the Monitoring page needs for one set of filters.

    Filters apply before any cap, so "no matches" means none in the log, and
    the counts and charts describe the whole selection rather than the rows
    that happen to be loaded. ``live`` is the set of session ids open now.
    ``partial`` says the events handed in are not the whole log (its newest
    part only), which the page then has to say."""
    now = time.time() if now is None else now
    rng = rng if rng in RANGES else "7d"
    span = RANGES[rng]
    limit = max(1, min(MAX_ROWS, int(limit)))
    seen: Counter = Counter()
    rows = []
    for e in events:                          # oldest first
        if not isinstance(e, dict):
            continue
        row = public(e, _event_id(e, seen))
        row["_t"] = _ts(e)
        rows.append(row)
    # the log is written in order; a stable sort only repairs clock steps
    rows.sort(key=lambda r: r["_t"] if r["_t"] is not None else 0.0)
    all_requests = [r for r in rows if r["kind"] == "request"]

    lo = now - span if span is not None else None
    if since is not None:
        lo = max(lo, since) if lo is not None else since
    hi = until

    def in_time(r):
        t = r["_t"]
        if t is None:
            return span is None and since is None and until is None
        return (lo is None or t >= lo) and (hi is None or t < hi)

    def in_scope(r, with_session=True):
        if not in_time(r) or (key and r["key"] != key) or not _matches(r, q):
            return False
        if with_session and session_id and (r.get("session") or {}).get("id") != session_id:
            return False
        return True

    scoped = [r for r in rows if in_scope(r)]
    requests = [r for r in scoped if r["kind"] == "request"]

    # sessions offered in the filter: those with requests in this time range
    sess: "OrderedDict[str, dict]" = OrderedDict()
    for r in rows:
        if r["kind"] != "request" or not in_time(r) or not r["session"]["id"]:
            continue
        s = sess.setdefault(r["session"]["id"], dict(r["session"], count=0, last=""))
        s["count"] += 1
        s["last"] = r["ts"]
        if r["session"]["project"]:
            s["project"] = r["session"]["project"]
    names = Counter((s["agent"], s["project"]) for s in sess.values())
    for s in sess.values():
        s["ambiguous"] = names[(s["agent"], s["project"])] > 1      # needs its start time to be told apart
        s["live"] = bool(live) and s["id"] in live
    ambiguous = {sid for sid, s in sess.items() if s["ambiguous"]}
    for r in rows:
        if r["kind"] == "request":
            r["session"]["ambiguous"] = r["session"]["id"] in ambiguous

    summary = {k: sum(1 for r in requests if r["result"] == k) for k in RESULTS}

    # requests over time
    if rng in BUCKETS and since is None and until is None:
        _n, width = BUCKETS[rng]
        # On bucket boundaries, so the same answer comes back between two
        # polls — and from the boundary at or before the start of the range,
        # so that nothing the summary counts falls outside the chart.
        start = ((now - span) // width) * width
        n = int((now - start) // width) + 1
    else:
        times = [r["_t"] for r in requests if r["_t"] is not None]
        first = since if since is not None else (min(times) if times else now - 3600)
        last = until if until is not None else now
        n = 30
        width = max(60.0, (last - first) / n)
        start = first
    charted = [r for r in requests if not res or r["result"] == res]
    buckets = [{"start": _iso(start + i * width), "end": _iso(start + (i + 1) * width),
                "from": start + i * width, "to": start + (i + 1) * width,
                "allowed": 0, "blocked": 0, "unknown": 0} for i in range(n)]
    for r in charted:
        if r["_t"] is None:
            continue
        i = int((r["_t"] - start) // width)
        if 0 <= i < n:
            buckets[i][r["result"]] += 1

    cues = _bursts(charted)
    if summary["unknown"] and res in ("", "unknown"):
        m = summary["unknown"]
        cues.append({"text": f"{m} request{'s have' if m != 1 else ' has'} no recorded outcome",
                     "filter": {"result": "unknown"}, "weight": 0})
    cues += _first_hosts(all_requests, {r["id"] for r in charted})
    for c in cues:
        c.pop("weight", None)

    listed = [r for r in scoped if r["kind"] != "report" and (not res or (r["kind"] == "request" and r["result"] == res))]
    total = len(listed)
    newest = listed[-limit:][::-1]
    folded = _fold(newest)

    reports = [r for r in rows if r["kind"] == "report" and in_time(r) and _matches(r, q)
               and (not key or r["key"] == key)]

    def sess_label(r):
        s = sess.get(r["session"]["id"]) or r["session"]
        return session_label(s)

    analysis = {
        "sessions": _rank(charted, sess_label, lambda r: {"session": r["session"]["id"]}),
        "reasons": _rank(charted, lambda r: r["reason"], lambda r: {"q": r["reason"], "result": "blocked"},
                         only="blocked"),
        "keys": _rank(charted, lambda r: r["key"], lambda r: {"key": r["key"]}),
        "pairs": _rank(charted, lambda r: f"{r['key']} → {r['host']}" if r["host"] and r["host"] != "-" else "",
                       lambda r: {"key": r["key"], "q": r["host"]}),
    }

    def clean(r):
        r = {k: v for k, v in r.items() if k != "_t"}
        if r.get("kind") == "fold":
            r["events"] = [clean(x) for x in r["events"]]
        return r

    return {"range": rng, "summary": summary, "buckets": buckets, "cues": cues[:5],
            "rows": [clean(r) for r in folded], "shown": len(newest), "total": total,
            "more": total > len(newest) and limit < MAX_ROWS, "partial": bool(partial),
            # open sessions first, then by when each was last seen
            "sessions": sorted(sess.values(), key=lambda s: (s["live"], s["last"]), reverse=True),
            "reports": [clean(r) for r in reports[-MAX_REPORTS:][::-1]], "report_count": len(reports),
            "analysis": analysis, "keys": sorted({r["key"] for r in all_requests if r["key"] and r["key"] != "-"})}
