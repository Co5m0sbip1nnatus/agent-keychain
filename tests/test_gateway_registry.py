"""Gateway registry: surrogates are never stored in plaintext, lookups are
exact, budgets are enforced atomically under concurrency, and interrupted
requests keep their reservation."""
import sqlite3
import threading

import pytest

from agent_keychain.gateway import surrogate
from agent_keychain.gateway.profiles import profile_for
from agent_keychain.gateway.registry import Registry, BudgetExceeded


@pytest.fixture
def reg(tmp_path):
    r = Registry(str(tmp_path / "gateway.db"))
    yield r
    r.close()


def test_issue_stores_only_digest(reg, tmp_path):
    plaintext, b = reg.issue("openai-main", "openai", "/proj/a/dotenv")
    assert plaintext.startswith("sk-akc-") and surrogate.looks_like_surrogate(plaintext)
    raw = sqlite3.connect(str(tmp_path / "gateway.db"))
    dump = "\n".join(raw.iterdump())
    assert plaintext not in dump
    assert surrogate.digest(plaintext) in dump
    assert b.handle in plaintext and len(b.handle) < len(plaintext)


def test_lookup_is_exact_and_revocable(reg):
    plaintext, b = reg.issue("anth", "anthropic", "/proj/a")
    assert plaintext.startswith("sk-ant-akc-")
    assert reg.lookup(plaintext).id == b.id
    assert reg.lookup(plaintext[:-1] + ("A" if plaintext[-1] != "A" else "B")) is None
    assert reg.lookup("sk-ant-REALKEY") is None
    assert reg.revoke(b.id)
    assert reg.lookup(plaintext) is None
    assert reg.is_registered_surrogate(plaintext)  # still ours, for guard exemption
    assert not reg.revoke(b.id)


def test_distinct_surrogate_per_source_same_credential(reg):
    s1, b1 = reg.issue("openai-main", "openai", "/proj/a")
    s2, b2 = reg.issue("openai-main", "openai", "/proj/b")
    assert s1 != s2 and b1.credential == b2.credential
    assert reg.revoke_credential("openai-main") == 2


def test_unknown_service_type_rejected(reg):
    with pytest.raises(Exception):
        reg.issue("gh", "github", "/x")


def test_verified_on_first_use(reg):
    _, b = reg.issue("openai-main", "openai", "/p")
    assert b.verified_at is None
    reg.mark_used(b.id)
    b2 = reg.get(b.id)
    assert b2.verified_at is not None and b2.request_count == 1


def test_reserve_settle_retain_release(reg):
    _, b = reg.issue("openai-main", "openai", "/p")
    r1 = reg.reserve(b, tokens=1000, usd=0.10, model="gpt-4o", request_id="r1")
    assert reg.daily_totals("openai-main") == (1000, pytest.approx(0.10))
    reg.settle(r1, tokens=120, usd=0.002)
    assert reg.daily_totals("openai-main") == (120, pytest.approx(0.002))
    r2 = reg.reserve(b, tokens=500, usd=0.05, model=None, request_id="r2")
    reg.retain(r2)  # stream cut: stays at full reservation
    assert reg.daily_totals("openai-main")[0] == 620
    r3 = reg.reserve(b, tokens=700, usd=0.07, model=None, request_id="r3")
    reg.release(r3)  # never dispatched
    assert reg.daily_totals("openai-main")[0] == 620


def test_daily_token_budget_enforced(reg):
    _, b = reg.issue("openai-main", "openai", "/p")
    cap = profile_for("openai").daily_tokens
    reg.reserve(b, tokens=cap - 10, usd=0.0, model=None, request_id="big")
    with pytest.raises(BudgetExceeded) as exc:
        reg.reserve(b, tokens=11, usd=0.0, model=None, request_id="over")
    assert exc.value.dimension == "daily tokens"


def test_daily_usd_budget_enforced(reg):
    _, b = reg.issue("openai-main", "openai", "/p")
    cap = profile_for("openai").daily_usd
    reg.reserve(b, tokens=1, usd=cap - 0.01, model=None, request_id="a")
    with pytest.raises(BudgetExceeded) as exc:
        reg.reserve(b, tokens=1, usd=0.02, model=None, request_id="b")
    assert exc.value.dimension == "daily estimated USD"


def test_rate_limits_enforced(reg):
    _, b = reg.issue("openai-main", "openai", "/p")
    per_surrogate = profile_for("openai").rpm_per_surrogate
    for i in range(per_surrogate):
        reg.reserve(b, tokens=1, usd=0.0, model=None, request_id=str(i), now=1_000_000.0 + i)
    with pytest.raises(BudgetExceeded) as exc:
        reg.reserve(b, tokens=1, usd=0.0, model=None, request_id="x", now=1_000_000.0 + per_surrogate)
    assert "surrogate" in exc.value.dimension
    # a minute later the window has cleared
    reg.reserve(b, tokens=1, usd=0.0, model=None, request_id="later", now=1_000_000.0 + per_surrogate + 61)


def test_concurrent_reservations_never_exceed_cap(tmp_path):
    path = str(tmp_path / "gateway.db")
    reg = Registry(path)
    _, b = reg.issue("openai-main", "openai", "/p")
    cap = profile_for("openai").daily_tokens
    chunk = cap // 10  # 10 fit exactly; we race 40
    admitted = []
    lock = threading.Lock()

    def worker(i):
        r = Registry(path)
        try:
            # spread timestamps over separate minutes so only the token cap can refuse
            r.reserve(b, tokens=chunk, usd=0.0, model=None, request_id=f"c{i}", now=2_000_000.0 + i * 61)
            with lock:
                admitted.append(i)
        except BudgetExceeded:
            pass
        finally:
            r.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    tokens, _ = reg.daily_totals("openai-main", day="1970-01-24")  # day of ts 2_000_000
    assert tokens <= cap
    assert len(admitted) <= 10
    reg.close()


def test_alert_dedupe(reg):
    assert reg.alert_once("budget80", "budget80:openai-main:2026-10-24", "80% reached")
    assert not reg.alert_once("budget80", "budget80:openai-main:2026-10-24", "80% reached again")
    assert len(reg.pending_alerts()) == 1
    assert reg.acknowledge_alerts() == 1
    assert reg.pending_alerts() == []


def test_surrogate_detection_helpers():
    p = profile_for("anthropic")
    s = surrogate.generate(p)
    assert surrogate.looks_like_surrogate(s)
    assert not surrogate.looks_like_surrogate("sk-ant-api03-" + "x" * 40)
    text = f"ANTHROPIC_API_KEY={s}\nOTHER=sk-akc-{'y' * 43}\n"
    assert surrogate.find_candidates(text) == [s, "sk-akc-" + "y" * 43]
