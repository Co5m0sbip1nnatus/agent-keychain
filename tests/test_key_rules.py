"""Where, how and how often a key may be used can be changed after it is
stored. A change that only takes away applies at once; one that allows more
needs the human (root, or a signed approval)."""
from types import SimpleNamespace

import pytest

from agent_keychain.helper import authz
from agent_keychain.helper.client import HelperError
from agent_keychain.vault.keychain_vault import KeychainVault
from tests.test_helper_daemon import daemon, OWNER  # noqa: F401
from tests.test_ui_server import env, run, AUTH  # noqa: F401

VALUE = "tok_" + "A1b2C3d4" * 5


def _entry(domains=(), rate=None):
    return SimpleNamespace(allowed_domains=list(domains), rate_limit_per_min=rate)


@pytest.mark.parametrize("current, new, widens", [
    (["github.com"], ["api.github.com"], False),                 # a part of what was allowed
    (["api.github.com", "uploads.github.com"], ["api.github.com"], False),
    (["api.github.com"], ["api.github.com", "API.GitHub.com."], False),      # the same thing written differently
    (["api.github.com"], [], False),                             # nothing at all
    (["api.github.com"], ["github.com"], True),                  # the whole domain is more than one host of it
    (["api.github.com"], ["api.github.com", "example.com"], True),
    (["api.github.com"], ["evilapi.github.com.example.com"], True),
    (["api.github.com"], ["*"], True),
    (["*"], ["api.github.com"], False),
    ([], ["api.github.com"], True),                              # from nothing to something
    (["github.com"], ["*.github.com"], False),
    (["api.github.com"], "api.github.com", True),                # not a list: never waved through
    (["api.github.com"], ["not a host"], True),
])
def test_which_domain_changes_allow_more(current, new, widens):
    assert authz.domains_widen({"allowed_domains": new}, _entry(current)) is widens


@pytest.mark.parametrize("current, new, widens", [
    (None, 60, False), (None, None, False), (60, 30, False), (60, 60, False),
    (60, 120, True), (60, None, True), (60, 0, True), (60, -1, True), (60, "10", True), (60, True, True),
])
def test_which_rate_changes_allow_more(current, new, widens):
    assert authz.rate_widens({"per_minute": new}, _entry(rate=current)) is widens


def test_helper_lets_the_user_narrow_and_refuses_to_widen(daemon):
    root = daemon.client(as_root=True)
    root.call("store", name="svc", secret=VALUE, service_type="generic",
              allowed_domains=["api.example.com", "files.example.com"])
    daemon.peer = OWNER
    user = daemon.client()
    assert user.call("set_domains", name="svc", allowed_domains=["api.example.com"]) is True       # removed one
    assert user.call("get", name="svc")["allowed_domains"] == ["api.example.com"]
    with pytest.raises(HelperError) as denied:
        user.call("set_domains", name="svc", allowed_domains=["api.example.com", "files.example.com"])   # back again
    assert denied.value.status == 403 and user.call("get", name="svc")["allowed_domains"] == ["api.example.com"]
    with pytest.raises(HelperError):
        user.call("set_domains", name="svc", allowed_domains=["*"])
    assert user.call("set_rate_limit", name="svc", per_minute=30) is True                          # a first limit
    assert user.call("set_rate_limit", name="svc", per_minute=10) is True                          # lower
    for more in (20, None, 0):
        with pytest.raises(HelperError):
            user.call("set_rate_limit", name="svc", per_minute=more)
    got = user.call("get", name="svc")
    assert got["rate_limit_per_min"] == 10 and got["version"] >= 4
    assert daemon.client(as_root=True).call("set_rate_limit", name="svc", per_minute=None) is True
    daemon.peer = OWNER
    assert user.call("get", name="svc")["rate_limit_per_min"] is None
    with pytest.raises(HelperError) as bad:
        daemon.client(as_root=True).call("set_domains", name="svc", allowed_domains=["has space.example.com"])
    assert bad.value.code == "bad_args"


def test_app_changes_one_rule_at_a_time(env):
    KeychainVault().store("svc", VALUE, "generic", allowed_domains=["api.example.com"])

    async def scenario(c):
        async def put(body):
            r = await c.put("/api/keys/svc/rules", headers=AUTH, json=body)
            return r.status, await r.json()
        results = [
            await put({"allowed_domains": ["api.example.com", "Files.Example.com"]}),
            await put({"allowed_methods": ["get", "POST"]}),
            await put({"allowed_paths": ["/v1/*"]}),
            await put({"rate_limit_per_min": 60}),
            await put({"rate_limit_per_min": None}),
        ]
        bad = [
            await put({"allowed_domains": []}),                                   # would block everything: use the switch
            await put({"allowed_domains": ["*"]}),
            await put({"allowed_methods": ["FETCH"]}),
            await put({"allowed_paths": ["no-slash"]}),
            await put({"rate_limit_per_min": 0}),
            await put({"allowed_methods": ["GET"], "allowed_paths": ["/x"]}),     # two rules in one request
            await put({}),
        ]
        missing = await c.put("/api/keys/nope/rules", headers=AUTH, json={"rate_limit_per_min": 5})
        return results, bad, missing.status
    results, bad, missing = run(scenario)
    assert [s for s, _ in results] == [200] * 5 and VALUE not in str(results)
    assert [s for s, _ in bad] == [400] * 7 and missing == 404
    assert "switch it off" in bad[0][1]["error"]
    entry = KeychainVault().get("svc")
    assert entry.allowed_domains == ["api.example.com", "files.example.com"]
    assert entry.allowed_methods == ["GET", "POST"] and entry.allowed_paths == ["/v1/*"]
    assert entry.rate_limit_per_min is None


def test_read_only_app_cannot_change_rules(env):
    KeychainVault().store("svc", VALUE, "generic", allowed_domains=["api.example.com"])

    async def scenario(c):
        return (await c.put("/api/keys/svc/rules", headers=AUTH, json={"rate_limit_per_min": 5})).status
    assert run(scenario, read_only=True) == 403


def test_a_split_credentials_default_limit_is_the_one_a_new_limit_is_compared_with():
    """With no limit written down, the custodian of a split credential applies
    the service's default. A number above that is a raise, not a first limit."""
    from agent_keychain.gateway.profiles import profile_for, limits_for
    from agent_keychain.vault.keychain_vault import CredentialEntry
    import time
    whole = CredentialEntry(name="oa", service_type="openai", created_at=time.time())
    split = CredentialEntry(name="oa", service_type="openai", created_at=time.time())
    split.split_custodian = "custodian-1"
    default = limits_for(profile_for("openai"), split).rpm_per_credential
    assert default and authz.rate_widens({"per_minute": default + 1}, split) is True
    assert authz.rate_widens({"per_minute": default}, split) is False
    assert authz.rate_widens({"per_minute": None}, split) is True
    assert authz.rate_widens({"per_minute": default + 1}, whole) is False          # nothing enforces a default here
    # a split credential of a service with no profile gets the custodian's own default
    from agent_keychain.custody.custodian import DEFAULT_RPM
    plain = CredentialEntry(name="x", service_type="generic", created_at=time.time())
    plain.split_custodian = "custodian-1"
    assert authz.rate_widens({"per_minute": DEFAULT_RPM + 1}, plain) is True
    assert authz.rate_widens({"per_minute": DEFAULT_RPM}, plain) is False
    # a written-down limit of 0 lets nothing through: any number is more
    plain.rate_limit_per_min = 0
    assert authz.rate_widens({"per_minute": 1}, plain) is True
    plain.rate_limit_per_min = 40
    assert authz.rate_widens({"per_minute": 40}, plain) is False and authz.rate_widens({"per_minute": 41}, plain) is True
    assert authz.rate_widens({"per_minute": 0}, plain) is True


def test_the_approval_prompt_says_what_will_be_allowed():
    from agent_keychain.helper import approval as A
    assert A.change_summary("set_rate_limit", {"name": "gh", "per_minute": None}) == \
        'set_rate_limit: remove the rate limit of "gh"; it may then make any number of requests'
    assert A.change_summary("set_rate_limit", {"name": "gh", "per_minute": 120}) == \
        'set_rate_limit: let "gh" make up to 120 requests a minute'
    assert A.change_summary("set_domains", {"name": "gh", "allowed_domains": ["api.github.com", "*"]}) == \
        'set_domains: "gh" may be sent to: api.github.com, *'
    with pytest.raises(A.ApprovalError):
        A.change_summary("set_domains", {"name": "gh", "allowed_domains": [f"host-number-{i}.example.com" for i in range(20)]})
    with pytest.raises(A.ApprovalError):                           # a prompt nobody could read in full is not offered
        A.change_summary("set_rate_limit", {"name": "k" * 500, "per_minute": 5})


def test_two_narrowing_changes_at_once_cannot_add_up_to_a_wider_one(daemon):
    """Each is judged and applied in one step. Judged together against the
    same starting point and applied in turn, the second would raise what the
    first had just lowered."""
    import threading
    root = daemon.client(as_root=True)
    root.call("store", name="svc", secret=VALUE, service_type="generic", allowed_domains=["api.example.com"])
    daemon.peer = OWNER
    outcomes = []

    def set_limit(n):
        try:
            outcomes.append((n, daemon.client().call("set_rate_limit", name="svc", per_minute=n)))
        except HelperError as exc:
            outcomes.append((n, exc.code))
    for _ in range(15):
        daemon.client(as_root=True).call("set_rate_limit", name="svc", per_minute=None)
        daemon.peer = OWNER
        outcomes.clear()
        threads = [threading.Thread(target=set_limit, args=(n,)) for n in (30, 60)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        final = daemon.client().call("get", name="svc")["rate_limit_per_min"]
        allowed = dict(outcomes)
        # whichever went first set the limit; the other was then a raise (refused) or a lowering (applied)
        assert final == 30 or (final == 60 and allowed[30] == "forbidden"), (final, outcomes)
