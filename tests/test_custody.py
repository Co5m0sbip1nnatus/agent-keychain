"""Split custody end to end on one machine: an in-process custodian over
pinned TLS 1.3 mTLS, the helper daemon splitting a credential, the worker
reassembling it for one attempt, and the custodian refusing what its own
policy, epoch, replay protection or approval requirement does not allow."""
import asyncio
import base64
import json
import os
import socket
import threading
import time

import pytest

from agent_keychain.custody import certs, protocol as P
from agent_keychain.custody.client import CustodyClient, ensure_identity, identity_paths, save_custodian
from agent_keychain.custody.custodian import CustodianStore, CustodianServer
from agent_keychain.custody.share import split, combine
from agent_keychain.helper.client import HelperError
from tests.test_helper_daemon import daemon, Daemon, OWNER, SECRET  # noqa: F401


class Custodian:
    def __init__(self, tmp_path, monkeypatch):
        self.dir = tmp_path / "custodian"
        self.dir.mkdir()
        self.key, self.cert = str(self.dir / "c.key"), str(self.dir / "c.crt")
        self.fp = certs.generate_identity("custodian", self.key, self.cert)
        self.store = CustodianStore(str(self.dir / "custodian.db"))
        # helper identity (what the worker/daemon present)
        monkeypatch.setenv("AGENT_KEYCHAIN_CUSTODY_DIR", str(tmp_path / "custody"))
        self.helper_fp = ensure_identity()
        with open(identity_paths()[1]) as f:
            self.store.trust_peer(f.read(), "helper")          # pairing: custodian trusts the helper
        self.port = _free_port()
        self.server = CustodianServer(self.store, self.key, self.cert)
        self.ready = threading.Event()
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self._run, daemon=True).start()
        assert self.ready.wait(10)
        with open(self.cert) as f:
            self.entry = save_custodian(self.store.custodian_id, "127.0.0.1", self.port, f.read(), "test")

    def _run(self):
        asyncio.set_event_loop(self.loop)
        ready = asyncio.Event()
        self.task = self.loop.create_task(self.server.serve("127.0.0.1", self.port, ready=ready))

        async def w():
            await ready.wait()
            self.ready.set()
        self.loop.create_task(w())
        self.loop.run_forever()

    def stop(self):
        async def shutdown():
            self.task.cancel()
            try:
                await self.task
            except (asyncio.CancelledError, Exception):
                pass
            self.loop.stop()
        asyncio.run_coroutine_threadsafe(shutdown(), self.loop)

    def client(self) -> CustodyClient:
        return CustodyClient.for_custodian(self.store.custodian_id)


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def custodian(tmp_path, monkeypatch, daemon):
    c = Custodian(tmp_path, monkeypatch)
    yield c
    c.stop()


def test_split_then_worker_reassembles_only_within_custodian_policy(daemon, custodian, tmp_path):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "S" * 36, service_type="github")
    user = daemon.client()
    entry = user.call("split", name="gh", custodian=custodian.store.custodian_id)
    assert entry["split_custodian"] == custodian.store.custodian_id and entry["share_epoch"] == 1

    # the helper's stored value is now k1 (random hex), not the token
    from agent_keychain.vault.keychain_vault import KeychainVault
    with KeychainVault().retrieve("gh") as s:
        k1_hex = s.value.encode().decode()          # SecureString scrubs its own value on exit
    assert k1_hex != "ghp_" + "S" * 36 and len(bytes.fromhex(k1_hex)) == 40
    share = custodian.store.share(entry["split_credential_id"])
    assert combine(bytes.fromhex(k1_hex), bytes(share["k2"])) == b"ghp_" + b"S" * 36
    assert share["policy"]["allowed_domains"] == ["github.com", "githubusercontent.com"]
    assert share["policy"]["version"] == entry["version"]

    # the worker path: combine for an allowed request
    from agent_keychain.custody.combine import combine_for_request
    from agent_keychain.helper.proxy import _entry
    e = _entry(entry)
    with combine_for_request(e, k1_hex, "GET", "https://api.github.com/user", {}, b"", None) as s:
        assert s.value == "ghp_" + "S" * 36
    # ... and refusal for a host the custodian's own mirror does not allow
    with pytest.raises(P.CustodyError) as exc:
        combine_for_request(e, k1_hex, "GET", "https://evil.example/x", {}, b"", None)
    assert exc.value.code == "policy"
    log = custodian.store.log()
    assert {l["outcome"] for l in log} == {"released", "refused"}
    assert all("ghp_" not in json.dumps(l) for l in log)


def test_custodian_rejects_replay_epoch_and_digest_mismatch(daemon, custodian):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "R" * 36, service_type="github")
    entry = daemon.client().call("split", name="gh", custodian=custodian.store.custodian_id)
    from agent_keychain.helper import approval as A
    cid, ver = entry["split_credential_id"], entry["version"]
    client = custodian.client()
    url = "https://api.github.com/user"
    digest = A.digest(A.request_descriptor("gh", ver, "GET", url, {}, b""))
    req = dict(credential_id=cid, epoch=1, credential_version=ver, request_id="rid-1", nonce="n", expires=time.time() + 30,
               effective_request={"method": "GET", "url": url, "headers": {}, "body_b64": ""}, digest=digest)
    assert client.call("release", **req)["k2_hex"]
    with pytest.raises(P.CustodyError) as exc:
        client.call("release", **req)                                    # same request id
    assert exc.value.code == "replay"
    with pytest.raises(P.CustodyError) as exc:
        client.call("release", **{**req, "request_id": "rid-2", "epoch": 2})
    assert exc.value.code == "epoch_mismatch"
    with pytest.raises(P.CustodyError) as exc:
        client.call("release", **{**req, "request_id": "rid-3", "digest": "00" * 32})
    assert exc.value.code == "digest_mismatch"
    with pytest.raises(P.CustodyError) as exc:
        client.call("release", **{**req, "request_id": "rid-4", "credential_version": ver + 5})
    assert exc.value.code == "version_mismatch"


def test_custodian_requires_the_human_approval_it_can_verify(daemon, custodian, tmp_path):
    from agent_keychain.approvers.software import SoftwareApprover
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "P" * 36, service_type="github")
    approver = SoftwareApprover.generate(str(tmp_path / "ap.pem"))
    approver._confirm = lambda s: True
    rec = root.call("register_approver", label="demo", kind="software", public_key_pem=approver.public_key_pem())
    approver.approver_id = rec["id"]
    daemon.peer = OWNER
    user = daemon.client()
    user.call("set_approval_mode", name="gh", mode="per-request")
    entry = user.call("split", name="gh", custodian=custodian.store.custodian_id)
    assert custodian.store.approver(rec["id"]) is not None                 # approver mirrored to the custodian

    from agent_keychain.helper import approval as A
    url = "https://api.github.com/user"
    digest = A.digest(A.request_descriptor("gh", entry["version"], "GET", url, {}, b""))
    client = custodian.client()
    # without a proof: refused
    with pytest.raises(P.CustodyError) as exc:
        client.release(entry["split_credential_id"], 1, entry["version"], "GET", url, {}, b"", digest)
    assert exc.value.code == "approval_required"
    # with a genuine signed request statement for this exact digest: released
    stmt = A.Statement(kind="request", install=daemon.service.approvals.install_id, challenge="c" * 32, approver="*", credential="gh",
                       credential_version=entry["version"], digest=digest, summary="GET api.github.com /user",
                       issued=int(time.time()), expires=int(time.time()) + 60)
    sig = approver.sign(stmt.encode(), "")
    proof = {"statement_b64": base64.b64encode(stmt.encode()).decode(), "signature_b64": base64.b64encode(sig).decode(),
             "approver_id": approver.approver_id}
    assert client.release(entry["split_credential_id"], 1, entry["version"], "GET", url, {}, b"", digest, proof)
    # a statement for a different request does not transfer
    other = A.digest(A.request_descriptor("gh", entry["version"], "DELETE", url, {}, b""))
    with pytest.raises(P.CustodyError) as exc:
        client.release(entry["split_credential_id"], 1, entry["version"], "DELETE", url, {}, b"", other, proof)
    assert exc.value.code == "bad_approval"


def test_share_refresh_never_assembles_the_secret(daemon, custodian):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "Q" * 36, service_type="github")
    entry = daemon.client().call("split", name="gh", custodian=custodian.store.custodian_id)
    from agent_keychain.custody.share import mask, apply_mask
    from agent_keychain.vault.keychain_vault import KeychainVault
    v = KeychainVault()
    with v.retrieve("gh") as s:
        k1 = bytes.fromhex(s.value)                 # bytes object: independent of the scrubbed str
    r = mask(len(k1))
    client = custodian.client()
    staged = client.call("refresh_prepare", credential_id=entry["split_credential_id"], epoch=1, mask_hex=r.hex())["staged_epoch"]
    assert staged == 2
    client.call("refresh_commit", credential_id=entry["split_credential_id"], epoch=2)
    v.set_share_epoch("gh", 2, apply_mask(k1, r))
    with v.retrieve("gh") as s:
        k1b = bytes.fromhex(s.value)
    share = custodian.store.share(entry["split_credential_id"])
    assert share["epoch"] == 2 and k1b != k1
    assert combine(k1b, bytes(share["k2"])) == b"ghp_" + b"Q" * 36


def test_unpaired_client_cannot_even_connect(custodian, tmp_path):
    import ssl
    intruder_key, intruder_cert = str(tmp_path / "i.key"), str(tmp_path / "i.crt")
    certs.generate_identity("intruder", intruder_key, intruder_cert)
    client = CustodyClient("127.0.0.1", custodian.port, custodian.cert, key_path=intruder_key, cert_path=intruder_cert)
    with pytest.raises(P.CustodyError):
        client.hello()


def test_policy_changes_are_mirrored_to_the_custodian(daemon, custodian):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "M" * 36, service_type="github")
    user = daemon.client()
    entry = user.call("split", name="gh", custodian=custodian.store.custodian_id)
    user.call("set_scope", name="gh", allowed_methods=["GET"])
    share = custodian.store.share(entry["split_credential_id"])
    assert share["policy"]["allowed_methods"] == ["GET"] and share["policy"]["version"] == entry["version"] + 1


def test_gateway_surrogate_request_reassembles_a_split_credential(daemon, custodian, tmp_path, monkeypatch):
    """Third-party tool -> gateway -> worker fetches k2 from the custodian -> provider sees the whole key."""
    import ssl
    from aiohttp.test_utils import TestServer, TestClient
    from tests.test_gateway_server import FakeProvider, _write_cert, REAL_KEY
    from agent_keychain.gateway.server import Gateway
    from agent_keychain.gateway.registry import Registry

    cert, key = _write_cert(tmp_path)
    monkeypatch.setenv("AGENT_KEYCHAIN_CA_BUNDLE", cert)
    monkeypatch.setenv("PYTHONPATH", os.getcwd())
    root = daemon.client(as_root=True)
    root.call("store", name="anth", secret=REAL_KEY, service_type="anthropic")
    # the fake provider lives on loopback; the custodian checks the ACTUAL destination
    root.call("allow_domain", name="anth", allowed_domains=["127.0.0.1"])
    daemon.client().call("split", name="anth", custodian=custodian.store.custodian_id)
    issued = daemon.client(as_root=True).call("issue_surrogate", credential="anth", service_type="anthropic", source="/proj")

    async def main():
        provider = FakeProvider()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        upstream = TestServer(provider.app(), host="127.0.0.1")
        await upstream.start_server(ssl=ctx)
        origin = f"https://127.0.0.1:{upstream.port}"
        gw = Gateway(Registry(), daemon.service.vault, upstream_override={"anthropic": origin})
        client = TestClient(TestServer(gw.app(), host="127.0.0.1"))
        await client.start_server()
        try:
            r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []},
                                  headers={"x-api-key": issued["surrogate"], "content-type": "application/json"})
            text = await r.text()
            assert r.status == 200, text
            assert provider.requests[0]["headers"]["x-api-key"] == REAL_KEY      # whole key only at the provider
            assert REAL_KEY not in text
        finally:
            await client.close()
            await upstream.close()
    asyncio.run(main())
    assert any(l["outcome"] == "released" for l in custodian.store.log())


def test_per_request_proof_is_single_use_at_the_custodian(daemon, custodian, tmp_path):
    from agent_keychain.approvers.software import SoftwareApprover
    from agent_keychain.helper import approval as A
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "U" * 36, service_type="github")
    approver = SoftwareApprover.generate(str(tmp_path / "ap2.pem"))
    approver._confirm = lambda s: True
    rec = root.call("register_approver", label="demo", kind="software", public_key_pem=approver.public_key_pem())
    approver.approver_id = rec["id"]
    daemon.peer = OWNER
    user = daemon.client()
    user.call("set_approval_mode", name="gh", mode="per-request")
    entry = user.call("split", name="gh", custodian=custodian.store.custodian_id)
    url = "https://api.github.com/user"
    digest = A.digest(A.request_descriptor("gh", entry["version"], "GET", url, {}, b""))
    install = daemon.service.approvals.install_id
    stmt = A.Statement(kind="request", install=install, challenge="d" * 32, approver="*", credential="gh",
                       credential_version=entry["version"], digest=digest, summary="s", issued=int(time.time()),
                       expires=int(time.time()) + 60)
    sig = approver.sign(stmt.encode(), "")
    proof = {"statement_b64": base64.b64encode(stmt.encode()).decode(), "signature_b64": base64.b64encode(sig).decode(),
             "approver_id": approver.approver_id}
    client = custodian.client()
    assert client.release(entry["split_credential_id"], 1, entry["version"], "GET", url, {}, b"", digest, proof)
    with pytest.raises(P.CustodyError) as exc:               # same human approval, fresh request id: refused
        client.release(entry["split_credential_id"], 1, entry["version"], "GET", url, {}, b"", digest, proof)
    assert exc.value.code == "approval_used"
    # a statement from another installation is refused even if the key is enrolled
    foreign = A.Statement(**{**stmt.__dict__, "install": "other", "challenge": "e" * 32})
    fsig = approver.sign(foreign.encode(), "")
    fproof = {"statement_b64": base64.b64encode(foreign.encode()).decode(), "signature_b64": base64.b64encode(fsig).decode(),
              "approver_id": approver.approver_id}
    with pytest.raises(P.CustodyError) as exc:
        client.release(entry["split_credential_id"], 1, entry["version"], "GET", url, {}, b"", digest, fproof)
    assert exc.value.code == "bad_approval"
    # revoking the approver propagates
    daemon.client(as_root=True).call("revoke_approver", approver_id=approver.approver_id)
    assert custodian.store.approver(approver.approver_id) is None


def test_rotating_a_split_credential_resplits(daemon, custodian):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "V" * 36, service_type="github")
    entry = daemon.client().call("split", name="gh", custodian=custodian.store.custodian_id)
    assert daemon.client(as_root=True).call("rotate", name="gh", new_secret="ghp_" + "W" * 36) is True
    after = daemon.client().call("get", name="gh")
    assert after["share_epoch"] == 2 and after["split_custodian"] == custodian.store.custodian_id
    from agent_keychain.vault.keychain_vault import KeychainVault
    with KeychainVault().retrieve("gh") as s:
        k1 = bytes.fromhex(s.value)
    share = custodian.store.share(entry["split_credential_id"])
    assert share["epoch"] == 2 and combine(k1, bytes(share["k2"])) == b"ghp_" + b"W" * 36
    assert share["policy"]["version"] == after["version"]
    # the new whole value was never written to the local store
    import json as _json
    raw = _json.loads(open(os.environ["AGENT_KEYCHAIN_STORE"]).read())
    assert "ghp_" not in raw["gh"]


def test_refresh_is_idempotent_and_abortable(daemon, custodian):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "X" * 36, service_type="github")
    entry = daemon.client().call("split", name="gh", custodian=custodian.store.custodian_id)
    from agent_keychain.custody.share import mask
    cid = entry["split_credential_id"]
    client = custodian.client()
    r1, r2 = mask(40), mask(40)
    assert client.call("refresh_prepare", credential_id=cid, epoch=1, mask_hex=r1.hex())["staged_epoch"] == 2
    assert client.call("refresh_prepare", credential_id=cid, epoch=1, mask_hex=r1.hex())["staged_epoch"] == 2  # retry ok
    with pytest.raises(P.CustodyError) as exc:
        client.call("refresh_prepare", credential_id=cid, epoch=1, mask_hex=r2.hex())                  # different mask
    assert exc.value.code == "refresh_in_progress"
    client.call("refresh_commit", credential_id=cid, epoch=2)
    client.call("refresh_commit", credential_id=cid, epoch=2)                                           # idempotent
    share = custodian.store.share(cid)
    assert share["epoch"] == 2 and share["prev_epoch"] == 1
    # a helper still at epoch 1 is served during the grace period, then can abort back
    from agent_keychain.helper import approval as A
    url = "https://api.github.com/user"
    digest = A.digest(A.request_descriptor("gh", entry["version"], "GET", url, {}, b""))
    assert client.release(cid, 1, entry["version"], "GET", url, {}, b"", digest)
    client.call("refresh_abort", credential_id=cid)
    assert custodian.store.share(cid)["epoch"] == 1


def test_zero_rpm_mirror_blocks_releases(daemon, custodian):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "Y" * 36, service_type="github", rate_limit_per_min=0)
    entry = daemon.client().call("split", name="gh", custodian=custodian.store.custodian_id)
    from agent_keychain.helper import approval as A
    url = "https://api.github.com/user"
    digest = A.digest(A.request_descriptor("gh", entry["version"], "GET", url, {}, b""))
    with pytest.raises(P.CustodyError) as exc:
        custodian.client().release(entry["split_credential_id"], 1, entry["version"], "GET", url, {}, b"", digest)
    assert exc.value.code == "rate_limited"


def test_service_refresh_and_grace_semantics(daemon, custodian):
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "Z" * 36, service_type="github")
    user = daemon.client()
    entry = user.call("split", name="gh", custodian=custodian.store.custodian_id)
    assert user.call("custody_refresh", name="gh")["epoch"] == 2
    share = custodian.store.share(entry["split_credential_id"])
    assert share["epoch"] == 2 and share["prev_k2"] is None            # acked: old share retired immediately
    from agent_keychain.vault.keychain_vault import KeychainVault
    with KeychainVault().retrieve("gh") as s:
        k1 = bytes.fromhex(s.value)
    assert combine(k1, bytes(share["k2"])) == b"ghp_" + b"Z" * 36
    # grace is bounded in time when there is no ack
    from agent_keychain.custody import custodian as C
    from agent_keychain.helper import approval as A
    client = custodian.client()
    r = os.urandom(40)
    client.call("refresh_prepare", credential_id=entry["split_credential_id"], epoch=2, mask_hex=r.hex())
    client.call("refresh_commit", credential_id=entry["split_credential_id"], epoch=3)
    url = "https://api.github.com/user"
    version = user.call("get", name="gh")["version"]
    digest = A.digest(A.request_descriptor("gh", version, "GET", url, {}, b""))
    assert client.release(entry["split_credential_id"], 2, version, "GET", url, {}, b"", digest)   # within grace
    custodian.store._conn.execute("UPDATE shares SET prev_at = prev_at - ? WHERE credential_id = ?",
                                  (C.PREV_GRACE_SECONDS + 1, entry["split_credential_id"]))
    with pytest.raises(P.CustodyError) as exc:
        client.release(entry["split_credential_id"], 2, version, "GET", url, {}, b"", digest)       # grace over
    assert exc.value.code == "epoch_mismatch"


def test_pending_revocation_blocks_release_until_delivered(daemon, custodian, tmp_path):
    from agent_keychain.approvers.software import SoftwareApprover
    root = daemon.client(as_root=True)
    root.call("store", name="gh", secret="ghp_" + "A" * 36, service_type="github")
    approver = SoftwareApprover.generate(str(tmp_path / "ap3.pem"))
    rec = root.call("register_approver", label="demo", kind="software", public_key_pem=approver.public_key_pem())
    daemon.peer = OWNER
    entry = daemon.client().call("split", name="gh", custodian=custodian.store.custodian_id)
    # simulate a revocation that could not reach the custodian
    daemon.service.registry.custody_pending_add(custodian.store.custodian_id, "approver_revoke", {"approver_id": rec["id"]})
    from agent_keychain.custody.combine import combine_for_request
    from agent_keychain.helper.proxy import _entry
    from agent_keychain.vault.keychain_vault import KeychainVault
    with KeychainVault().retrieve("gh") as s:
        k1_hex = s.value.encode().decode()
    # the worker drains the pending revocation first; the custodian then no longer trusts the key
    with combine_for_request(_entry(entry), k1_hex, "GET", "https://api.github.com/user", {}, b"", None) as sec:
        assert sec.value == "ghp_" + "A" * 36
    assert custodian.store.approver(rec["id"]) is None
    assert daemon.service.registry.custody_pending() == []
    # an undeliverable op (unreachable custodian) refuses the release
    daemon.service.registry.custody_pending_add("nonexistent-custodian", "approver_revoke", {"approver_id": "x"})
    from agent_keychain.custody.protocol import CustodyError
    from agent_keychain.custody.combine import drain_pending
    with pytest.raises(CustodyError):
        drain_pending("nonexistent-custodian")
