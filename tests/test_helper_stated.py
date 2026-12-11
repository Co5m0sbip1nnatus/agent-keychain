"""What an agent says about a request (why, from where) on its way into the
audit log: redacted whole, bounded as written, and never at the expense of
what was observed."""

import json

from agent_keychain.audit import audit_log
from agent_keychain.helper import service as service_module
from agent_keychain.helper.client import HelperClient, HelperError
from agent_keychain.vault.keychain_vault import fingerprint

STORED = "zz-" + "Q7" * 20          # stands in for a stored key; not a real credential


class _Vault:
    def reload(self):
        pass

    def secret_fingerprints(self):
        digest, length = fingerprint(STORED)
        return [(digest, length, "run")]


class _Service:
    vault = _Vault()
    stated = service_module.HelperService.stated


def test_a_stored_key_is_taken_out_even_across_the_cut_and_across_lines():
    said = _Service().stated("x" * 190 + " " + STORED + " and more", None)
    assert STORED[:8] not in said["purpose"] and len(said["purpose"]) <= service_module.MAX_PURPOSE
    said = _Service().stated("deploy\n" + STORED + "\nnow", "~/p/" + STORED)
    assert STORED not in json.dumps(said)
    assert "\n" not in said["purpose"]


def test_what_is_kept_is_bounded_by_its_size_in_the_log():
    said = _Service().stated("\U0001F600" * 500, "\U0001F600" * 500)
    assert len(json.dumps(said["purpose"])) <= 2 * service_module.MAX_PURPOSE
    assert len(json.dumps(said["project"])) <= 2 * service_module.MAX_PROJECT
    peer = {"uid": 501, "pid": 7, "exe": "x" * 200, "chain": ["x" * 200] * 5, "procs": [[7, 1]] * 5}
    assert len(json.dumps({"peer": peer, **said})) <= audit_log.MAX_EXTRA_BYTES     # the peer stays in the record


def test_nothing_is_kept_when_it_cannot_be_checked_or_is_not_a_sentence():
    class Broken(_Service):
        class vault:
            @staticmethod
            def reload():
                raise OSError("vault unreadable")
    assert Broken().stated("why", "~/p") == {}
    assert _Service().stated("x" * 5000, None) == {}
    assert _Service().stated(None, 7) == {}
    assert _Service().stated("   \n ", "") == {}


def test_an_older_helper_is_asked_again_without_the_new_fields(monkeypatch):
    calls = []

    def call(self, op, **args):
        calls.append(args)
        if "purpose" in args or "project" in args:
            raise HelperError("bad_args", "invalid arguments for http_request")
        return {"text": "Status: 200"}

    monkeypatch.setattr(HelperClient, "call", call)
    client = HelperClient("/nonexistent.sock")
    assert client.http_request("k", "https://example.com", purpose="List PRs", project="~/p") == "Status: 200"
    assert len(calls) == 2 and "purpose" not in calls[1]

    def refuse(self, op, **args):
        raise HelperError("forbidden", "no")

    monkeypatch.setattr(HelperClient, "call", refuse)
    try:
        client.http_request("k", "https://example.com", purpose="List PRs")
    except HelperError as exc:
        assert exc.code == "forbidden"          # any other refusal is final: no second attempt
    else:
        raise AssertionError("a refusal must not be retried")
