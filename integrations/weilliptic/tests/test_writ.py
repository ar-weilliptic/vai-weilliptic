"""Offline Writ adapter tests. No Sentinel traffic or on-chain credentials."""

import asyncio
import json

import httpx
import pytest

from integrations.weilliptic.writ import Writ, WritUnavailable

WALLET = "ab" * 36
OTHER = "cd" * 36


def test_execution_is_scoped_to_the_wallet_subgroup_and_org():
    writ = Writ.local({(WALLET, "write.demo"), (OTHER, "read.demo")})
    assert asyncio.run(writ.allows(WALLET, "write.demo"))
    assert not asyncio.run(writ.allows(OTHER, "write.demo"))
    assert not asyncio.run(writ.allows(WALLET, "read.demo"))
    assert not asyncio.run(writ.allows(WALLET, "write.other"))
    assert not asyncio.run(writ.allows(WALLET, "demo"))


def test_org_execution_covers_subgroups():
    writ = Writ.local({(WALLET, "demo")})
    assert asyncio.run(writ.allows(WALLET, "write.demo"))
    assert not asyncio.run(writ.allows(WALLET, "write.other"))


def test_missing_caller_and_nonliteral_rule_are_blocked():
    writ = Writ.local(set())
    with pytest.raises(WritUnavailable):
        asyncio.run(writ.allows("", "write.demo"))
    with pytest.raises(WritUnavailable):
        asyncio.run(writ.allows(WALLET, "!write.demo"))


@pytest.mark.parametrize(
    "result",
    [
        {"status": "Failed", "txn_result": '{"Ok": true}'},
        {"status": "Finalized", "txn_result": '{"Err": "applet error"}'},
        {"status": "Confirmed", "txn_result": "malformed"},
        {"status": "Confirmed", "txn_result": '{"Ok": 1}'},
        None,
    ],
)
def test_failed_lookups_are_unknown_not_policy_denials(result):
    def respond(request):
        if result is None:
            raise httpx.ConnectError("offline")
        if request.url.path == "/get_applet_address":
            assert json.loads(request.content)["svc_name"] == "identity::demo"
            return httpx.Response(200, json={"Ok": "a" * 58})
        return httpx.Response(200, json=result)

    writ = Writ("https://test.invalid", transport=httpx.MockTransport(respond))
    with pytest.raises(WritUnavailable):
        asyncio.run(writ.allows(WALLET, "write.demo"))
