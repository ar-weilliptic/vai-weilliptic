"""Offline publisher tests. No account registration or network access."""

import asyncio
from copy import deepcopy
from hashlib import sha3_256

import pytest

from integrations.weilliptic.identity import new_wallet
from integrations.weilliptic.stream import LocalStream, _entry_hash, verify_stream


def test_publishers_and_payloads_round_trip():
    s = LocalStream("demo")
    agent, tool = new_wallet(), new_wallet()
    handoff, decision = {"to": "worker"}, {"allowed": False}
    asyncio.run(s.publish(agent, handoff))
    asyncio.run(s.publish(tool, decision))
    assert verify_stream(s.records, s.topic, s.head) == [
        (agent.get_address(), handoff),
        (tool.get_address(), decision),
    ]
    with pytest.raises(ValueError):
        verify_stream(s.records, "another-topic", s.head)
    with pytest.raises(ValueError):
        verify_stream(s.records[:-1], s.topic, s.head)
    with pytest.raises(ValueError):
        verify_stream(s.records[::-1], s.topic, s.head)
    with pytest.raises(ValueError):
        verify_stream([], s.topic, s.head)


def test_sdk_signature_checked_before_append(monkeypatch):
    s, wallet = LocalStream("demo"), new_wallet()
    original_sign = wallet.sign
    monkeypatch.setattr(type(wallet), "sign", lambda self, data: original_sign(b"other request"))
    with pytest.raises(ValueError, match="signature"):
        asyncio.run(s.publish(wallet, {"kind": "handoff"}))
    assert not s.records


def test_untrusted_export_cannot_rewrite_a_retained_head():
    s = LocalStream("demo")
    asyncio.run(s.publish(new_wallet(), {"event": "handoff"}))
    asyncio.run(s.publish(new_wallet(), {"allowed": False}))
    head = s.head
    forged = deepcopy(s.records)
    forged[0]["payload"]["Inline"] = '{"event":"different"}'
    with pytest.raises(ValueError, match="digest"):
        verify_stream(forged, s.topic, head)

    # Recompute all affected hashes, including the unchanged successor.
    forged[0]["payload_hash"] = sha3_256(forged[0]["payload"]["Inline"].encode()).hexdigest()
    forged[0]["entry_hash"] = _entry_hash(forged[0])
    forged[1]["prev_entry_hash"] = forged[0]["entry_hash"]
    forged[1]["entry_hash"] = _entry_hash(forged[1])
    # A claimant-supplied replacement checkpoint would let the forgery through.
    assert verify_stream(forged, s.topic, forged[-1]["entry_hash"])[0][1] == {"event": "different"}
    with pytest.raises(ValueError, match="retained head"):
        verify_stream(forged, s.topic, head)


def test_v1_wire_vector():
    # Independently calculated with Node crypto from the Rust hash field order.
    record = {
        "topic": "vai-test",
        "seq": 0,
        "payload": {"Inline": '{"event":"handoff"}'},
        "payload_hash": "96d3b20d755b002ba4716cb8c586ff5e27e6a76f0757ed0a7b1987a585c6f13e",
        "publisher": "00000000" + "1" * 64,
        "txn_id": "local-tx",
        "block_height": 42,
        "block_timestamp": "2000-01-01T00:00:00Z",
        "prev_entry_hash": "d416e8f1a590be061c5562b959de81bc223174bd9820929ed22ef9a833833b2a",
        "entry_hash": "274702253f774039673ed1acf4aab5aa5892cf04129255ebe5d19b4a8c0cdd9e",
    }
    assert verify_stream([record], record["topic"], record["entry_hash"]) == [
        (record["publisher"], {"event": "handoff"})
    ]
    for key, value in [
        ("publisher", "someone-else"),
        ("seq", False),
        ("block_height", -1),
        ("txn_id", "different"),
        ("payload", {"Reference": {}}),
    ]:
        with pytest.raises(ValueError):
            verify_stream([{**record, key: value}], record["topic"], record["entry_hash"])
