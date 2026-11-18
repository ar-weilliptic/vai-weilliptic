"""Record chain, signed receipts, the user's receipt keeper, and the SDK's acknowledgment rule."""
import copy

import pytest
from fastapi.testclient import TestClient

from aa_commons import ActionRecord
from aa_commons.receipts import (check_filed_receipt, chain_hash, chain_start, chain_step, intent_digest,
                                 record_digest, record_intent_digest)
from aa_sdk import Accountability, ReceiptsUnacknowledged
from aa_sdk.receipts import (LocalReceiptSink, ReceiptKeeper, ReceiptRejected, ReceiptSigner,
                             create_keeper_app, receipt_signer)

SID = "0x" + "ab" * 32
ESCROW = "0x" + "12" * 20


def _records(n, sid=SID):
    return [ActionRecord(i, sid, "send", {"target": f"r{i}"}, "ok", i) for i in range(1, n + 1)]


# ── record chain ──────────────────────────────────────────────────────────────

def test_chain_covers_every_record_before_it():
    records = _records(5)
    h5 = chain_hash(records, SID, 5)
    dropped = [r for r in records if r.seq != 3]
    with pytest.raises(ValueError):
        chain_hash(dropped, SID, 5)                                  # fewer records than the receipt
    renumbered = [ActionRecord(i, SID, r.tool, r.args, r.result, r.ts)
                  for i, r in enumerate(dropped + [ActionRecord(9, SID, "noop", {}, "ok", 9)], 1)]
    assert chain_hash(renumbered, SID, 5) != h5                      # same length, record 3 replaced
    edited = copy.deepcopy(records)
    edited[4] = ActionRecord(5, SID, "send", {"target": "someone else"}, "ok", 5)
    assert chain_hash(edited, SID, 5) != h5                          # last record edited
    assert chain_hash(records + _records(7)[5:], SID, 5) == h5       # appending later records is fine


def test_chain_is_bound_to_its_session():
    other = "0x" + "cd" * 32
    assert chain_start(SID) != chain_start(other)
    with pytest.raises(ValueError):
        chain_hash(_records(2), other, 2)                            # records of another session


# ── signer and keeper ─────────────────────────────────────────────────────────

def _signer_and_keeper(tmp_path):
    signer = ReceiptSigner(31337, ESCROW, SID)
    keeper = ReceiptKeeper(tmp_path, key_for=lambda sid: signer.address, chain_id=31337, escrow_address=ESCROW)
    return signer, keeper


def test_keeper_keeps_only_the_newest_valid_receipt(tmp_path):
    signer, keeper = _signer_and_keeper(tmp_path)
    receipts = [signer.next(r.seq, record_digest(r)) for r in _records(3)]
    for receipt in receipts:
        assert keeper.deliver(receipt) == receipt["record_count"]
    assert keeper.latest(SID) == receipts[-1]
    assert receipts[-1]["chain_hash"] == chain_hash(_records(3), SID, 3)
    assert receipt_signer(receipts[-1]) == signer.address
    assert keeper.deliver(receipts[-1]) == 3                         # retransmission is acknowledged again


def test_keeper_rejects_forgery_gaps_and_broken_links(tmp_path):
    signer, keeper = _signer_and_keeper(tmp_path)
    records = _records(3)
    first = signer.next(1, record_digest(records[0]))
    second = signer.next(2, record_digest(records[1]))
    third = signer.next(3, record_digest(records[2]))

    forger = ReceiptSigner(31337, ESCROW, SID)                      # a key the user made up
    with pytest.raises(ReceiptRejected, match="registered key"):
        keeper.deliver(forger.next(1, record_digest(records[0])))
    edited = dict(first, chain_hash="0x" + "00" * 32)
    with pytest.raises(ReceiptRejected, match="registered key"):     # any edit breaks the signature
        keeper.deliver(edited)
    with pytest.raises(ReceiptRejected, match="gap"):
        keeper.deliver(second)
    keeper.deliver(first)
    with pytest.raises(ReceiptRejected, match="gap"):
        keeper.deliver(third)
    wrong_link = dict(second, record_digest="0x" + "11" * 32)        # signature fine, link broken
    with pytest.raises(ReceiptRejected, match="does not extend"):
        keeper.deliver(wrong_link)
    other_chain = ReceiptKeeper(tmp_path / "x", key_for=lambda sid: signer.address, chain_id=1)
    with pytest.raises(ReceiptRejected, match="another chain"):
        other_chain.deliver(first)


def test_keeper_http_app(tmp_path):
    signer, keeper = _signer_and_keeper(tmp_path)
    client = TestClient(create_keeper_app(keeper))
    receipt = signer.next(1, record_digest(_records(1)[0]))
    assert client.post("/receipts", json=receipt).json() == {"ack": 1}
    assert client.get(f"/sessions/{SID}/receipt").json() == receipt
    assert client.post("/receipts", json=dict(receipt, record_count=2)).status_code == 400


# ── the SDK's rule: no next action until every receipt is acknowledged ────────

class FlakyKeeper:
    """A keeper sink the test can switch off, as a provider blocking delivery would."""
    def __init__(self, keeper):
        self.keeper, self.up, self.calls = keeper, True, 0

    def deliver(self, receipt):
        self.calls += 1
        if not self.up:
            raise ConnectionError("keeper unreachable")
        return self.keeper.deliver(receipt)


def _session(tmp_path, up=True, timeout=0.3):
    holder = {}
    keeper = ReceiptKeeper(tmp_path, key_for=lambda sid: holder["key"])
    sink = FlakyKeeper(keeper)
    sink.up = up
    acc = Accountability("p", receipt_sink=sink, receipt_timeout=timeout)
    session = acc.session(party="user")
    holder["key"] = session.receipt_status()["key"]
    return session, sink, keeper


def test_each_record_is_receipted_and_acknowledged(tmp_path):
    session, sink, keeper = _session(tmp_path)
    for target in ("alice", "bob", "carol"):
        session.guard("send", {"target": target}, lambda: "ok")
    assert session.receipt_status() == {"enabled": True, "key": session.receipt_status()["key"],
                                        "issued": 3, "acknowledged": 3, "pending": 0}
    assert keeper.latest(session.session_id)["chain_hash"] == chain_hash(session.records, session.session_id, 3)
    assert len(session.receipt_timings) == 3


def test_unacknowledged_receipt_stops_the_next_action(tmp_path):
    session, sink, keeper = _session(tmp_path)
    session.guard("send", {"target": "alice"}, lambda: "ok")
    sink.up = False
    session.record("note", {"text": "outside effect"}, "ok")        # observed, receipt pending
    ran = []
    with pytest.raises(ReceiptsUnacknowledged):
        session.guard("send", {"target": "bob"}, lambda: ran.append(1) or "ok")
    assert ran == [], "the action did not run"
    assert session.receipt_status()["pending"] == 1
    sink.up = True
    session.guard("send", {"target": "bob"}, lambda: ran.append(1) or "ok")   # delivery resumes first
    assert ran == [1]
    assert keeper.latest(session.session_id)["record_count"] == 3


def test_session_without_receipts_is_unchanged():
    acc = Accountability("p")
    session = acc.session(party="user")
    session.guard("send", {"target": "alice"}, lambda: "ok")
    assert session.receipt_status()["enabled"] is False


# ── audit regressions ─────────────────────────────────────────────────────────

def test_receipt_covers_the_json_form_the_store_keeps(tmp_path):
    """A non-string key hashes differently once round-tripped: the SDK must sign the stored form."""
    import json as _json
    from aa_commons.ids import canonical_bytes
    session, sink, keeper = _session(tmp_path)
    session.guard("lookup", {"ids": (3, 1)}, lambda: {2: "a", 10: "b", True: "c"})
    stored = [_json.loads(canonical_bytes(r.to_dict())) for r in session.records]   # the store's copy
    assert keeper.latest(session.session_id)["chain_hash"] == chain_hash(stored, session.session_id, 1)
    assert session.records[0].result == {"10": "b", "2": "a", "true": "c"}


class FlakyStore:
    def __init__(self):
        self.up, self.records = True, {}

    def append_record(self, session_id, record):
        if not self.up:
            raise ConnectionError("store down")
        self.records.setdefault(session_id, []).append(record)

    def get_records(self, session_id):
        return list(self.records.get(session_id, []))


def test_receipts_do_not_wait_for_the_store(tmp_path):
    """A store outage does not hold back receipts or stop the agent: keeping the records is the
    provider's job, so a record the store never receives is the provider's loss at adjudication."""
    holder = {}
    keeper = ReceiptKeeper(tmp_path, key_for=lambda sid: holder["key"])
    store = FlakyStore()
    acc = Accountability("p", store=store, receipt_sink=FlakyKeeper(keeper), receipt_timeout=0.2)
    session = acc.session(party="user")
    holder["key"] = session.receipt_status()["key"]
    session.guard("send", {"target": "alice"}, lambda: "ok")
    store.up = False
    session.record("note", {"text": "while the store is down"}, "ok")
    assert keeper.latest(session.session_id)["record_count"] == 2, "receipt 2 is delivered anyway"
    ran = []
    session.guard("send", {"target": "bob"}, lambda: ran.append(1) or "ok")
    assert ran == [1] and keeper.latest(session.session_id)["record_count"] == 3
    assert [r["seq"] for r in store.records[session.session_id]] == [1]
    newest = keeper.latest(session.session_id)
    with pytest.raises(ValueError):                     # the stored trace is short of the receipt
        chain_hash(store.records[session.session_id], session.session_id, newest["record_count"])
    store.up = True
    session.guard("send", {"target": "carol"}, lambda: "ok")   # the backlog ships on recovery
    stored = store.records[session.session_id]
    assert [r["seq"] for r in stored] == [1, 2, 3, 4]
    assert chain_hash(stored, session.session_id, 4) == keeper.latest(session.session_id)["chain_hash"]


def test_keeper_rejects_malformed_fields(tmp_path):
    signer, keeper = _signer_and_keeper(tmp_path)
    good = signer.next(1, record_digest(_records(1)[0]))
    for field, value in (("session_id", SID + " "), ("chain_hash", "0x12"), ("record_digest", 5),
                         ("escrow_address", "0xzz"), ("signature", "0x00"), ("chain_id", "31337")):
        with pytest.raises(ReceiptRejected):
            keeper.deliver(dict(good, **{field: value}))


def test_signing_failure_does_not_advance_the_chain(monkeypatch):
    signer = ReceiptSigner(31337, ESCROW, SID)
    before = signer._value
    monkeypatch.setattr(signer._account, "sign_message", lambda *_: (_ for _ in ()).throw(RuntimeError("hsm")))
    with pytest.raises(RuntimeError):
        signer.next(1, record_digest(_records(1)[0]))
    assert signer._value == before


def test_openclaw_gate_refuses_while_receipts_are_unacknowledged(tmp_path, monkeypatch):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "integrations" / "openclaw"))
    import aa_openclaw
    holder = {}
    keeper = ReceiptKeeper(tmp_path, key_for=lambda sid: holder["key"])
    sink = FlakyKeeper(keeper)
    monkeypatch.setattr(aa_openclaw, "sink_from_env", lambda chain: sink)
    _, session = aa_openclaw.begin_session("user", native_session_id="gate-test")
    holder["key"] = session.receipt_status()["key"]
    sink.up = False
    aa_openclaw.record_action("write", {"path": "workspace/a"}, "ok", native_session_id="gate-test")
    with pytest.raises(ReceiptsUnacknowledged):
        aa_openclaw.require_receipts("gate-test", timeout=0.2)
    sink.up = True
    assert aa_openclaw.require_receipts("gate-test", timeout=0.2)["acknowledged"] == 1
    aa_openclaw._sessions.pop("gate-test", None)


# ── intents: the call is announced before it runs ─────────────────────────────

def _value_after(records, sid, count, digest):
    previous = chain_start(sid) if count == 0 else bytes.fromhex(chain_hash(records, sid, count)[2:])
    return "0x" + chain_step(previous, digest).hex()


def test_intent_digest_before_the_call_equals_the_one_from_its_record(tmp_path):
    """Hashed in the JSON form the record keeps: a tuple and non-string keys round-trip first."""
    import json as _json
    from aa_commons.ids import canonical_bytes
    args = {"ids": (3, 1), "by": {2: "a", 10: "b"}}
    before = intent_digest("lookup", args, {"action_id": "a1", "native": "x"})
    session, sink, keeper = _session(tmp_path)
    session.guard("lookup", args, lambda: "ok", action_id="a1", metadata={"native": "x"})
    stored = _json.loads(canonical_bytes(session.records[0].to_dict()))          # the store's copy
    assert record_intent_digest(session.records[0]) == before == record_intent_digest(stored)
    assert intent_digest("lookup", args) != before                               # identity is bound
    assert intent_digest("lookup", dict(args, ids=(1, 3)), {"action_id": "a1"}) != before
    assert keeper.intents(session.session_id) == {}, "the record resolved the intent"
    assert session.intent_timings and len(session.receipt_timings) == 1


def test_identity_is_the_action_id_else_the_event_id():
    assert intent_digest("t", {}, {"action_id": "a", "event_id": "e1"}) == \
        intent_digest("t", {}, {"action_id": "a", "event_id": "e2"})             # OpenClaw: new event id
    assert intent_digest("t", {}, {"event_id": "e1"}) != intent_digest("t", {}, {"event_id": "e2"})


class IntentRefusingKeeper(FlakyKeeper):
    """Delivers record receipts; refuses intents while ``refuse`` is set (``lose_ack``: the keeper
    keeps the intent but its acknowledgment never comes back)."""
    def __init__(self, keeper):
        super().__init__(keeper)
        self.refuse, self.lose_ack = False, False

    def deliver(self, receipt):
        if receipt.get("kind") == "intent" and (self.refuse or self.lose_ack):
            if self.lose_ack:
                self.keeper.deliver(receipt)
            raise ConnectionError("intent not acknowledged")
        return super().deliver(receipt)


def _intent_session(tmp_path, timeout=0.2):
    holder = {}
    keeper = ReceiptKeeper(tmp_path, key_for=lambda sid: holder["key"])
    sink = IntentRefusingKeeper(keeper)
    session = Accountability("p", receipt_sink=sink, receipt_timeout=timeout).session(party="user")
    holder["key"] = session.receipt_status()["key"]
    return session, sink, keeper


def test_action_does_not_run_until_the_keeper_acknowledges_its_intent(tmp_path):
    session, sink, keeper = _intent_session(tmp_path)
    session.guard("send", {"target": "alice"}, lambda: "ok")
    sink.refuse = True
    ran = []
    with pytest.raises(ReceiptsUnacknowledged, match="intent"):
        session.guard("send", {"target": "bob"}, lambda: ran.append(1) or "ok", action_id="b1", event_id="e1")
    assert ran == [], "the action did not run"
    withdrawn = session.records[-1]
    assert withdrawn.result["blocked"] and withdrawn.metadata == {"action_id": "b1", "event_id": "e1"}
    assert session._intents == [], "the nonexecution record resolved the intent"
    sink.refuse = False
    session.guard("send", {"target": "bob"}, lambda: ran.append(1) or "ok", action_id="b1", event_id="e1")
    assert ran == [1], "the same invocation identity can be retried"
    with pytest.raises(ValueError, match="already used"):
        session.guard("send", {"target": "bob"}, lambda: "ok", action_id="b1")
    assert keeper.intents(session.session_id) == {}
    assert keeper.latest(session.session_id)["record_count"] == 3
    assert session.receipt_status()["acknowledged"] == 3


def test_an_intent_kept_despite_a_lost_ack_is_resolved_by_the_nonexecution_record(tmp_path):
    session, sink, keeper = _intent_session(tmp_path)
    sink.lose_ack = True
    with pytest.raises(ReceiptsUnacknowledged):
        session.guard("send", {"target": "bob"}, lambda: "ok", action_id="b1")
    held = keeper.latest(session.session_id)
    assert held["kind"] == "intent" and held["record_count"] == 1
    # Filed now, the intent finds only the record saying the call did not run: a violation.
    with pytest.raises(ValueError, match="did not run"):
        check_filed_receipt(session.records, session.session_id, 1, held["chain_hash"])
    sink.lose_ack = False
    session.require_receipts_acknowledged()      # the nonexecution record's receipt resolves it
    assert keeper.intents(session.session_id) == {}
    assert keeper.latest(session.session_id)["record_count"] == 1


def test_authorization_during_execution_rebinds_the_outstanding_intent(tmp_path):
    session, sink, keeper = _session(tmp_path)
    sid = session.session_id
    session.guard("read", {"path": "a"}, lambda: "x")
    during = {}

    def execute():
        session.record_authorization(event_id="auth-1", action_id="d1", request_id="q1", tool="delete",
                                     args={"path": "a"}, decision="allow", scope="once", authority="human")
        during["latest"] = keeper.latest(sid)
        return "deleted"

    session.guard("delete", {"path": "a"}, execute, action_id="d1")
    intent = during["latest"]
    digest = intent_digest("delete", {"path": "a"}, {"action_id": "d1"})
    assert intent["kind"] == "intent" and intent["record_count"] == 3, "re-signed after the authorization"
    assert intent["chain_hash"] == _value_after(session.records, sid, 2, digest)
    assert check_filed_receipt(session.records, sid, 3, intent["chain_hash"]) == "intent"
    latest = keeper.latest(sid)
    assert "kind" not in latest and latest["record_count"] == 3 and keeper.intents(sid) == {}
    assert latest["chain_hash"] == chain_hash(session.records, sid, 3)
    assert session.receipt_status()["pending"] == 0


def test_concurrent_records_rebind_every_outstanding_intent(tmp_path):
    """Two announced calls in flight: each new record is followed by both intents re-signed."""
    session, sink, keeper = _session(tmp_path)
    sid = session.session_id
    session.announce("write", {"path": "a"}, action_id="w1")
    session.announce("write", {"path": "b"}, action_id="w2")
    assert len(keeper.intents(sid)) == 2
    session.record("write", {"path": "a"}, "ok", action_id="w1")
    kept = keeper.intents(sid)
    assert [i["record_count"] for i in kept.values()] == [2]
    assert keeper.latest(sid)["intent_digest"] == "0x" + intent_digest("write", {"path": "b"}, {"action_id": "w2"}).hex()
    session.record("write", {"path": "b"}, "ok", action_id="w2")
    assert keeper.intents(sid) == {} and keeper.latest(sid)["record_count"] == 2


def test_keeper_checks_intents_against_the_kept_receipt(tmp_path):
    signer, keeper = _signer_and_keeper(tmp_path)
    records = _records(2)
    keeper.deliver(signer.next(1, record_digest(records[0])))
    digest = intent_digest("send", {"target": "r2"})
    early = signer.intent(1, digest)
    with pytest.raises(ReceiptRejected, match="does not follow"):
        keeper.deliver(early)                                     # not at the kept prefix
    intent = signer.intent(2, digest)
    with pytest.raises(ReceiptRejected, match="does not extend"):
        keeper.deliver(dict(intent, intent_digest="0x" + "11" * 32))   # signature fine, link broken
    with pytest.raises(ReceiptRejected, match="registered key"):
        keeper.deliver(ReceiptSigner(31337, ESCROW, SID).intent(2, digest))   # a made-up key
    with pytest.raises(ReceiptRejected, match="version-1 intent"):
        keeper.deliver(dict(intent, extra=1))
    assert keeper.deliver(intent) == 2 and keeper.deliver(intent) == 2   # retransmission
    assert keeper.latest(SID) == intent
    assert keeper.latest_record_receipt(SID)["record_count"] == 1
    resolving = dict(signer.next(2, record_digest(records[1])), resolves=intent["intent_digest"])
    assert keeper.deliver(resolving) == 2
    assert keeper.latest(SID) == {k: v for k, v in resolving.items() if k != "resolves"}
    assert keeper.deliver(resolving) == 2                         # retransmission with its hint


def test_keeper_http_app_takes_intents(tmp_path):
    signer, keeper = _signer_and_keeper(tmp_path)
    client = TestClient(create_keeper_app(keeper))
    intent = signer.intent(1, intent_digest("send", {"target": "r1"}))
    assert client.post("/receipts", json=intent).json() == {"ack": 1}
    assert client.get(f"/sessions/{SID}/receipt").json() == intent
    assert client.post("/receipts", json=dict(intent, record_count=2)).status_code == 400


def test_sessions_without_receipts_announce_nothing():
    session = Accountability("p").session(party="user")
    assert session.announce("send", {"target": "alice"}) is None
    session.guard("send", {"target": "alice"}, lambda: "ok", action_id="a1")
    assert session._intents == [] and session._pending_receipts == [] and session.intent_timings == []


def test_openclaw_gate_announces_the_started_invocation(tmp_path, monkeypatch):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "integrations" / "openclaw"))
    import aa_openclaw
    holder = {}
    keeper = ReceiptKeeper(tmp_path, key_for=lambda sid: holder["key"])
    sink = IntentRefusingKeeper(keeper)
    monkeypatch.setattr(aa_openclaw, "sink_from_env", lambda chain: sink)
    _, session = aa_openclaw.begin_session("user", native_session_id="intent-test")
    holder["key"] = session.receipt_status()["key"]
    try:
        def event(phase, aid, **fields):
            return dict(native_session_id="intent-test", action_id=aid, event_id=f"{aid}:{phase}", phase=phase,
                        tool="write", args={"path": "workspace/a", "n": (1, 2)}, **fields)
        with pytest.raises(ValueError, match="execution start"):
            aa_openclaw.require_receipts("intent-test", timeout=0.2, action_id="a1")
        aa_openclaw.observe(event("execution_started", "a1"))
        aa_openclaw.require_receipts("intent-test", timeout=0.2, action_id="a1")
        held = keeper.latest(session.session_id)
        assert held["kind"] == "intent"
        aa_openclaw.observe(event("execution_completed", "a1", result={"ok": True}))
        assert keeper.intents(session.session_id) == {}, "the completion record reproduced the intent"
        assert check_filed_receipt(session.records, session.session_id, 1, held["chain_hash"]) == "intent"
        aa_openclaw.observe(event("execution_started", "a2"))
        sink.refuse = True
        with pytest.raises(ReceiptsUnacknowledged):
            aa_openclaw.require_receipts("intent-test", timeout=0.2, action_id="a2")
        sink.refuse = False
        aa_openclaw.require_receipts("intent-test", timeout=0.2, action_id="a2")   # the retried gate
        aa_openclaw.observe(event("execution_completed", "a2", result={"ok": True}))
        assert keeper.intents(session.session_id) == {}
        assert [r.result for r in session.records][1]["blocked"]
    finally:
        aa_openclaw._sessions.pop("intent-test", None)
