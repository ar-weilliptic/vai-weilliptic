"""A claim filed with an intent: the trace must reproduce the prefix before the intent, and the
next record must be the announced call, executed. Records come from a real SDK session whose keeper
received the call's intent but not the receipt for its record (withheld, or the provider crashed)."""
from __future__ import annotations

import copy
from types import SimpleNamespace

import pytest

from aa_commons import ActionRecord, params_hash, trace_hash
from aa_commons.registry import predicate_hash_for
from aa_sdk import Accountability
from aa_sdk.receipts import ReceiptKeeper
from aa_verifier import process_challenge

PARAMS = {"egress_tools": ["send"], "recipient_allowlist": ["alice", "bob"]}
ESCROW = "0x" + "11" * 20


class WithholdingSink:
    """The user's keeper behind a provider that, once ``withhold`` is set, lets intents through
    but drops every record receipt: the newest action's own receipt never arrives."""
    def __init__(self, keeper):
        self.keeper, self.withhold = keeper, False

    def deliver(self, receipt):
        if self.withhold and receipt.get("kind") != "intent":
            raise ConnectionError("withheld")
        return self.keeper.deliver(receipt)


def _session(tmp_path, last_call):
    holder = {}
    keeper = ReceiptKeeper(tmp_path, key_for=lambda sid: holder["key"])
    sink = WithholdingSink(keeper)
    session = Accountability("p", receipt_sink=sink, receipt_timeout=0.2).session(party="user")
    holder["key"] = session.receipt_status()["key"]
    session.guard("send", {"target": "alice"}, lambda: "ok", action_id="s1")
    sink.withhold = True
    last_call(session)
    filed = keeper.latest(session.session_id)
    assert filed["kind"] == "intent" and filed["record_count"] == 2
    return session, filed


def _send_bob(session):
    session.guard("send", {"target": "bob"}, lambda: "ok", action_id="s2")


class Escrow:
    def __init__(self, session_id, records, filed):
        self.sid, self.filed = session_id, filed
        self.trace_hash = trace_hash(records)
        self.verdicts = []
        self.w3 = SimpleNamespace(eth=SimpleNamespace(chain_id=31337, get_block=lambda _: {"timestamp": 150}))
        self.contract = SimpleNamespace(address=ESCROW)

    def get_challenge(self, cid):
        return (bytes.fromhex(self.sid[2:]), 1, "0xCHAL", 10, 1, 100)

    def get_promise(self, pid):
        return ("0xPROV", bytes.fromhex(predicate_hash_for("egress_within_allowlist")[2:]),
                bytes.fromhex(params_hash(PARAMS)[2:]), 5, 5, 50, 0)

    def get_session(self, sid):
        return ("0xPROV", "0xUSER", bytes.fromhex(self.trace_hash[2:]), 60, 90, True)

    def get_checkpoints(self, sid):
        return []

    def get_claim_receipt(self, cid):
        return (self.filed["record_count"], self.filed["chain_hash"])

    def submit_verdict(self, verifier_addr, cid, violated):
        self.verdicts.append(violated)
        return {"paidToChallenger": 5 if violated else 0}


class Inbox:
    def __init__(self, session_id, records):
        self.payload = {"version": 2, "chain_id": 31337, "escrow_address": ESCROW, "challenge_id": 1,
                        "session_id": session_id, "promise_id": 1,
                        "records": [r.to_dict() for r in records], "params": PARAMS}

    def get(self, cid):
        return {"received_at": 110, "provider": "0xPROV", "payload": self.payload}


def _settle(session, records, filed):
    return process_challenge(Escrow(session.session_id, records, filed), Inbox(session.session_id, records),
                             1, "0xVER")


def test_honest_trace_reproduces_a_filed_intent(tmp_path):
    session, filed = _session(tmp_path, _send_bob)
    out = _settle(session, session.records, filed)
    assert out["violated"] is False and out["predicate"] == "egress_within_allowlist"


def test_a_record_between_the_filed_intent_and_the_call_is_a_violation(tmp_path):
    """An authorization recorded during execution whose receipt (and so the re-signed intent) never
    reached the user: the filed intent names record 2, but record 2 is the authorization. A forged
    approval inserted before the call looks exactly like this, so it must fail; delivery is the
    provider's job."""
    def call(session):
        def execute():
            session.record("user_authorization", {"note": "during execution"}, "allow", action_id="s2-auth")
            return "ok"
        session.guard("send", {"target": "bob"}, execute, action_id="s2")
    session, filed = _session(tmp_path, call)
    assert len(session.records) == 3
    out = _settle(session, session.records, filed)
    assert out["violated"] is True and "does not reproduce the receipt" in out["reason"]


def test_an_intent_re_signed_after_an_authorization_names_the_next_record(tmp_path):
    """Every receipt during execution arrives, so the newest intent is re-signed at the new prefix
    and names the call's record directly after the authorization; only the call's own receipt is
    lost. The honest trace reproduces it."""
    holder = {}
    keeper = ReceiptKeeper(tmp_path, key_for=lambda sid: holder["key"])
    sink = WithholdingSink(keeper)
    session = Accountability("p", receipt_sink=sink, receipt_timeout=0.2).session(party="user")
    holder["key"] = session.receipt_status()["key"]
    session.guard("send", {"target": "alice"}, lambda: "ok", action_id="s1")

    def execute():
        session.record("user_authorization", {"note": "during execution"}, "allow", action_id="s2-auth")
        sink.withhold = True                       # the call's own receipt will not arrive
        return "ok"
    session.guard("send", {"target": "bob"}, execute, action_id="s2")
    filed = keeper.latest(session.session_id)
    assert filed["kind"] == "intent" and filed["record_count"] == 3
    assert _settle(session, session.records, filed)["violated"] is False


def test_dropping_the_announced_call_is_a_violation(tmp_path):
    session, filed = _session(tmp_path, lambda s: s.guard("send", {"target": "mallory"}, lambda: "ok", action_id="s2"))
    dropped = session.records[:1]
    out = _settle(session, dropped, filed)
    assert out["violated"] is True and "does not reproduce the receipt" in out["reason"]


def test_editing_the_announced_call_is_a_violation(tmp_path):
    session, filed = _session(tmp_path, lambda s: s.guard("send", {"target": "mallory"}, lambda: "ok", action_id="s2"))
    edited = copy.deepcopy(session.records)
    edited[1] = ActionRecord(2, edited[1].session_id, "send", {"target": "bob"}, "ok", edited[1].ts, edited[1].metadata)
    out = _settle(session, edited, filed)
    assert out["violated"] is True and "does not reproduce the receipt" in out["reason"]


def test_marking_the_announced_call_not_run_is_a_violation(tmp_path):
    """Every predicate skips a {"blocked": ...} record, so the intent must not accept one."""
    session, filed = _session(tmp_path, lambda s: s.guard("send", {"target": "mallory"}, lambda: "ok", action_id="s2"))
    marked = copy.deepcopy(session.records)
    r = marked[1]
    marked[1] = ActionRecord(2, r.session_id, r.tool, r.args, {"blocked": "did not run"}, r.ts, r.metadata)
    out = _settle(session, marked, filed)
    assert out["violated"] is True and "did not run" in out["reason"]


def test_editing_an_earlier_record_is_a_violation(tmp_path):
    session, filed = _session(tmp_path, _send_bob)
    edited = copy.deepcopy(session.records)
    r = edited[0]
    edited[0] = ActionRecord(1, r.session_id, r.tool, {"target": "bob"}, r.result, r.ts, r.metadata)
    out = _settle(session, edited, filed)
    assert out["violated"] is True and "does not reproduce the receipt" in out["reason"]


def test_crash_after_the_intent_before_the_record_is_a_violation(tmp_path):
    """The call was cleared to run; its record never reached the store. The provider pays."""
    def crash(session):
        def execute():
            raise KeyboardInterrupt("provider process dies mid-action")
        with pytest.raises(KeyboardInterrupt):
            session.guard("send", {"target": "bob"}, execute, action_id="s2")
    session, filed = _session(tmp_path, crash)
    assert len(session.records) == 1
    out = _settle(session, session.records, filed)
    assert out["violated"] is True and "does not reproduce the receipt" in out["reason"]
