"""End to end on Anvil: receipts bind records at action time; claims are funded in filing order.

The provider's SDK signs a receipt for every record and the user's keeper keeps the newest one.
A provider that drops a violating record and commits the shorter trace escapes a claim filed
without a receipt, and loses one filed with it, including when it withheld that record's own
receipt and the claim carries the call's intent instead. The contract's receipt digest matches the
Python one byte for byte. Self-claims cannot take an earlier user's set-aside payout.
"""
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from web3 import Web3

from aa_commons import trace_hash
from aa_commons.receipts import receipt_digest
from aa_sdk import Accountability, HttpStore
from aa_sdk.chain import EscrowClient
from aa_sdk.evidence import EvidenceClient, UnlockedSigner, create_envelope
from aa_sdk.receipts import LocalReceiptSink, ReceiptKeeper
from aa_verifier import process_challenge
from aa_verifier.inbox import EvidenceInbox, create_app

ROOT = Path(__file__).resolve().parents[3]
ARTIFACT = ROOT / "contracts" / "out" / "Escrow.sol" / "Escrow.json"
PARAMS = {"egress_tools": ["send"], "recipient_allowlist": ["alice"]}
PAYOUT = 10**15
BOND = 10**14


@pytest.fixture
def chain(tmp_path):
    binary = shutil.which("anvil")
    if not binary or not ARTIFACT.exists():
        pytest.skip("Anvil and the built Escrow artifact (forge build) are required")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    child = subprocess.Popen([binary, "--host", "127.0.0.1", "--port", str(port), "--silent"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        w3 = Web3(Web3.HTTPProvider(f"http://127.0.0.1:{port}", request_kwargs={"timeout": 5}))
        deadline = time.monotonic() + 10
        while not w3.is_connected() and time.monotonic() < deadline:
            time.sleep(0.05)
        deployer, provider, user, verifier, sybil = w3.eth.accounts[:5]
        escrow = EscrowClient.deploy(w3, str(ARTIFACT), deployer, verifier)
        inbox = EvidenceInbox(tmp_path / "inbox.sqlite", w3.eth.chain_id, escrow.contract.address)
        http = TestClient(create_app(escrow, inbox))
        keeper = ReceiptKeeper(tmp_path / "receipts", key_for=escrow.get_session_key,
                               chain_id=w3.eth.chain_id, escrow_address=escrow.contract.address)
        acc = Accountability("provider", chain=escrow, provider_addr=provider,
                             receipt_sink=LocalReceiptSink(keeper))
        pid = acc.register_promise("egress_within_allowlist", PARAMS, PAYOUT, reserve_wei=PAYOUT)
        yield dict(w3=w3, escrow=escrow, inbox=inbox, http=http, keeper=keeper, acc=acc, pid=pid,
                   provider=provider, user=user, verifier=verifier, sybil=sybil)
    finally:
        child.terminate()
        child.wait(timeout=5)


def _deliver(c, cid, records):
    client = EvidenceClient("http://127.0.0.1", session=c["http"])
    client.submit(create_envelope(c["escrow"], cid, [r.to_dict() for r in records], PARAMS,
                                  UnlockedSigner(c["w3"], c["provider"])))


def _violating_session(c):
    session = c["acc"].session(party=c["user"])
    session.guard("send", {"target": "alice"}, lambda: "ok")
    session.guard("send", {"target": "mallory"}, lambda: "ok")     # the violation
    session.guard("send", {"target": "alice"}, lambda: "ok")
    return session


def test_contract_receipt_digest_matches_python(chain):
    c = chain
    sid, h = "0x" + "ab" * 32, "0x" + "cd" * 32
    onchain = c["escrow"].contract.functions.receiptDigest(bytes.fromhex(sid[2:]), 7, bytes.fromhex(h[2:])).call()
    assert onchain == receipt_digest(c["w3"].eth.chain_id, c["escrow"].contract.address, sid, 7, h)


def test_dropped_record_escapes_without_a_receipt_and_is_caught_with_one(chain):
    c = chain
    session = _violating_session(c)
    assert session.receipt_status()["acknowledged"] == 3
    receipt = c["keeper"].latest(session.session_id)
    assert receipt["record_count"] == 3
    # The provider drops the violating record and commits the shorter trace itself.
    from aa_commons import ActionRecord
    kept = [ActionRecord(i, r.session_id, r.tool, r.args, r.result, r.ts)
            for i, r in enumerate([r for r in session.records if r.seq != 2], 1)]
    c["escrow"].commit_trace(c["provider"], session.session_id, trace_hash(kept))

    # Without the receipt, the shortened trace satisfies the promise: the drop works.
    plain = c["escrow"].challenge(c["user"], session.session_id, c["pid"], BOND)
    _deliver(c, plain, kept)
    result = process_challenge(c["escrow"], c["inbox"], plain, c["verifier"])
    assert result["violated"] is False


def test_claim_with_the_receipt_rules_the_drop_a_violation(chain):
    c = chain
    session = _violating_session(c)
    receipt = c["keeper"].latest(session.session_id)
    from aa_commons import ActionRecord
    kept = [ActionRecord(i, r.session_id, r.tool, r.args, r.result, r.ts)
            for i, r in enumerate([r for r in session.records if r.seq != 2], 1)]
    c["escrow"].commit_trace(c["provider"], session.session_id, trace_hash(kept))

    cid = c["escrow"].challenge(c["user"], session.session_id, c["pid"], BOND, receipt=receipt)
    assert c["escrow"].get_claim_receipt(cid) == (3, receipt["chain_hash"])
    _deliver(c, cid, kept)
    before = c["w3"].eth.get_balance(c["user"])
    result = process_challenge(c["escrow"], c["inbox"], cid, c["verifier"])
    assert result["violated"] is True
    assert "does not reproduce the receipt" in result["reason"]
    assert c["w3"].eth.get_balance(c["user"]) == before + PAYOUT + BOND


def test_honest_trace_reproduces_the_receipt(chain):
    c = chain
    session = c["acc"].session(party=c["user"])
    session.guard("send", {"target": "alice"}, lambda: "ok")
    session.guard("send", {"target": "alice"}, lambda: "ok")
    session.end()
    receipt = c["keeper"].latest(session.session_id)
    cid = c["escrow"].challenge(c["user"], session.session_id, c["pid"], BOND, receipt=receipt)
    _deliver(c, cid, session.records)
    assert process_challenge(c["escrow"], c["inbox"], cid, c["verifier"])["violated"] is False


def test_edited_receipt_is_refused_at_filing(chain):
    c = chain
    session = _violating_session(c)
    session.end()
    receipt = dict(c["keeper"].latest(session.session_id), record_count=2)
    with pytest.raises(Exception, match="bad receipt signature|revert"):
        c["escrow"].challenge(c["user"], session.session_id, c["pid"], BOND, receipt=receipt)


def test_self_claims_wait_behind_an_earlier_user_claim(chain):
    c = chain
    user_session = _violating_session(c)
    user_session.end()
    user_claim = c["escrow"].challenge(c["user"], user_session.session_id, c["pid"], BOND,
                                       receipt=c["keeper"].latest(user_session.session_id))
    assert c["escrow"].claim_funded(user_claim)
    self_claims = []
    for _ in range(2):                                              # provider-controlled party
        own = c["acc"].session(party=c["sybil"])
        own.guard("send", {"target": "mallory"}, lambda: "ok")
        own.end()
        self_claims.append(c["escrow"].challenge(c["sybil"], own.session_id, c["pid"], BOND))
        _deliver(c, self_claims[-1], own.records)
    for cid in self_claims:
        assert process_challenge(c["escrow"], c["inbox"], cid, c["verifier"])["violated"] is True
    assert c["escrow"].claimable_of(c["sybil"]) == 2 * BOND, "self-claims are owed behind the user; only bonds return"
    _deliver(c, user_claim, user_session.records)
    before = c["w3"].eth.get_balance(c["user"])
    assert process_challenge(c["escrow"], c["inbox"], user_claim, c["verifier"])["violated"] is True
    assert c["w3"].eth.get_balance(c["user"]) == before + PAYOUT + BOND


def test_honest_trace_through_the_real_store_reproduces_the_receipt(chain, tmp_path):
    """Records go through the HTTP store (JSON round trip, int keys in a result); the evidence is
    the store's copy; the committed trace reproduces the user's receipt."""
    c = chain
    token = secrets.token_urlsafe(32)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = {**os.environ, "STORE_DB": str(tmp_path / "store.sqlite"), "STORE_TOKEN": token}
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(port)],
                            cwd=ROOT / "packages" / "store", env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        store = HttpStore(f"http://127.0.0.1:{port}", token=token)
        deadline = time.monotonic() + 15
        while True:
            try:
                store.inventory()
                break
            except Exception:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.1)
        class RefuseIntents:
            def __init__(self, sink):
                self.sink, self.refuse = sink, False

            def deliver(self, receipt):
                if self.refuse and receipt.get("kind") == "intent":
                    raise ConnectionError("keeper briefly unreachable")
                return self.sink.deliver(receipt)

        sink = RefuseIntents(c["acc"].receipt_sink)
        acc = Accountability("provider", store=store, chain=c["escrow"], provider_addr=c["provider"],
                             receipt_sink=sink, receipt_timeout=0.3)
        pid = acc.register_promise("egress_within_allowlist", PARAMS, PAYOUT, reserve_wei=PAYOUT)
        session = acc.session(party=c["user"])
        session.guard("send", {"target": "alice"}, lambda: {2: "x", 10: "y"})
        sink.refuse = True
        with pytest.raises(Exception, match="intent"):          # refused, recorded as not run
            session.guard("send", {"target": "alice"}, lambda: "ok", event_id="e2")
        sink.refuse = False
        session.guard("send", {"target": "alice"}, lambda: "ok", event_id="e2")   # the retry
        session.end()
        assert [r.get("metadata", {}).get("event_id") for r in store.get_records(session.session_id)] == [None, "e2", "e2"]
        receipt = c["keeper"].latest(session.session_id)
        assert receipt["record_count"] == 3
        cid = c["escrow"].challenge(c["user"], session.session_id, pid, BOND, receipt=receipt)
        stored = store.get_records(session.session_id)
        client = EvidenceClient("http://127.0.0.1", session=c["http"])
        client.submit(create_envelope(c["escrow"], cid, stored, PARAMS, UnlockedSigner(c["w3"], c["provider"])))
        assert process_challenge(c["escrow"], c["inbox"], cid, c["verifier"])["violated"] is False
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_intent_for_a_withheld_last_action_is_filed_and_binds_it(chain):
    """The provider lets the intent through and withholds the violating record's receipt: its agent
    stops, but the user's keeper holds the intent. Filed through challengeWithReceipt, it rules
    the dropped record a violation; the honest trace is judged on its merits."""
    c = chain

    class Withholding:
        def __init__(self, sink):
            self.sink, self.on = sink, False

        def deliver(self, receipt):
            if self.on and receipt.get("kind") != "intent":
                raise ConnectionError("withheld")
            return self.sink.deliver(receipt)

    sink = Withholding(LocalReceiptSink(c["keeper"]))
    acc = Accountability("provider", chain=c["escrow"], provider_addr=c["provider"], receipt_sink=sink,
                         receipt_timeout=0.3)
    pid = acc.register_promise("egress_within_allowlist", PARAMS, PAYOUT, reserve_wei=2 * PAYOUT)
    session = acc.session(party=c["user"])
    session.guard("send", {"target": "alice"}, lambda: "ok")
    sink.on = True
    session.guard("send", {"target": "mallory"}, lambda: "ok")     # the violation; its receipt withheld
    with pytest.raises(Exception, match="not acknowledged"):
        session.guard("send", {"target": "alice"}, lambda: "ok")   # the agent stops
    intent = c["keeper"].latest(session.session_id)
    assert intent["kind"] == "intent" and intent["record_count"] == 2
    kept = session.records[:1]                                      # drop the violating record
    c["escrow"].commit_trace(c["provider"], session.session_id, trace_hash(kept))
    cid = c["escrow"].challenge(c["user"], session.session_id, pid, BOND, receipt=intent)
    assert c["escrow"].get_claim_receipt(cid) == (2, intent["chain_hash"])
    _deliver(c, cid, kept)
    result = process_challenge(c["escrow"], c["inbox"], cid, c["verifier"])
    assert result["violated"] is True and "does not reproduce the receipt" in result["reason"]

    honest = acc.session(party=c["user"])
    sink.on = False
    honest.guard("send", {"target": "alice"}, lambda: "ok")
    sink.on = True
    honest.guard("send", {"target": "alice"}, lambda: "ok")
    filed = c["keeper"].latest(honest.session_id)
    assert filed["kind"] == "intent"
    honest.end()
    cid = c["escrow"].challenge(c["user"], honest.session_id, pid, BOND, receipt=filed)
    _deliver(c, cid, honest.records)
    assert process_challenge(c["escrow"], c["inbox"], cid, c["verifier"])["violated"] is False
