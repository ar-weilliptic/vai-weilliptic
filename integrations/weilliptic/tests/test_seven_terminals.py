"""Check the PTY audit against fresh, in-process claims. No terminal or RPC server."""

import json
import socket

import pytest
from aa_sdk.evidence import evidence_deadline

from integrations.weilliptic import promise, seven_agent, seven_terminals
from integrations.weilliptic.identity import new_wallet
from integrations.weilliptic.protocol import ROLES, SCOPE
from integrations.weilliptic.settlement import BOND, PAYOUT, LocalVAI


def capture(root, signed):
    """Format the actual escrow and verifier results as the upstream services print them."""
    pins, wallets = {}, {}
    output = [""] * 5
    with LocalVAI() as vai:
        pid = vai.register("action_within_declared_scope", SCOPE)
        if signed:
            wallets = {role: new_wallet() for role in ROLES}
            pins = {role: wallet.get_address() for role, wallet in wallets.items()}
            pid = vai.register(promise.SPEC_ID, {"source": "stream", "pins": pins})
        for case in seven_agent.CASES:
            target = "private/note" if case == "outside" else "workspace/note"
            session = vai.open()
            if signed:
                store, _, _ = seven_agent.integrated(session, case, target, wallets, pins)
            else:
                store, _, _ = seven_agent.baseline(session, case, target)
            commitment = session.end()
            verdict = vai.claim(session, pid, withhold=case == "withheld")
            cid = verdict["challenge_id"]
            receipt = vai.keeper.latest(session.session_id)
            assert vai.escrow.get_claim_receipt(cid) == (len(session.records), receipt["chain_hash"])
            status = {2: "Valid", 3: "Invalid"}[vai.escrow.get_challenge(cid)[4]]
            output[2] += (
                f"with the keeper's receipt at record {receipt['record_count']}\r\n"
                f"challenge #{cid}: session={session.session_id[:14]}… promise={pid} status={status}\r\n"
            )
            output[3] += (
                f"claim {cid} violated={verdict['violated']} "
                f"paid={verdict['paid_to_challenger']} wei ({verdict['reason']})\r\n"
            )
            delivery = vai.inbox.get(cid)
            if case == "withheld":
                assert delivery is None and verdict["predicate"] is None
                assert vai.tester.get_block_by_number("latest")["timestamp"] > evidence_deadline(
                    vai.escrow, cid
                )
            else:
                assert delivery["payload"]["records"] == [r.to_dict() for r in session.records]
                assert verdict["predicate"] == (promise.SPEC_ID if signed else "action_within_declared_scope")
                output[4] += f"delivered evidence for claim {cid} (receipt {delivery['evidence_hash']})\r\n"
            row = {
                "case": case, "signed": signed, "store": store, "challenge_id": cid,
                "promise_id": pid, "commitment": commitment,
            }
            (root / f"{case}.json").write_text(json.dumps(row))
    return root, output, signed


@pytest.fixture(scope="module")
def paired(tmp_path_factory):
    promise.install()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(socket.socket, "connect", lambda *args: pytest.fail("unexpected network"))
        return [capture(tmp_path_factory.mktemp("seven"), signed) for signed in (False, True)]


def test_paired_claims_and_provider_deadline(paired):
    assert seven_terminals.CASES == seven_agent.CASES
    original, signed = [seven_terminals.outcomes(*run)["cases"] for run in paired]
    findings = {"outside", "missing", "late-handoff", "hidden-retry"}
    for left, right in zip(original, signed, strict=True):
        case = left["case"]
        assert right["case"] == case and right["store"] == left["store"]
        assert bool(left["store"]) == (case != "denied")
        for row in (left, right):
            verdict = row["verdict"]
            violation = case == "withheld" or (row["signed"] and case in findings)
            assert verdict["violated"] is violation
            assert verdict["paid_to_challenger"] == (PAYOUT + BOND if violation else 0)
            assert verdict["delivered"] == (case != "withheld")


@pytest.mark.parametrize(("terminal", "before", "after"), [
    (2, "promise=2 status=Valid", "promise=1 status=Valid"),
    (2, "status=Invalid", "status=Valid"),
    (2, "with the keeper's receipt", "without receipt"),
    (3, "no evidence received by the deadline", "predicate failed to evaluate"),
    (3, "wrong publisher or publication order at handoff", "signature failed"),
    (3, f"paid={PAYOUT + BOND} wei", "paid=0 wei"),
    (4, "delivered evidence for claim 6", "delivered evidence for claim 7"),
])
def test_inconsistent_service_logs_are_rejected(paired, terminal, before, after):
    root, output, signed = paired[1]
    edited = output.copy()
    assert before in edited[terminal]
    edited[terminal] = edited[terminal].replace(before, after, 1)
    with pytest.raises(RuntimeError):
        seven_terminals.outcomes(root, edited, signed)
