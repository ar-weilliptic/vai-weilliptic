"""Upstream AAP-2 and escrow control cases, independent of the new predicate."""

from aa_sdk.evidence import evidence_deadline

from integrations.weilliptic.settlement import BOND, PAYOUT, LocalVAI


def scope(vai, prefix):
    return vai.register(
        "action_within_declared_scope",
        {
            "scoped_tools": ["write"],
            "allow_prefixes": [prefix],
        },
    )


def test_two_promises_on_one_committed_trace():
    with LocalVAI() as vai:
        broad = scope(vai, "work")
        narrow = scope(vai, "work/team")
        session = vai.open()
        session.guard("write", {"target": "work/team/../file"}, lambda: "ok")
        session.end()
        allowed = vai.claim(session, broad)
        violated = vai.claim(session, narrow)
        assert allowed["violated"] is False and allowed["paid_to_challenger"] == 0
        assert vai.escrow.bond_of(vai.signer.address) == BOND
        assert violated["violated"] is True and violated["seq"] == 1
        assert violated["paid_to_challenger"] == PAYOUT + BOND
        cid = violated["challenge_id"]
        receipt = vai.keeper.latest(session.session_id)
        assert vai.escrow.get_claim_receipt(cid) == (1, receipt["chain_hash"])
        assert vai.inbox.get(cid)["payload"]["records"] == [session.records[0].to_dict()]
    assert not vai.inbox.path.exists()


def test_signed_submission_cannot_omit_a_committed_action():
    with LocalVAI() as vai:
        pid = scope(vai, "work")
        session = vai.open()
        session.guard("write", {"target": "work/file"}, lambda: "ok")
        session.guard("write", {"target": "other/file"}, lambda: "ok")
        session.end()
        session.records.pop()  # Provider signs and submits only the in-scope record.
        verdict = vai.claim(session, pid)
        assert verdict["violated"] is True and verdict["predicate"] is None
        assert "records hash != on-chain traceHash" in verdict["reason"]
        assert verdict["paid_to_challenger"] == PAYOUT + BOND


def test_absent_provider_submission_triggers_deadline_payout():
    with LocalVAI() as vai:
        pid = scope(vai, "work")
        session = vai.open()
        session.guard("write", {"target": "work/file"}, lambda: "ok")
        session.end()
        verdict = vai.claim(session, pid, withhold=True)
        cid = verdict["challenge_id"]
        assert vai.inbox.get(cid) is None
        assert vai.tester.get_block_by_number("latest")["timestamp"] > evidence_deadline(
            vai.escrow, cid
        )
        assert verdict["violated"] is True and verdict["predicate"] is None
        assert verdict["reason"] == "no evidence received by the deadline"
        assert verdict["paid_to_challenger"] == PAYOUT + BOND
