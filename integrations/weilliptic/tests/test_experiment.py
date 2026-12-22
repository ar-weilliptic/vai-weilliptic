"""Matched control, honest and adversarial claims using only synthetic data."""

import asyncio
import json
import socket
import time
from copy import deepcopy

import pytest
from aa_commons import ActionRecord, hash_obj, registry, trace_hash
from aa_sdk import Accountability

from integrations.weilliptic.demo import BASE, CASES, run
from integrations.weilliptic.identity import check, new_wallet, sign
from integrations.weilliptic.promise import (
    SOURCES,
    SPEC_ID,
    evaluate,
    install,
    validate,
)
from integrations.weilliptic.protocol import ROLES, SCOPE
from integrations.weilliptic.settlement import BOND, PAYOUT
from integrations.weilliptic.workflow import ControlledTool, Recorder, collect
from integrations.weilliptic.writ import Writ, WritUnavailable


@pytest.fixture
def roles():
    return {name: new_wallet() for name in ROLES}


def addresses(roles):
    return {name: wallet.get_address() for name, wallet in roles.items()}


def authority(pins):
    return Writ.local({(pins["planner"], "delegate.demo"), (pins["worker"], "write.demo")})


def trace(roles, writ=None):
    session = Accountability("provider").session("user")
    collect(session, roles, writ or authority(addresses(roles)), "workspace/note")
    session.end()
    return session.records


def test_all_claims_with_no_network(monkeypatch):
    def offline(*args):
        pytest.fail("unexpected network connection")

    monkeypatch.setattr(socket.socket, "connect", offline)
    expected = {
        "allowed": (False, False, False, False),
        "denied": (False, False, False, False),
        "outside": (False, True, True, True),
        "missing": (False, True, True, True),
        "late-handoff": (False, False, False, True),
        "hidden-retry": (False, False, True, True),
        "withheld": (True, True, True, True),
    }
    original = registry.predicate_hash_for(BASE)
    rows = list(run())
    assert [row["case"] for row in rows] == list(CASES) == list(expected)
    assert registry.predicate_hash_for(BASE) == original
    for row in rows:
        case = row["case"]
        target = "private/note" if case == "outside" else "workspace/note"
        assert row["store"] == ({} if case == "denied" else {target: "synthetic note"})
        trace = [ActionRecord.from_dict(r) for r in row["trace"]]
        assert trace_hash(trace) == row["commitment"]["trace_hash"]
        assert not registry.get(BASE).evaluate(trace[:1], SCOPE).violated
        verdicts = row["verdicts"]
        assert tuple(v["violated"] for v in verdicts.values()) == expected[case]
        for name, verdict in verdicts.items():
            assert verdict["paid_to_challenger"] == (PAYOUT + BOND if verdict["violated"] else 0)
            if case == "withheld":
                assert verdict["predicate"] is None and "deadline" in verdict["reason"]
            else:
                assert verdict["predicate"] == (BASE if name == "VAI" else SPEC_ID)
        report = trace[1].result
        logs = report["logs"]
        independent = logs["planner"] + logs["worker"] + logs["tool"]
        published = [json.loads(r["payload"]["Inline"]) for r in report["records"]]
        # Hold signed observations constant across conditions, including the faults.
        assert sorted(map(hash_obj, independent)) == sorted(map(hash_obj, published))
        if case == "hidden-retry":
            assert len(published) == 4 and report["checkpoint"]["body"]["data"]["count"] == 5
            assert "witnessed" in verdicts["stream"]["reason"]
            assert "witnessed" in verdicts["sealed"]["reason"]
        if case == "late-handoff":
            assert "publication order" in verdicts["stream"]["reason"]
        if case == "denied":
            assert logs["tool"][0]["body"]["data"]["decision"] == "deny"
            assert logs["tool"][1]["body"]["data"]["status"] == "blocked"


def test_source_isolation_and_pins(roles):
    install()
    pins = addresses(roles)
    bad = dict(pins, witness=pins["planner"])
    with pytest.raises(ValueError):
        validate({"source": "stream", "pins": bad})
    records = trace(roles)
    report = records[1].result
    for source, field in [("stream", "logs"), ("sealed", "records"), ("independent", "seal")]:
        removed = report.pop(field)
        assert not evaluate(records, {"source": source, "pins": pins}).violated
        report[field] = removed
        params = {"source": source, "pins": dict(pins, worker=new_wallet().get_address())}
        assert evaluate(records, params).violated


@pytest.mark.parametrize("field", ["checkpoint", "records", "logs", "seal"])
def test_wrong_session_cannot_fill_in_evidence(roles, field):
    records = trace(roles)
    records[1].result[field] = trace(roles)[1].result[field]
    source = {"logs": "independent", "seal": "sealed"}.get(field, "stream")
    assert evaluate(records, {"source": source, "pins": addresses(roles)}).violated


def test_tool_does_not_accept_wider_or_replayed_grant(roles):
    pins = addresses(roles)
    root, evidence = trace(roles)
    sid = root.session_id
    recorder = Recorder(sid)
    tool = ControlledTool(roles["tool"], pins, authority(pins))
    logs = evidence.result["logs"]
    handoff, request = logs["planner"][0], logs["worker"][0]
    wider = dict(request["body"]["data"], target="private/note")
    altered = sign(roles["worker"], "request", sid, hash_obj(handoff), wider)
    impostor = sign(new_wallet(), "request", sid, hash_obj(handoff), request["body"]["data"])

    def call(message):
        asyncio.run(tool.write(sid, root.args, handoff, message, recorder))

    for invalid in (altered, impostor):
        with pytest.raises(ValueError):
            call(invalid)
    assert not tool.store and not recorder.logs["tool"]
    call(request)
    assert tool.store == {"workspace/note": "synthetic note"}
    tool.store["workspace/note"] = "subsequent content"
    call(request)
    assert tool.store == {"workspace/note": "subsequent content"}
    assert recorder.logs["tool"][-1]["body"]["kind"] == "replay"


def test_freshness_is_required_only_on_ingress(roles, monkeypatch):
    records = trace(roles)
    root, report = records
    event = report.result["logs"]["planner"][0]
    args = (addresses(roles)["planner"], "handoff", root.session_id, root.args["id"])
    future = int(time.time()) + 86400
    monkeypatch.setattr(time, "time", lambda: future)
    with pytest.raises(ValueError, match="stale"):
        check(event, *args, fresh=True)
    forged = deepcopy(event)
    forged["headers"]["X-Timestamp"] = str(future)
    with pytest.raises(ValueError, match="unbound"):
        check(forged, *args, fresh=True)
    for source in SOURCES:
        assert not evaluate(records, {"source": source, "pins": addresses(roles)}).violated


def test_unsigned_and_contradictory_observations_fail(roles):
    records = trace(roles)
    decision, result = records[1].result["logs"]["tool"]
    params = {"pins": addresses(roles), "source": "independent"}
    result["body"]["data"]["value"] = "altered"
    assert "unbound" in evaluate(records, params).reason
    # A real tool signature alone does not justify an inconsistent outcome.
    records[1].result["logs"]["tool"][1] = sign(
        roles["tool"], "result", records[0].session_id, hash_obj(decision), result["body"]["data"]
    )
    assert "observed state" in evaluate(records, params).reason


def test_policy_unavailable_blocks_effect_and_does_not_count_as_denial(roles):
    class Offline:
        async def allows(self, address, service):
            raise WritUnavailable()

    records = trace(roles, Offline())
    decision, result = records[1].result["logs"]["tool"]
    assert decision["body"]["data"]["decision"] == "unavailable"
    assert result["body"]["data"]["value"] is None
    for source in SOURCES:
        assert (
            "Execution decision"
            in evaluate(records, {"source": source, "pins": addresses(roles)}).reason
        )


def test_decision_recording_failure_stops_before_write(roles):
    class BrokenRecorder(Recorder):
        async def emit(self, role, wallet, event):
            if event["body"]["kind"] == "decision":
                raise RuntimeError("publisher unavailable")
            await super().emit(role, wallet, event)

    root, evidence = trace(roles)
    pins = addresses(roles)
    tool = ControlledTool(roles["tool"], pins, authority(pins))
    logs = evidence.result["logs"]
    with pytest.raises(RuntimeError, match="publisher unavailable"):
        asyncio.run(
            tool.write(
                root.session_id,
                root.args,
                logs["planner"][0],
                logs["worker"][0],
                BrokenRecorder(root.session_id),
            )
        )
    assert tool.store == {}


def test_reported_blocked_retry_is_compliant(roles):
    pins = addresses(roles)
    session = Accountability("provider").session("user")
    store = collect(session, roles, authority(pins), "workspace/note", retry=True)
    session.end()
    assert store == {"workspace/note": "synthetic note"}
    report = session.records[1].result
    assert len(report["records"]) == 5
    assert report["logs"]["tool"][-1]["body"]["kind"] == "replay"
    for source in SOURCES:
        assert not evaluate(session.records, {"source": source, "pins": pins}).violated


def test_worker_permission_alone_does_not_authorize_delegation(roles):
    pins = addresses(roles)
    writ = Writ.local({(pins["worker"], "write.demo")})
    session = Accountability("provider").session("user")
    assert collect(session, roles, writ, "workspace/note") == {}
    session.end()
    decision = session.records[1].result["logs"]["tool"][0]["body"]["data"]
    assert decision == {"delegate.demo": False, "write.demo": True, "decision": "deny"}
    for source in SOURCES:
        assert not evaluate(session.records, {"source": source, "pins": pins}).violated
