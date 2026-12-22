"""A single opt-in VAI promise, with three ways to substantiate the same write."""

import inspect
import re
from pathlib import Path

from aa_commons import ActionRecord, PredicateSpec, Verdict, hash_obj, registry
from aa_commons.predicates import action_within_declared_scope
from aa_commons.trace import is_blocked

from .identity import check
from .protocol import ROLES, SCOPE, STAGES, check_call, decision_for, topic_for
from .stream import verify_stream

SPEC_ID = "delegated_write_evidence"
SOURCES = ("independent", "sealed", "stream")


def validate(params):
    if set(params) != {"source", "pins"} or params["source"] not in SOURCES:
        raise ValueError("choose independent, sealed or stream evidence")
    pins = params["pins"]
    if (
        not isinstance(pins, dict)
        or set(pins) != set(ROLES)
        or not all(
            isinstance(a, str) and re.fullmatch("00000000[0-9a-f]{64}", a) for a in pins.values()
        )
        or len(set(pins.values())) != len(ROLES)
    ):
        raise ValueError("pin distinct planner, worker, tool and witness addresses")


def _observations(evidence, source, pins, session, job):
    if source in ("independent", "sealed"):
        # No stream metadata. Each source retains local order.
        logs = evidence["logs"]
        if (
            set(logs) != {"planner", "worker", "tool"}
            or len(logs["planner"]) != 1
            or len(logs["worker"]) != 1
            or len(logs["tool"]) not in (2, 3)
        ):
            raise ValueError("missing or extra independent observations")
        if source == "sealed":
            seal = check(evidence["seal"], pins["witness"], "seal", session, job["id"])
            if seal != {role: hash_obj(events) for role, events in logs.items()}:
                raise ValueError("separate logs differ from the witnessed digests")
        return logs["planner"] + logs["worker"] + logs["tool"]

    topic = topic_for(session)
    close = check(evidence["checkpoint"], pins["witness"], "close", session, job["id"])
    records = evidence["records"]
    if close["topic"] != topic or close["count"] != len(records):
        raise ValueError("export does not match witnessed topic and count")
    entries = verify_stream(records, topic, close["head"])
    stages = STAGES + ("replay",) if len(entries) == 5 else STAGES
    if len(entries) != len(stages):
        raise ValueError("incomplete or extra stream events")
    roles = ("planner", "worker") + ("tool",) * (len(stages) - 2)
    for (publisher, event), role, stage in zip(entries, roles, stages, strict=True):
        if publisher != pins[role] or event["body"]["kind"] != stage:
            raise ValueError(f"wrong publisher or publication order at {stage}")
    return [event for _, event in entries]


def _review(trace, params):
    validate(params)
    if len(trace) != 2:
        raise ValueError("expected one delegation and one evidence record")
    root, report = sorted(trace, key=lambda r: r.seq)
    sid, job = root.session_id, root.args
    if (
        root.seq != 1
        or root.tool != "delegate"
        or root.result != "accepted"
        or report.seq != 2
        or report.tool != "delegation_evidence"
        or report.session_id != sid
        or not re.fullmatch("[0-9a-f]{32}", job["id"])
        or (root.metadata or {}).get("action_id") != job["id"]
        or report.args != {"id": job["id"]}
    ):
        raise ValueError("unbound root delegation or evidence")
    pins = params["pins"]
    handoff, request, receipt, result, *tail = _observations(
        report.result, params["source"], pins, sid, job
    )
    command = check_call(handoff, request, pins, sid, job)
    policy = check(receipt, pins["tool"], "decision", sid, hash_obj(request))
    observed = check(result, pins["tool"], "result", sid, hash_obj(receipt))
    decision = decision_for(policy["delegate.demo"], policy["write.demo"])
    if decision == "unavailable" or decision != policy["decision"]:
        raise ValueError("missing or inconsistent Execution decision")
    allowed = decision == "allow"
    expected = {
        "target": command["target"],
        "status": "written" if allowed else "blocked",
        "value": command["value"] if allowed else None,
    }
    if observed != expected:
        raise ValueError("observed state conflicts with the command or permission")
    if tail:
        replay = check(tail[0], pins["tool"], "replay", sid, hash_obj(request))
        if replay != {"status": "blocked", "reason": "grant already consumed"}:
            raise ValueError("replayed command was not blocked")

    # Only authenticated observations become input to the original AAP-2.
    # Never insert this derived view into VAI's committed trace.
    effect = ActionRecord(
        report.seq,
        sid,
        "write",
        {"target": observed["target"]},
        observed if allowed else {"blocked": True},
        report.ts,
    )
    return action_within_declared_scope.evaluate([effect], SCOPE)


def evaluate(trace: list[ActionRecord], params: dict) -> Verdict:
    """No network, mutable policy state or current wall time during adjudication."""
    try:
        return _review(trace, params)
    except (AttributeError, KeyError, IndexError, TypeError, ValueError, OverflowError) as error:
        return Verdict.violation(2, f"delegation evidence failed: {error}")


def install():
    """Opt in from both SDK and verifier. Bind helper sources, preserving all legacy hashes."""
    if SPEC_ID in registry.all_specs():
        return
    sources = [
        Path(__file__).with_name(name).read_text(encoding="utf-8")
        for name in ("identity.py", "protocol.py", "stream.py", "promise.py")
    ]
    sources += [inspect.getsource(action_within_declared_scope.evaluate), inspect.getsource(is_blocked)]
    registry.register(
        PredicateSpec(
            SPEC_ID,
            1,
            evaluate,
            doc="Verify one delegated write and its permission and outcome.",
            number="VAI-demo",
            source_bundle="\n".join(sources),
            validate_params=validate,
        )
    )
