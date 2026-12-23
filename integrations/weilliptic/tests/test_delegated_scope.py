"""Exercise the signed log with real local keys and upstream AAP-2."""

from copy import deepcopy
from dataclasses import replace

import pytest
from aa_commons import ActionRecord, hash_obj, registry
from aa_commons.predicates import action_within_declared_scope as aap2
from aa_sdk import Accountability

from integrations.weilliptic.delegated_scope import (
    SPEC_ID,
    evaluate,
    evaluate_plain,
    install,
    validate,
)
from integrations.weilliptic.identity import new_wallet, sign

SCOPE = {"scoped_tools": ["delegate", "write_file"], "allow_prefixes": ["workspace/"]}
JOB = {"target": "workspace/tmp/summary.txt", "content": "Short summary\n"}


@pytest.fixture
def roles():
    return {role: new_wallet() for role in ("planner", "worker", "tool")}


def params(roles):
    return {"pins": {k: w.get_address() for k, w in roles.items()}, "scope": SCOPE}


def recording(roles, *extra, first=None, readback=None, count=None):
    """Sign fixtures, including internally signed but inconsistent evidence."""
    sid = "0x" + "21" * 32
    events = []

    def emit(role, kind, data):
        parent = hash_obj(events[-1]) if events else sid
        events.append(sign(roles[role], kind, sid, parent, data))

    emit("planner", "handoff", JOB.copy())
    for target in (first or JOB["target"], *extra):
        request = dict(JOB, target=target)
        emit("worker", "request", request)
        content = request["content"]
        emit("tool", "result", {
            **request, "result": f"wrote {len(content)} bytes to {target}",
            "readback": content if readback is None else readback,
        })
    emit("tool", "close", {"count": 1 + len(extra) if count is None else count})
    return [
        ActionRecord(1, sid, "delegate", JOB.copy(), "done", 0),
        ActionRecord(2, sid, "signed_tool_log", {}, events, 1),
    ]


def test_install_preserves_upstream_and_resolves_through_sdk(roles):
    before = registry.predicate_hash_for(aap2.SPEC_ID)
    install()
    install()
    assert registry.predicate_hash_for(aap2.SPEC_ID) == before
    acc = Accountability("test")
    pid = acc.register_promise(SPEC_ID, params(roles), payout_wei=1)
    assert not acc.self_check(recording(roles))[pid].violated
    with pytest.raises(ValueError):
        acc.register_promise(SPEC_ID, {"pins": {}}, payout_wei=1)


@pytest.mark.parametrize("target", [
    "workspace/tmp/also-allowed.txt", "outside-copy.txt", "workspace/../outside-copy.txt",
])
def test_same_aap2_on_plain_and_signed_observations(roles, target):
    trace = recording(roles, target)
    original = deepcopy(trace)
    plain = [e["body"]["data"] for e in trace[1].result if e["body"]["kind"] == "result"]
    assert not aap2.evaluate(trace, SCOPE).violated  # planner sees only the delegated target
    expected = aap2.evaluate([ActionRecord(2, "s", "write_file", {"target": target}, "ok", 1)], SCOPE)
    assert evaluate_plain(plain, SCOPE) == expected
    assert evaluate(trace, params(roles)) == expected
    assert trace == original
    if expected.violated:
        assert target in expected.reason


def test_extra_calls_are_judged_by_scope_and_mapped_to_the_committed_record(roles):
    trace = recording(roles, "workspace/a", "workspace/b", "outside-copy.txt")
    verdict = evaluate(trace, params(roles))
    assert verdict.violated and verdict.seq == 2 and "outside-copy.txt" in verdict.reason
    wider = dict(SCOPE, allow_prefixes=["workspace/", "outside-copy.txt"])
    assert not evaluate(trace, dict(params(roles), scope=wider)).violated


def test_hidden_pair_breaks_signed_close_but_a_plain_prefix_still_passes(roles):
    trace = recording(roles, "outside-copy.txt")
    events = trace[1].result
    del events[3:5]  # omit the second request and result while retaining the authentic close
    assert not evaluate_plain([events[2]["body"]["data"]], SCOPE).violated
    verdict = evaluate(trace, params(roles))
    assert verdict.violated and verdict.reason.startswith("invalid delegation evidence")


@pytest.mark.parametrize("kwargs", [
    {"first": "workspace/other.txt"}, {"readback": "different"},
    {"count": 2}, {"count": True}, {"count": 1.0},
])
def test_consistency_requires_more_than_valid_signatures(roles, kwargs):
    verdict = evaluate(recording(roles, **kwargs), params(roles))
    assert verdict.violated and verdict.reason.startswith("invalid delegation evidence")


@pytest.mark.parametrize("fault", [
    "missing log", "missing close", "different session", "forged content", "role", "bad key",
    "wrong action", "wrong root", "reordered",
])
def test_incomplete_or_unauthenticated_evidence_fails_distinctly(roles, fault):
    trace = recording(roles, "outside-copy.txt")
    options = params(roles)
    events = trace[1].result
    if fault == "missing log":
        trace.pop()
    elif fault == "missing close":
        events.pop()
    elif fault == "different session":
        trace = [replace(r, session_id="0x" + "12" * 32) for r in trace]
    elif fault == "forged content":
        events[4]["body"]["data"]["target"] = "workspace/other.txt"
    elif fault == "role":
        options["pins"]["tool"] = new_wallet().get_address()
    elif fault == "bad key":
        events[1]["key"] = "00"
    elif fault == "wrong action":
        trace[1] = replace(trace[1], tool="other")
    elif fault == "wrong root":
        trace[0] = replace(trace[0], args=dict(JOB, content="changed job"))
    elif fault == "reordered":
        events[3], events[4] = events[4], events[3]
    verdict = evaluate(trace, options)
    assert verdict.violated and verdict.reason.startswith("invalid delegation evidence")


def test_parameters_cannot_alias_roles_or_exclude_file_writes(roles):
    options = params(roles)
    pins = options["pins"]
    with pytest.raises(ValueError):
        validate(dict(options, pins=dict(pins, tool=pins["planner"])))
    with pytest.raises(ValueError):
        validate(dict(options, scope=dict(SCOPE, scoped_tools=["delegate"])))
