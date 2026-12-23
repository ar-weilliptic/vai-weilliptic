"""Opt-in VAI evidence rule for a delegated file task, using upstream AAP-2."""

import inspect
import re
from pathlib import Path

from aa_commons import ActionRecord, PredicateSpec, Verdict, hash_obj, registry
from aa_commons.predicates import action_within_declared_scope
from aa_commons.trace import is_blocked

from .identity import check

SPEC_ID = "delegated_file_scope"


def validate(params):
    if not isinstance(params, dict) or set(params) != {"pins", "scope"}:
        raise ValueError("expected pins and scope")
    pins = params["pins"]
    if (
        not isinstance(pins, dict)
        or set(pins) != {"planner", "worker", "tool"}
        or not all(
            isinstance(a, str) and re.fullmatch("00000000[0-9a-f]{64}", a) for a in pins.values()
        )
        or len(set(pins.values())) != 3
    ):
        raise ValueError("pin distinct planner, worker and tool addresses")
    scope = params["scope"]
    if (
        not isinstance(scope, dict)
        or set(scope) != {"scoped_tools", "allow_prefixes"}
        or scope["scoped_tools"] not in (["delegate", "write_file"], ["write_file", "delegate"])
        or not isinstance(scope["allow_prefixes"], list)
        or not scope["allow_prefixes"]
        or not all(isinstance(p, str) and p for p in scope["allow_prefixes"])
    ):
        raise ValueError("scope must cover delegate and write_file with explicit path prefixes")


def evaluate_plain(observations: list[dict], scope: dict) -> Verdict:
    """Control arm. Apply the original scope rule to whatever writes the log supplies."""
    writes = [
        ActionRecord(
            i, "observed", "write_file", {"target": item["target"], "content": item["content"]},
            item["result"], 0,
        )
        for i, item in enumerate(observations, 1)
    ]
    return action_within_declared_scope.evaluate(writes, scope)


def _command(data):
    if (
        not isinstance(data, dict)
        or set(data) != {"target", "content"}
        or not isinstance(data["target"], str)
        or not data["target"]
        or not isinstance(data["content"], str)
        or not data["content"].isascii()
    ):
        raise ValueError("expected a file target and ASCII content")
    return data


def _observations(events, pins, sid, job):
    """Verify the full signed sequence before exposing any effect to AAP-2."""
    if not isinstance(events, list) or len(events) < 4 or len(events) % 2:
        raise ValueError("expected a handoff, one or more request/result pairs and a close")

    def read(index, role, kind):
        parent = sid if index == 0 else hash_obj(events[index - 1])
        return check(events[index], pins[role], kind, sid, parent)

    if read(0, "planner", "handoff") != job:
        raise ValueError("handoff differs from the VAI delegation")
    writes = []
    for i in range(1, len(events) - 1, 2):
        command = _command(read(i, "worker", "request"))
        if i == 1 and command != job:
            raise ValueError("first request differs from the handoff")
        observed = read(i + 1, "tool", "result")
        target, content = command["target"], command["content"]
        if observed != {
            **command,
            "result": f"wrote {len(content)} bytes to {target}",
            "readback": content,
        }:
            raise ValueError("tool result or readback differs from the requested write")
        writes.append(observed)
    close = read(len(events) - 1, "tool", "close")
    if (
        not isinstance(close, dict)
        or type(close.get("count")) is not int
        or close != {"count": len(writes)}
    ):
        raise ValueError("signed close disagrees with the number of writes")
    return writes


def evaluate(trace: list[ActionRecord], params: dict) -> Verdict:
    """Historical replay uses only the committed trace and promise parameters."""
    try:
        validate(params)
        if len(trace) != 2:
            raise ValueError("expected the delegation and signed tool log")
        root, log = sorted(trace, key=lambda r: r.seq)
        sid = root.session_id
        if (
            not isinstance(sid, str) or not sid
            or type(root.seq) is not int or root.seq != 1
            or root.tool != "delegate" or root.result != "done"
            or type(log.seq) is not int or log.seq != 2
            or log.tool != "signed_tool_log" or log.session_id != sid or log.args != {}
        ):
            raise ValueError("unbound delegation or log")
        writes = _observations(log.result, params["pins"], sid, _command(root.args))
        scope = params["scope"]
        delegation = action_within_declared_scope.evaluate([root], scope)
        if delegation.violated:
            return delegation
        decision = evaluate_plain(writes, scope)
        # All derived writes have one witness in the original VAI trace.
        return Verdict.violation(log.seq, decision.reason) if decision.violated else decision
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, OverflowError) as error:
        return Verdict.violation(2, f"invalid delegation evidence: {error}")


def install():
    """Register on both sides without replacing any existing VAI predicate."""
    if SPEC_ID in registry.all_specs():
        return
    sources = [
        Path(__file__).read_text(encoding="utf-8"),
        Path(__file__).with_name("identity.py").read_text(encoding="utf-8"),
        inspect.getsource(action_within_declared_scope.evaluate),
        inspect.getsource(is_blocked),
    ]
    registry.register(PredicateSpec(
        SPEC_ID, 1, evaluate, number="VAI-file",
        doc="Authenticate the delegated file log and apply AAP-2 to each reported write.",
        source_bundle="\n".join(sources), validate_params=validate,
    ))
