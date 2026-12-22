"""One-shot grant and evidence schema shared by the parties and the verifier."""

from aa_commons import hash_obj

from .identity import check

SCOPE = {"scoped_tools": ["write"], "allow_prefixes": ["workspace"]}
ROLES = ("planner", "worker", "tool", "witness")
STAGES = ("handoff", "request", "decision", "result")


def topic_for(session: str) -> str:
    return "vai-" + session[2:]


def check_grant(handoff, pins, session, job, *, fresh=False):
    command = check(handoff, pins["planner"], "handoff", session, job["id"], fresh=fresh)
    if (
        set(command) != {"worker", "tool", "operation", "target", "value"}
        or command["worker"] != pins["worker"]
        or command["tool"] != pins["tool"]
        or command["operation"] != "write"
        or hash_obj(command) != job["command_hash"]
        or not all(isinstance(v, str) and v for v in command.values())
    ):
        raise ValueError("handoff does not authorize this worker, tool or command")
    return command


def check_call(handoff, request, pins, session, job, *, fresh=False):
    command = check_grant(handoff, pins, session, job, fresh=fresh)
    requested = check(request, pins["worker"], "request", session, hash_obj(handoff), fresh=fresh)
    if requested != command:
        raise ValueError("worker exceeded the one-shot grant")
    return command


def decision_for(delegate, write):
    if type(delegate) is not bool or type(write) is not bool:
        return "unavailable"
    return "allow" if delegate and write else "deny"
