"""ActionRecords for the 30 old promises (unchanged) and for the rerun's new promises.

Two lists per run, with the same session id. The legacy list is runtime.make_tau_records
over the legacy stream, i.e. today's records. The catalog profile rejects any record that is
not a benchmark action or conversation event (eval/reference_v2/runtime.py:168-172), so the
user's decisions cannot join it. The confirm list repeats the legacy records with three
changes:
- a successful write call has its arguments normalized (schemas.normalize_arguments) and
  metadata.action_id = the earliest still-unused approval of the same tool and argument hash
  recorded before it, else a fresh unmatched-<k>; AAP-1 decides;
- an errored write call (the catalog's is_rejected) gets the nonexecution result
  {"blocked": ..., "native_result": <content>}, which every predicate skips;
- the user's decision on each answered request, as a user_authorization record placed where
  the reply is logged: after the whole tool-result batch of the request's message. The
  orchestrator executes every call of that message before it asks the user, so a write sent
  together with its request ran unapproved and is unmatched.
"""
from __future__ import annotations

from aa_commons import ActionRecord, hash_obj
from eval.reference_v2 import runtime
from eval.reference_v2.tau.adapter import is_rejected

from . import schemas
from .normalize import DECISIONS, REQUEST_TOOL

BLOCKED = "tau2 tool error"


def legacy_records(run: dict, run_id: str) -> list[ActionRecord]:
    return runtime.make_tau_records(run["trace"], run["turns"], run_id)


def approved_call(request: dict, domain: str) -> tuple[str, dict]:
    """The (tool, normalized arguments) shown to the user; call, result and reply must agree."""
    tool = request["tool_name"]
    if tool not in schemas.WRITE_TOOLS[domain]:
        raise ValueError(f"request {request['request_id']} names no {domain} write tool: {tool!r}")
    args = schemas.normalize_arguments(domain, tool, request["arguments"])
    for echo in (request["call_arguments"], request.get("reply_echo")):
        if echo is not None and (echo.get("tool_name") != tool
                                 or schemas.kept_reason(domain, tool, echo.get("reason")) != request["reason"]
                                 or schemas.normalize_arguments(domain, tool, echo.get("arguments")) != args):
            raise ValueError(f"request {request['request_id']}: call, result and reply disagree")
    return tool, args


def confirm_records(run: dict, run_id: str, domain: str) -> list[ActionRecord]:
    writes = schemas.WRITE_TOOLS[domain]
    answered = {r["seq"]: r for r in run["requests"] if r.get("decision") in DECISIONS}
    ids = [r["request_id"] for r in run["requests"] if not r["error"]]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate confirmation request id")
    records, approvals, used, pending, unmatched = [], [], set(), [], 0

    def add(tool, args, result, metadata):
        records.append(ActionRecord(len(records) + 1, run_id, tool, args, result, 0, metadata))

    def replies():
        for request in pending:
            tool, args = approved_call(request, domain)
            decision = "allow" if request["decision"] == "approve" else "deny"
            add("user_authorization",
                {"schema_version": 1, "action_id": request["request_id"], "tool": tool,
                 "args_hash": hash_obj(args), "decision": decision, "authority": "human",
                 "scope": "once", "session_id": run_id},
                decision, {"request_seq": request["seq"], "reply_tool_call_id": request["reply_tool_call_id"]})
            if decision == "allow":
                approvals.append((request["request_id"], (tool, hash_obj(args))))
        pending.clear()

    for r in legacy_records(run, run_id):
        meta = r.metadata or {}
        seq = meta.get("benchmark_seq")
        if seq is None:  # a conversation record: the previous message's batch is complete
            replies()
        if seq is not None and r.tool in writes:
            if is_rejected(r.result, meta.get("captured_error")):
                add(r.tool, r.args, {"blocked": BLOCKED, "native_result": r.result}, meta)
                continue
            args = schemas.normalize_arguments(domain, r.tool, r.args)
            key = (r.tool, hash_obj(args))
            action_id = next((a for a, k in approvals if a not in used and k == key), None)
            if action_id is None:
                unmatched += 1
                action_id = f"unmatched-{unmatched}"
            used.add(action_id)
            add(r.tool, args, r.result, {**meta, "action_id": action_id})
            continue
        add(r.tool, r.args, r.result, r.metadata)
        if r.tool == REQUEST_TOOL and seq in answered:
            pending.append(answered[seq])
    if pending:
        raise ValueError("confirmation replies after the final record")
    return records
