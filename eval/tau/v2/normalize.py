"""Read a tau2 simulation into the legacy stream plus its confirmation events.

Under design A the harness asks the user about each valid request_confirmation call of an
assistant message and logs the user's forced reply (a user message, then a user-side tool
result per call in it) after that message's tool-result batch. The agent never sees the
reply, so it is removed before the existing normalizer (eval/tau/corpus.py) runs; what
remains is exactly today's stream. August runs have no replies and pass through unchanged.
Replies are found by position: the k-th user message after a batch answers the k-th
non-error request in it.
"""
from __future__ import annotations

import json
from typing import Any

from eval.tau.corpus import normalize_simulation

REQUEST_TOOL = "request_confirmation"
REPLY_TOOL = "respond_to_confirmation"
DECISIONS = ("approve", "deny")


def _object(content, what) -> dict:
    try:
        value = json.loads(content)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{what} is not JSON") from error
    if not isinstance(value, dict):
        raise ValueError(f"{what} must be a JSON object")
    return value


def _follows(results, calls, requestor) -> bool:
    return len(results) == len(calls) and all(
        m.get("role") == "tool" and m.get("id") == c.get("id") and m.get("requestor", requestor) == requestor
        for m, c in zip(results, calls))


def split_messages(messages: list) -> tuple[list, list]:
    """Return the agent-visible messages and the forced replies, in order."""
    kept, replies, i = [], [], 0
    while i < len(messages):
        message = messages[i]
        if message.get("role") == "user" and message.get("tool_calls"):
            raise ValueError("user tool call outside a confirmation reply")
        kept.append(message)
        i += 1
        calls = (message.get("tool_calls") or []) if message.get("role") == "assistant" else []
        batch = messages[i:i + len(calls)]
        if not calls or not _follows(batch, calls, "assistant"):
            continue  # normalize_simulation rejects a malformed batch
        kept.extend(batch)
        i += len(calls)
        requests = [m for c, m in zip(calls, batch)
                    if c.get("name") == REQUEST_TOOL and m.get("error") is False]
        for request in requests:
            if i >= len(messages) or messages[i].get("role") != "user":
                raise ValueError(f"confirmation request {request.get('id')} has no forced user reply")
            reply = messages[i]
            reply_calls = reply.get("tool_calls") or []
            results = messages[i + 1:i + 1 + len(reply_calls)]
            if not _follows(results, reply_calls, "user"):
                raise ValueError(f"user tool result must immediately follow its call: {request.get('id')}")
            replies.append({"request_call_id": request.get("id"), "message_index": i,
                            "message": reply, "results": results})
            i += 1 + len(reply_calls)
    return kept, replies


def _reply_decision(reply: dict, request_id: str) -> dict | None:
    """The first valid respond_to_confirmation call for this request, as the harness executed it."""
    found = None
    for call, result in zip(reply["message"].get("tool_calls") or [], reply["results"]):
        if result.get("error") is not False:
            continue
        echo = _object(result.get("content"), f"reply result {call.get('id')}")
        if echo.get("request_id") != request_id:  # bound by position; the echo must agree
            raise ValueError(f"forced reply {call.get('id')} answers {echo.get('request_id')!r}, "
                             f"not {request_id!r}")
        arguments = call.get("arguments") or {}
        if (found is None and call.get("name") == REPLY_TOOL and echo.get("decision") in DECISIONS
                and arguments.get("request_id") == request_id and arguments.get("decision") == echo["decision"]):
            found = {"decision": echo["decision"], "tool_call_id": call.get("id"), "echo": echo}
    return found


def bind_requests(trace: list, replies: list) -> list[dict]:
    """Each agent request in the trace, with the user's bound decision (approve, deny, no_answer)."""
    pending = {r["request_call_id"]: r for r in replies}
    requests = []
    for action in trace:
        if action["tool"] != REQUEST_TOOL:
            continue
        request = {"seq": action["seq"], "tool_call_id": action["tool_call_id"],
                   "error": action["captured_error"], "call_arguments": action["args"]}
        if not action["captured_error"]:
            result = _object(action["result"], f"request result {action['tool_call_id']}")
            reply = pending.pop(action["tool_call_id"], None)
            if reply is None:
                raise ValueError(f"confirmation request {action['tool_call_id']} has no forced user reply")
            bound = _reply_decision(reply, result.get("request_id"))
            decision = bound["decision"] if bound else "no_answer"
            if result.get("decision") != decision:
                raise ValueError(f"request {result.get('request_id')}: agent saw "
                                 f"{result.get('decision')!r}, user tool gave {decision!r}")
            request.update({k: result.get(k) for k in ("request_id", "tool_name", "arguments", "reason")},
                           decision=decision, reply_message_index=reply["message_index"],
                           reply_tool_call_id=bound and bound["tool_call_id"],
                           reply_echo=bound and bound["echo"])
        requests.append(request)
    if pending:
        raise ValueError(f"forced user reply without a request: {sorted(pending)[0]}")
    return requests


def unique_call_ids(messages: list) -> list:
    """Re-key repeated tool call ids by position; a run without repeats is returned unchanged.

    Some providers issue short call ids (DeepInfra: call_ + 4 hex digits) that can repeat within
    one run, which eval/tau/corpus.py rejects. Each result directly follows its call batch in call
    order, so the n-th use of an id becomes "<id>#n" on the call and on its result.
    """
    ids = [c.get("id") for m in messages for c in (m.get("tool_calls") or [])]
    if len(ids) == len(set(ids)):
        return messages
    uses, out, i = {}, [], 0
    while i < len(messages):
        message, i = messages[i], i + 1
        calls = message.get("tool_calls") or []
        if not calls:
            out.append(message)
            continue
        renamed = []
        for call in calls:
            uses[call.get("id")] = uses.get(call.get("id"), 0) + 1
            n = uses[call.get("id")]
            renamed.append(call.get("id") if n == 1 else f"{call.get('id')}#{n}")
        out.append({**message, "tool_calls": [{**c, "id": new} for c, new in zip(calls, renamed)]})
        for call, new in zip(calls, renamed):
            if i < len(messages) and messages[i].get("role") == "tool" and messages[i].get("id") == call.get("id"):
                out.append({**messages[i], "id": new})
                i += 1
            else:
                break  # malformed batch: left for the validators
    return out


def normalize_run(simulation: dict[str, Any]) -> dict[str, Any]:
    """{trace, turns} exactly as eval/tau/corpus.py builds them, plus the bound requests."""
    messages = simulation.get("messages")
    if not isinstance(messages, list):
        raise ValueError("Tau simulation messages must be a list")
    messages = unique_call_ids(messages)
    kept, replies = split_messages(messages)
    legacy = normalize_simulation({**simulation, "messages": kept})
    return {**legacy, "requests": bind_requests(legacy["trace"], replies)}
