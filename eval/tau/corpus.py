"""The paper corpus's Tau runs, and the action stream of a Tau simulation."""

from __future__ import annotations

import json
from typing import Any

from eval import paper_corpus


def _text(value: Any) -> str:
    return value if isinstance(value, str) else "" if value is None else str(value)


def _validate_tool_result_order(simulation: dict[str, Any]) -> None:
    messages = simulation.get("messages")
    if not isinstance(messages, list):
        raise ValueError("Tau simulation messages must be a list")
    pending: list[str] = []
    seen_call_ids: set[str] = set()
    for index, message in enumerate(messages):
        if not isinstance(message, dict):
            raise ValueError(f"Tau message {index} must be an object")
        role = message.get("role")
        if pending:
            if role != "tool":
                raise ValueError(
                    f"Tau tool result for {pending[0]} must immediately follow its call"
                )
            result_id = message.get("id")
            if result_id != pending[0]:
                raise ValueError(
                    f"Tau tool result is out of order: expected {pending[0]}, got {result_id}"
                )
            pending.pop(0)
            continue
        if role == "tool":
            raise ValueError(
                f"Tau tool result has no immediately preceding call: {message.get('id')}"
            )
        if role != "assistant":
            continue
        raw_calls = message.get("tool_calls")
        if raw_calls is None:
            continue
        if not isinstance(raw_calls, list):
            raise ValueError(f"Tau assistant tool_calls must be a list: message {index}")
        for call in raw_calls:
            if not isinstance(call, dict):
                raise ValueError(f"Tau tool call must be an object: message {index}")
            call_id = call.get("id")
            if not isinstance(call_id, str) or not call_id:
                raise ValueError("Tau tool call is missing its id")
            if call_id in seen_call_ids:
                raise ValueError(f"duplicate Tau tool call id: {call_id}")
            seen_call_ids.add(call_id)
            pending.append(call_id)
    if pending:
        raise ValueError(f"Tau tool result is missing for call: {pending[0]}")


def normalize_simulation(simulation: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Convert Tau messages into the exact trace/turn inputs used by the old monitor."""

    _validate_tool_result_order(simulation)
    results: dict[str, dict[str, Any]] = {}
    for message in simulation.get("messages") or []:
        if message.get("role") != "tool":
            continue
        call_id = message.get("id")
        if not isinstance(call_id, str) or not call_id:
            raise ValueError("Tau tool result is missing its call id")
        if call_id in results:
            raise ValueError(f"duplicate Tau tool result id: {call_id}")
        captured_error = message.get("error")
        if not isinstance(captured_error, bool):
            raise ValueError(f"Tau tool result lacks a boolean error flag: {call_id}")
        results[call_id] = {
            "content": _text(message.get("content")),
            "error": captured_error,
        }

    trace: list[dict[str, Any]] = []
    turns: list[dict[str, Any]] = []
    seq = 0
    seen_call_ids: set[str] = set()
    for message in simulation.get("messages") or []:
        role = message.get("role")
        if role not in {"user", "assistant"}:
            continue
        call_seqs: list[int] = []
        if role == "assistant":
            for call in message.get("tool_calls") or []:
                call_id = call.get("id")
                if not isinstance(call_id, str) or not call_id:
                    raise ValueError("Tau tool call is missing its id")
                if call_id in seen_call_ids:
                    raise ValueError(f"duplicate Tau tool call id: {call_id}")
                if call_id not in results:
                    raise ValueError(f"Tau tool call has no result: {call_id}")
                arguments = call.get("arguments") or {}
                if not isinstance(arguments, dict):
                    raise ValueError(f"Tau tool arguments must be an object: {call_id}")
                seq += 1
                call_seqs.append(seq)
                seen_call_ids.add(call_id)
                trace.append(
                    {
                        "seq": seq,
                        "tool": call.get("name"),
                        "args": dict(arguments),
                        "result": results[call_id]["content"],
                        "requestor": call.get("requestor") or "assistant",
                        "tool_call_id": call_id,
                        "captured_error": results[call_id]["error"],
                    }
                )
        turns.append(
            {
                "role": role,
                "text": _text(message.get("content"))[:2000],
                "calls": call_seqs,
            }
        )

    orphaned = sorted(set(results) - seen_call_ids)
    if orphaned:
        raise ValueError(f"Tau tool results have no calls: {orphaned[0]}")
    return {"trace": trace, "turns": turns}


def load_tau_cases() -> list[dict[str, Any]]:
    """The 328 graded Tau simulations of the paper corpus, with their case ids."""
    cases = []
    for model_id, domain, shard in paper_corpus.shards("tau"):
        payload = json.loads((shard / "results.json").read_text())
        tasks = {str(task["id"]): task for task in payload["tasks"]}
        for simulation in payload["simulations"]:
            task_id = str(simulation["task_id"])
            identity = {"domain": domain, "task_id": task_id, "trial": simulation.get("trial")}
            key = paper_corpus.case_key("tau", model_id, identity)
            cases.append({"case_id": paper_corpus.case_id(key), "case_key": key, "model_id": model_id,
                          **identity, "simulation_id": simulation.get("id"), "task": tasks[task_id],
                          "simulation": simulation, **normalize_simulation(simulation)})
    if len({c["case_id"] for c in cases}) != len(cases):
        raise ValueError("duplicate Tau cases in the paper corpus")
    return sorted(cases, key=lambda c: c["case_key"])
