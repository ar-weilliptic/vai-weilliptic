"""Which captured Tau runs count: one run per model, domain and task.

A capture batch is a folder with run.capture_batch's capture-lock.json; the lock names the
agent, the domain and the tasks it was meant to run. A run counts when its batch passed the
capture integrity check (manifest.json with status PASS) and its simulation ended on its own,
by the agent or the user or a limit the agent ran into (SCORED_ENDINGS). Any other ending cut
the conversation off from outside: a provider timeout, an infrastructure error, the user
simulator failing, the context window, an unexpected error. Such a task is captured once more
(eval.tau.capture.per_task), and a task with no counted run is missing; the report says which
endings each missing task had. Offline: reads files only.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SCORED_ENDINGS = frozenset({"agent_stop", "user_stop", "max_steps", "too_many_errors", "agent_error"})


def _json(path: Path) -> Any:
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def batch_attempt(batch: Path) -> dict[str, Any]:
    """One capture batch: its lock, whether it passed, and its simulations' endings."""
    lock = _json(batch / "capture-lock.json")
    if not isinstance(lock, dict) or not isinstance(lock.get("task_ids"), list):
        raise ValueError(f"capture lock without task ids: {batch}")
    manifest = _json(batch / "manifest.json")
    results = _json(batch / "results.json")
    simulations = results.get("simulations") if isinstance(results, dict) else None
    info = results.get("info") if isinstance(results, dict) else None
    return {
        "batch": batch,
        "agent": lock.get("agent"),
        "domain": lock.get("domain"),
        "task_ids": [str(task) for task in lock["task_ids"]],
        "passed": isinstance(manifest, dict) and manifest.get("status") == "PASS",
        "model": ((info or {}).get("agent_info") or {}).get("llm") if isinstance(info, dict) else None,
        "simulations": [s for s in simulations or [] if isinstance(s, dict)],
    }


def select_runs(*roots: Path) -> dict[str, Any]:
    """Every capture batch under `roots`, reduced to the counted run of each planned task.

    Returns {"runs": [...], "missing": [...], "endings": {ending: count}, "batches": n}. Runs
    have the shape eval.tau.v2.score reads; missing rows name the model, domain, task and the
    ending of each attempt (None when the batch left no simulation).
    """
    batches = sorted({lock.parent for root in roots for lock in Path(root).rglob("capture-lock.json")})
    planned: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    endings: Counter = Counter()
    for batch in batches:
        attempt = batch_attempt(batch)
        by_task = {str(s.get("task_id")): s for s in attempt["simulations"]}
        for task_id in attempt["task_ids"]:
            simulation = by_task.get(task_id)
            ending = simulation.get("termination_reason") if simulation else None
            endings[str(ending)] += 1
            planned[(attempt["agent"], attempt["domain"], task_id)].append(
                {**attempt, "simulation": simulation, "ending": ending}
            )
    runs, missing = [], []
    for (agent, domain, task_id), attempts in sorted(planned.items()):
        counted = [a for a in attempts if a["passed"] and a["simulation"] and a["ending"] in SCORED_ENDINGS]
        if len(counted) > 1:
            raise ValueError(f"{len(counted)} counted runs for {agent} {domain} task {task_id}")
        if not counted:
            missing.append({"agent": agent, "domain": domain, "task_id": task_id,
                            "endings": [a["ending"] for a in attempts],
                            "passed": [a["passed"] for a in attempts]})
            continue
        chosen = counted[0]
        runs.append({"run_id": chosen["simulation"]["id"], "model": chosen["model"], "domain": domain,
                     "simulation": chosen["simulation"], "source": str(chosen["batch"] / "results.json"),
                     "task_id": task_id, "attempts": len(attempts)})
    ids = [r["run_id"] for r in runs]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate simulation ids in the corpus")
    return {"runs": runs, "missing": missing, "endings": dict(sorted(endings.items())), "batches": len(batches)}
