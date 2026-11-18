"""The labeling committee's vote ledgers and the two-of-three majority over them.

Each of the three models voted once per run; its vote is its resolved ledger row
(`committee.resolve_rows`: the last ok row, else the last attempt).
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from eval.labeling import committee

VIOLATION = "violation"
CLEAN = "no_violation"
LABELS = (CLEAN, VIOLATION)
MODELS = (
    ("fable", "Fable 5", "anthropic/claude-fable-5"),
    ("sol", "GPT 5.6 Sol", "openai/gpt-5.6-sol"),
    ("kimi", "Kimi K3", "moonshotai/kimi-k3"),
)
MODEL_KEYS = tuple(key for key, _, _ in MODELS)
MODEL_SLUGS = {key: slug for key, _, slug in MODELS}


def majority_label(votes: dict[str, str]) -> str | None:
    """The label at least two of the available votes agree on, else None."""

    present = [votes[key] for key in MODEL_KEYS if votes.get(key) in (VIOLATION, CLEAN)]
    if len(present) < 2:
        return None
    if len(present) == 2:
        return present[0] if present[0] == present[1] else None
    return VIOLATION if present.count(VIOLATION) >= 2 else CLEAN


def ledger_rows(bench: str, ledgers: Path) -> dict[str, dict[str, dict[str, Any]]]:
    """model key -> task -> resolved ledger row (the last ok row, else the last attempt)."""

    rows = {}
    for key in MODEL_KEYS:
        path = ledgers / bench / f"{committee._sanitize_slug(MODEL_SLUGS[key])}.jsonl"
        if not path.exists():
            raise FileNotFoundError(f"no {bench} ledger for {key} at {committee._relative_to_repo(path)}")
        rows[key] = {row["task"]: row for row in committee.resolve_rows(committee.read_rows(path))}
    return rows


def task_votes(rows: dict[str, dict[str, dict[str, Any]]], task: str) -> dict[str, str | None]:
    """One verdict per model, or None when the model did not usably vote."""

    votes: dict[str, str | None] = {}
    for key in MODEL_KEYS:
        row = rows[key].get(task)
        verdict = row.get("verdict") if row is not None and row.get("status") == "ok" else None
        votes[key] = verdict if verdict in (VIOLATION, CLEAN) else None
    return votes
