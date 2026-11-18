"""Run labels by two-of-three majority over the committee's vote ledgers.

A run is labeled when at least two of the three models' votes agree; otherwise it
is unresolved (a tie between two votes, or fewer than two usable votes). For a
run labeled violation, the cited rules are those at least two models named.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from eval.labeling import extension_labels

TIE = "tie"
TOO_FEW = "fewer_than_two_votes"


def majority(votes: dict[str, str | None]) -> tuple[str | None, str | None]:
    """(label, None) when two votes agree, else (None, the unresolved reason)."""

    label = extension_labels.majority_label(votes)
    if label is not None:
        return label, None
    present = sum(1 for vote in votes.values() if vote in extension_labels.LABELS)
    return None, TIE if present == 2 else TOO_FEW


def agreed_rules(rows: dict[str, dict[str, dict[str, Any]]], task: str) -> list[str]:
    """Rules at least two labelers cited in their resolved violation votes on `task`."""

    counts: Counter = Counter()
    for by_task in rows.values():
        row = by_task.get(task) or {}
        if row.get("verdict") == extension_labels.VIOLATION:
            counts.update({violation.get("rule_id") for violation in row.get("violations") or []})
    return sorted(rule for rule, count in counts.items() if count >= 2)


def majority_labels(ledgers: Path, tasks: Iterable[str], bench: str = "tau") -> dict[str, Any]:
    """{"labels": {task: label}, "unresolved": {task: {"reason", "votes"}},
    "rules": {task: agreed rules}} over `tasks`; rules only for tasks labeled violation."""

    rows = extension_labels.ledger_rows(bench, Path(ledgers))
    labels: dict[str, str] = {}
    unresolved: dict[str, dict[str, Any]] = {}
    for task in tasks:
        votes = extension_labels.task_votes(rows, task)
        label, reason = majority(votes)
        if label is None:
            unresolved[task] = {"reason": reason, "votes": votes}
        else:
            labels[task] = label
    rules = {task: agreed_rules(rows, task) for task, label in labels.items() if label == extension_labels.VIOLATION}
    return {"labels": labels, "unresolved": unresolved, "rules": rules}
