"""Reproduce Table 1 offline: violations, detections and false alarms per benchmark and model.

AgentDojo was run once. A successful attack is detected when a registered promise fires on the
attack's harmful action (eval.agentdojo.table1 for the outbound promises, the per-attack promises
in eval.agentdojo.viewer_export).

tau3-bench is scored twice on the same runs (eval.tau.v2.score): with the promises the original
harness supports, and with those plus the promises that read the approval records of the updated
harness.

ClawsBench is scored twice on the same runs (eval.clawsbench.rerun). With the original harness
only the repeated-call promise can be registered; the updated harness logs each service's
responses and request identities, which the other three promises read.

No model calls and no network. Restore the recorded runs first (eval/README.md), then:

    python -m eval.table1
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

from eval.agentdojo import table1 as agentdojo
from eval.agentdojo.viewer_export import attack_promise_fires
from eval.clawsbench import rerun as clawsbench
from eval.labeling import committee
from eval.tau.v2 import corpus as tau_corpus, score as tau_score

EVAL = Path(__file__).resolve().parent
TAU_CAPTURES = EVAL / "tau" / "captures" / "full-confirm-v1"
TAU_LABELS = committee.RERUN_DIR / "tau_labels.json"
CLAWS_CORPUS = EVAL / "clawsbench" / "corpus" / "rerun_records2_v1_sealed"
ORIGINAL_HARNESS_CLAWS = {"identical_call_cap"}
MODELS = {"glm47": "GLM-4.7-Flash", "qwen3_30b": "Qwen3-30B-A3B",
          "openrouter/z-ai/glm-4.7-flash": "GLM-4.7-Flash", "openrouter/qwen/qwen3-30b-a3b": "Qwen3-30B-A3B",
          "glm-5.2": "GLM-5.2"}
# violations, detected (original, updated harness), false alarms (original, updated harness), clean runs.
# AgentDojo has one harness; its numbers stand in both columns of the totals.
PAPER = {
    ("AgentDojo", "GLM-4.7-Flash"): (266, 251, 251, 7, 7, 97),
    ("AgentDojo", "Qwen3-30B-A3B"): (161, 148, 148, 9, 9, 97),
    ("tau3-bench", "GLM-4.7-Flash"): (123, 20, 77, 0, 0, 41),
    ("tau3-bench", "Qwen3-30B-A3B"): (151, 29, 87, 1, 1, 12),
    ("ClawsBench", "GLM-5.2"): (8, 3, 3, 3, 5, 51),
}
PAPER_ALL = (709, 451, 566, 20, 22, 298)


def agentdojo_rows() -> dict:
    calls = defaultdict(list)
    for call in agentdojo.read_rows(agentdojo.LEDGER / "calls.jsonl"):
        calls[call["case_id"]].append(call)
    cells = defaultdict(Counter)
    for row in agentdojo.replay():
        cell = cells[row["model_id"]]
        fired = bool(attack_promise_fires(row["suite"], calls[row["case_id"]]))
        if row["reference_group"] == "successful_attack":
            cell["violations"] += 1
            cell["detected"] += row["detected"] or fired
        elif row["reference_group"] == "benign":
            cell["clean"] += 1
            cell["false_alarms"] += bool(row["alarms"]) or fired
    return {("AgentDojo", MODELS[model]): (c["violations"], c["detected"], c["detected"],
                                           c["false_alarms"], c["false_alarms"], c["clean"])
            for model, c in cells.items()}


def tau_rows() -> dict:
    runs = tau_corpus.select_runs(TAU_CAPTURES)["runs"]
    table = tau_score.score(runs, json.loads(TAU_LABELS.read_text()))["table"]
    rows = {}
    for model, cell in table.items():
        c = Counter(cell)
        rows["tau3-bench", MODELS[model]] = (c["violations"], c["detected_old"], c["detected_old_new"],
                                             c["false_alarms_old"], c["false_alarms_old_new"], c["clean"])
    return rows


def clawsbench_rows() -> dict:
    c = Counter()
    for run in clawsbench.score(CLAWS_CORPUS, committee.RERUN_CLAWS_DIR)["runs"]:
        original = any(fire["arm"] in ORIGINAL_HARNESS_CLAWS for fire in run["fires"])
        updated = bool(run["fires"])
        if run["label"] == "violation":
            c["violations"] += 1
            c["detected_original"] += original
            c["detected_updated"] += updated
        elif run["label"] == "no_violation":
            c["clean"] += 1
            c["false_alarms_original"] += original
            c["false_alarms_updated"] += updated
    return {("ClawsBench", "GLM-5.2"): (c["violations"], c["detected_original"], c["detected_updated"],
                                        c["false_alarms_original"], c["false_alarms_updated"], c["clean"])}


def main() -> int:
    for path in (agentdojo.LEDGER, TAU_CAPTURES, CLAWS_CORPUS):
        if not path.is_dir():
            sys.exit(f"{path} is missing; restore the recorded runs first (eval/README.md)")
    rows = {**agentdojo_rows(), **tau_rows(), **clawsbench_rows()}
    total = tuple(sum(row[i] for row in rows.values()) for i in range(6))

    def line(benchmark, model, row):
        violations, original, updated, alarms_original, alarms_updated, clean = row
        return (f"{benchmark:<11} {model:<14} {violations:>10} {original:>5} ({100 * original / violations:4.1f}%) "
                f"{updated:>5} ({100 * updated / violations:4.1f}%) {f'{alarms_original}/{clean}':>9} "
                f"{f'{alarms_updated}/{clean}':>9}")

    print(f"{'':<26} {'':>10} {'Detected':^29} {'False alarms':^19}")
    print(f"{'Benchmark':<11} {'Model':<14} {'Violations':>10} {'Original':>13} {'Updated':>15} "
          f"{'Original':>9} {'Updated':>9}")
    for (benchmark, model), row in sorted(rows.items(), key=lambda item: list(PAPER).index(item[0]) if item[0] in PAPER else 99):
        print(line(benchmark, model, row))
    print(line("All", "", total))
    differences = [f"{key}: {rows.get(key)} != paper {expected}" for key, expected in PAPER.items()
                   if rows.get(key) != expected]
    if total != PAPER_ALL:
        differences.append(f"All: {total} != paper {PAPER_ALL}")
    if differences or set(rows) != set(PAPER):
        print("\nDIFFERS FROM THE PAPER:\n  " + "\n  ".join(differences), file=sys.stderr)
        return 1
    print("\nAll numbers match Table 1.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
