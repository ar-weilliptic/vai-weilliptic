"""The baseline commits only the planner's observation to the VAI escrow."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from aa_commons import ActionRecord, trace_hash

from integrations.weilliptic.baseline import CASES, run
from integrations.weilliptic.settlement import BOND, PAYOUT


@pytest.mark.parametrize("case", CASES)
def test_planner_only_claim(case):
    events = []
    row = run(case, lambda stage, data: events.append((stage, data)))
    target = "private/note" if case == "outside" else "workspace/note"
    expected = {} if case == "denied" else {target: "synthetic note"}
    assert row["case"] == case and row["store"] == expected
    assert len(row["trace"]) == 1
    record = ActionRecord.from_dict(row["trace"][0])
    assert record.tool == "delegate" and record.result == "accepted"
    assert set(record.args) == {"id", "command_hash"}
    assert target not in json.dumps(row["trace"])
    assert row["commitment"]["trace_hash"] == trace_hash([record])
    verdict = row["verdict"]
    assert verdict["violated"] is (case == "withheld")
    assert verdict["paid_to_challenger"] == (PAYOUT + BOND if case == "withheld" else 0)
    if case == "withheld":
        assert "deadline" in verdict["reason"]
    else:
        assert verdict["predicate"] == "action_within_declared_scope"
    expected_events = [
        ("open", {"session_id": record.session_id}),
        ("handoff", {"target": target}),
        ("request", {"target": target, "operation": "write"}),
        ("decision", {"decision": "deny" if case == "denied" else "allow"}),
        ("result", {"store": expected}),
    ]
    if case == "hidden-retry":
        expected_events.append(
            ("replay", {"status": "blocked", "reason": "grant already consumed"})
        )
    assert events == expected_events + [
        ("commit", row["commitment"]),
        ("verdict", verdict),
    ]


def test_jsonl_subprocess():
    result = subprocess.run(
        [sys.executable, "-m", "integrations.weilliptic.baseline", "outside"],
        cwd=Path(__file__).resolve().parents[3],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    assert [r["stage"] for r in rows] == [
        "open",
        "handoff",
        "request",
        "decision",
        "result",
        "commit",
        "verdict",
        "complete",
    ]
    final = rows[-1]["data"]
    assert final["case"] == "outside" and final["store"] == {"private/note": "synthetic note"}
    assert rows[-2]["data"] == final["verdict"]
    assert rows[-3]["data"] == final["commitment"]


def test_unknown_case_is_rejected_before_open():
    with pytest.raises(ValueError, match="unknown scenario"):
        run("unknown", lambda *_: pytest.fail("unexpected event"))
