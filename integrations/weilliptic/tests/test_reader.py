"""Replay the Python demo with the independent, offline Rust reader."""

import json
import os
import subprocess
from copy import deepcopy
from hashlib import sha3_256
from pathlib import Path

import pytest
from aa_commons import hash_obj

from integrations.weilliptic import demo
from integrations.weilliptic.identity import new_wallet, sign
from integrations.weilliptic.stream import _entry_hash

DEFAULT_TARGET = Path(__file__).resolve().parents[1] / "reader" / "target"
READER = Path(os.environ.get("CARGO_TARGET_DIR", DEFAULT_TARGET)) / "debug" / "vai-reader"
pytestmark = pytest.mark.skipif(not READER.is_file(), reason="build the Rust vai-reader first")


@pytest.fixture(scope="session")
def captures():
    # Save each independent snapshot before the next demo case reuses the dict.
    snapshot = {}
    return {row["case"]: (row, deepcopy(snapshot)) for row in demo.run(snapshot=snapshot)}


def read(report, *args, code=0):
    proc = subprocess.run(
        [READER, "report", "-", *args],
        input=json.dumps(report),
        text=True,
        capture_output=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == code, (proc.stdout, proc.stderr)
    return json.loads(proc.stdout)


def save(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_reader_checks_evidence_independently_of_settlement(captures):
    # The out-of-scope write and late VAI delivery have valid stream evidence.
    rows = [row for row, _ in captures.values()]
    results = read(rows, code=1)
    assert [r["case"] for r in results] == list(demo.CASES)
    assert {r["case"] for r in results if not r["ok"]} == {
        "missing",
        "hidden-retry",
        "late-handoff",
    }
    problems = {r["case"]: r["reason"] for r in results if not r["ok"]}
    assert "3 of 4" in problems["missing"]
    assert "4 of 5" in problems["hidden-retry"]
    assert "publication order" in problems["late-handoff"]
    assert all(r["ok"] for r in read(rows[:2]))


def test_reader_compares_export_to_independent_snapshot(captures, tmp_path):
    path = tmp_path / "snapshot.json"
    row, full = captures["allowed"]
    result = read(row, "--snapshot", save(path, full))
    assert result["ok"] and result["observed"] == result["exported"] == 4

    # A self-consistent prefix of a valid read still disagrees with its close.
    prefix = dict(
        full,
        records=full["records"][:-1],
        count=3,
        head=full["records"][-2]["entry_hash"],
    )
    rejected = read(row, "--snapshot", save(path, prefix), code=1)
    assert "snapshot and witness disagree" in rejected["reason"]

    row, full = captures["hidden-retry"]
    rejected = read(row, "--snapshot", save(path, full), code=1)
    assert rejected["observed"] == rejected["witnessed"] == 5
    assert rejected["exported"] == 4 and "4 of 5" in rejected["reason"]


def test_external_anchor_pins_commitment_and_roles(captures, tmp_path):
    row, full = captures["allowed"]
    path = tmp_path / "anchor.json"
    anchor = {
        "contract": full["contract"],
        "pins": row["pins"],
        "commitment": row["commitment"],
    }
    result = read(row, "--anchor", save(path, anchor))
    assert result["ok"] and "external" in result["trust"]
    for mismatch in (
        dict(anchor, pins=dict(row["pins"], worker=new_wallet().get_address())),
        dict(anchor, commitment=captures["denied"][0]["commitment"]),
    ):
        rejected = read(row, "--anchor", save(path, mismatch), code=1)
        assert "anchor mismatch" in rejected["reason"]


def test_wrong_session_and_uncommitted_changes(captures):
    row = deepcopy(captures["allowed"][0])
    row["trace"][1]["ts"] += 1
    assert "trace commitment mismatch" in read(row, code=1)["reason"]
    row["trace"][1]["session_id"] = captures["denied"][0]["commitment"]["session_id"]
    row["commitment"]["trace_hash"] = hash_obj(row["trace"])
    assert "unbound VAI actions" in read(row, code=1)["reason"]


@pytest.mark.parametrize(
    ("fault", "reason"),
    [
        ("changed", "stream head mismatch"),
        ("signer", "wrong result key"),
        ("trace", "unbound result headers"),
        ("signature", "invalid result signature"),
        ("session", "wrong result binding"),
        ("publisher", "wrong publisher"),
    ],
)
def test_rehashed_export_still_requires_authentic_events(captures, fault, reason):
    row = deepcopy(captures["allowed"][0])
    root, report = row["trace"]
    evidence = report["result"]
    last = evidence["records"][-1]
    event = json.loads(last["payload"]["Inline"])
    other = captures["denied"][0]["commitment"]["session_id"]
    if fault == "changed":
        event["body"]["data"]["value"] = "rewritten"
    elif fault == "signer":
        event["key"] = evidence["checkpoint"]["key"]
    elif fault == "trace":
        event["headers"]["X-Weil-Trace-Id"] = other
    elif fault == "signature":
        event["headers"]["X-Signature"] = evidence["checkpoint"]["headers"]["X-Signature"]
    elif fault == "session":
        event["body"]["session"] = other
    elif fault == "publisher":
        last["publisher"] = row["pins"]["worker"]

    raw = json.dumps(event, separators=(",", ":"), sort_keys=True)
    last["payload"]["Inline"] = raw
    last["payload_hash"] = sha3_256(raw.encode()).hexdigest()
    last["entry_hash"] = _entry_hash(last)
    if fault != "changed":
        # Give the altered stream a valid new witness to reach the event checks.
        witness = new_wallet()
        row["pins"]["witness"] = witness.get_address()
        close = dict(evidence["checkpoint"]["body"]["data"], head=last["entry_hash"])
        evidence["checkpoint"] = sign(
            witness, "close", root["session_id"], root["args"]["id"], close
        )
    row["commitment"]["trace_hash"] = hash_obj(row["trace"])
    result = read(row, code=1)
    assert not result["ok"] and reason in result["reason"]


def test_malformed_input_is_a_cli_error():
    proc = subprocess.run(
        [READER, "report", "-"],
        input="{",
        text=True,
        capture_output=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 2 and proc.stderr


def test_viewer_download_is_rechecked(captures):
    row, snapshot = captures["allowed"]
    bundle = {
        "case": "allowed",
        "integrated": row,
        "snapshot": snapshot,
        "reader": {"ok": False},
    }
    assert read(bundle)["ok"]
    bundle["reader"]["ok"] = True
    bundle["snapshot"] = dict(snapshot, head="bogus")
    assert "head mismatch" in read(bundle, code=1)["reason"]
