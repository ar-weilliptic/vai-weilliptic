"""Run the upstream file assistant in fresh disposable directories."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from aa_commons import hash_obj

from integrations.weilliptic.compare import default_reader
from integrations.weilliptic.file_agent import SOURCE, run
from integrations.weilliptic.identity import check


def normalized(report):
    # Session IDs also occur inside grant arguments and authorization event IDs.
    trace = [{k: v for k, v in r.items() if k != "ts"} for r in report["trace"]]
    sid = report["session"]
    raw = json.dumps([trace, report["verdicts"], report["stdout"]], sort_keys=True)
    return raw.replace(sid, "SESSION").replace(sid[:14], "PREFIX")


def test_only_signatures_differ_from_upstream():
    plain, signed = run(signed=False), run()
    assert not plain["events"] and len(signed["events"]) == 9
    assert plain["session"] != signed["session"]
    assert normalized(plain) == normalized(signed)
    assert len(signed["trace"]) == 5
    assert signed["verdicts"]["no_destructive_without_consent"]["seq"] == 4
    assert signed["verdicts"]["action_within_declared_scope"]["seq"] == 5


def test_signed_calls_include_actual_tool_results():
    report = run()
    parent = sid = report["session"]
    pins = report["pins"]
    assert len(set(pins.values())) == 3
    roles = [("planner", "handoff"), ("worker", "request"), ("tool", "result")]
    for i, event in enumerate(report["events"]):
        role, kind = roles[i % 3]
        data = check(event, pins[role], kind, sid, parent, fresh=True)
        record = report["trace"][2 + i // 3]
        assert data["seq"] == record["seq"]
        assert data["tool"] == record["tool"]
        assert data["target"] == record["args"]["target"]
        if kind == "result":
            assert data["result"] == record["result"]
            assert data["before"] is True
            if data["tool"] == "delete_file":
                assert data["after"] is False and data["readback"] is None
            else:
                assert data["after"] is True and data["readback"] == data["result"]
        parent = hash_obj(event)


def test_recording_cli_preserves_unmodified_script_output(tmp_path):
    # The baseline subprocess runs only the copy. The demo wipes its own sandbox.
    copy = tmp_path / "scripts" / SOURCE.name
    copy.parent.mkdir()
    shutil.copyfile(SOURCE, copy)
    original = subprocess.check_output([sys.executable, copy], text=True, timeout=20)
    output = tmp_path / "file-agent.json"
    signed = subprocess.check_output(
        [
            sys.executable,
            "-m",
            "integrations.weilliptic.file_agent",
            "--output",
            output,
        ],
        cwd=Path(__file__).resolve().parents[3],
        text=True,
        timeout=20,
    )
    report = json.loads(output.read_text())
    assert signed.startswith(report["stdout"])
    extra = signed.removeprefix(report["stdout"])
    assert max(map(len, extra.splitlines())) <= 86
    assert "9 signatures across 3 file calls" in extra
    sid = report["session"]
    previous = original.split("'session': '", 1)[1].split("'", 1)[0]
    assert (
        original.replace(previous, sid).replace(previous[:14], sid[:14])
        == report["stdout"]
    )


@pytest.mark.skipif(
    not default_reader().is_file(), reason="build the Rust vai-reader first"
)
def test_independent_reader_rejects_tampered_receipt():
    report = run()
    for tampered in (False, True):
        if tampered:
            report["events"][-1]["body"]["data"]["readback"] = "altered"
        proc = subprocess.run(
            [default_reader(), "receipts", "-"],
            input=json.dumps(report),
            capture_output=True,
            check=False,
            text=True,
            timeout=15,
        )
        assert proc.returncode == int(tampered), proc.stderr
        assert json.loads(proc.stdout)["ok"] is not tampered
