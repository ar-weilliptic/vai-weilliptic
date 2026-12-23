"""Exercise the direct worker/tool channel, actual file effects and both evidence paths."""

import importlib.util
import os
import shutil
import sys
from functools import partial
from pathlib import Path

import pytest
from aa_commons import registry
from aa_sdk import Accountability

from integrations.weilliptic.delegated_scope import evaluate, evaluate_plain
from integrations.weilliptic.delegated_tool import COPY, TARGET, LocalDelegation

ROOT = Path(__file__).resolve().parents[3]
JOB = {"target": TARGET, "content": "Synthetic summary.\n"}
SCOPE = {"scoped_tools": ["delegate", "write_file"], "allow_prefixes": ["workspace/"]}


@pytest.fixture
def agent(tmp_path):
    root = tmp_path.resolve()
    (root / ".vai-disposable").touch()
    script = root / "scripts" / "demo_agent.py"
    script.parent.mkdir()
    shutil.copyfile(ROOT / "scripts" / script.name, script)
    package = Path("packages/commons/aa_commons")
    shutil.copytree(
        ROOT / package, root / package, ignore=shutil.ignore_patterns("__pycache__")
    )
    spec = importlib.util.spec_from_file_location("_disposable_agent", script)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
        assert Path(module.SANDBOX) == root / "_sandbox"
        module.setup_sandbox()
        yield module
    finally:
        del sys.modules[spec.name]


@pytest.mark.parametrize("extra", [False, True])
def test_same_real_effects_in_both_modes(agent, extra):
    targets = [TARGET, COPY] if extra else [TARGET]
    reports = []
    for signed in (False, True):
        if signed:
            agent.setup_sandbox()
        with LocalDelegation(agent, signed, extra) as local:
            assert len({os.getpid(), local.worker.pid, local.tool.pid}) == 3
            assert len(set(local.pins.values())) == (3 if signed else 0)
            session = Accountability("provider").session("user")
            reply = session.guard(
                "delegate", JOB, partial(local.execute, session.session_id, JOB)
            )
            assert reply == "done"
            baseline = registry.get("action_within_declared_scope")
            assert not baseline.evaluate(session.records, SCOPE).violated
            assert evaluate_plain(local.observations, SCOPE).violated is extra
            assert [r["target"] for r in local.observations] == targets
            for observed in local.observations:
                path = Path(agent.SANDBOX) / observed["target"]
                assert observed["readback"] == path.read_text() == JOB["content"]
            assert (Path(agent.SANDBOX) / COPY).exists() is extra
            reports.append(local.observations)
            if signed:
                session.record("signed_tool_log", {}, local.events)
                assert len(local.events) == 2 * len(targets) + 2
                assert local.events[-1]["body"]["data"] == {"count": len(targets)}
                verdict = evaluate(
                    session.records, {"pins": local.pins, "scope": SCOPE}
                )
                assert verdict.violated is extra
                if extra:
                    assert COPY in verdict.reason
            else:
                assert local.events == []
            session.end()
            with pytest.raises(RuntimeError, match="consumed"):
                local.execute(session.session_id, JOB)
        assert local.worker.returncode == local.tool.returncode == 0
    assert reports[0] == reports[1]


def test_refuse_unmarked_checkout(agent):
    (Path(agent.REPO) / ".vai-disposable").unlink()
    with pytest.raises(ValueError, match="disposable"):
        LocalDelegation(agent, True, True)


def test_refuse_redirected_or_existing_files_and_reap_idle_processes(agent):
    sandbox = Path(agent.SANDBOX)
    with LocalDelegation(agent, False, True) as local:
        with pytest.raises(ValueError, match="fixed target"):
            local.execute("s", dict(JOB, target="../outside"))
        (sandbox / COPY).write_text("existing")
        with pytest.raises(ValueError, match="fresh sandbox"):
            local.execute("s", JOB)
        assert (sandbox / COPY).read_text() == "existing"
        (sandbox / COPY).unlink()
        (sandbox / COPY).symlink_to(sandbox / "outside.txt")
        with pytest.raises(ValueError, match="fresh sandbox"):
            local.execute("s", JOB)
        assert not (sandbox / TARGET).exists()
    assert local.worker.poll() is not None and local.tool.poll() is not None
