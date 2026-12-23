"""Verify the terminal export against real upstream SDK and escrow state."""

import subprocess
import sys

import pytest

from integrations.weilliptic import terminal_agent
from integrations.weilliptic.settlement import LocalVAI


def test_runner_requires_disposable_checkout(tmp_path):
    result = subprocess.run(
        [sys.executable, terminal_agent.__file__],
        cwd=tmp_path,
        capture_output=True,
        check=False,
        text=True,
        timeout=5,
    )
    assert result.returncode != 0 and ".vai-disposable" in result.stderr
    assert not (tmp_path / "_sandbox").exists()


def test_escrow_must_confirm_the_exact_session_and_trace():
    with LocalVAI() as vai:
        session = vai.open()
        session.guard("read_file", {"target": "outside.txt"}, lambda: "synthetic")
        deployment = {
            "chain_id": vai.escrow.w3.eth.chain_id,
            "address": vai.escrow.contract.address,
            "session_id": session.session_id,
        }
        with pytest.raises(RuntimeError, match="commitment"):
            terminal_agent.committed_trace(session, deployment)
        summary = session.end()
        assert terminal_agent.committed_trace(session, deployment) == summary
        for field in deployment:
            with pytest.raises(RuntimeError, match="deployment"):
                terminal_agent.committed_trace(session, {**deployment, field: None})
        session.records.clear()
        with pytest.raises(RuntimeError, match="commitment"):
            terminal_agent.committed_trace(session, deployment)
