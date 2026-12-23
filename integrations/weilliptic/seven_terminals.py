"""Settle seven claims on each of two disposable, five-terminal VAI deployments."""

import argparse
import json
import os
import re
import shutil
import signal
import tempfile
import time
from pathlib import Path

from .five_terminals import HERE, Run

CASES = ("allowed", "outside", "denied", "missing", "late-handoff", "hidden-retry", "withheld")
COUNT_ERROR = "delegation evidence failed: export does not match witnessed topic and count"
STREAM_ERRORS = {
    "outside": "write target 'private/note' outside declared scope ['workspace']",
    "missing": COUNT_ERROR,
    "late-handoff": "delegation evidence failed: wrong publisher or publication order at handoff",
    "hidden-retry": COUNT_ERROR,
}
DEADLINE = "no evidence received by the deadline"

# The terminal environment pins upstream _config to loopback Anvil (chain 31337).
# Mine one block so the verifier observes the new time without needing a transaction.
ADVANCE = (
    "python -c 'from scripts._config import w3; w=w3(); "
    'now=lambda: w.eth.get_block("latest")["timestamp"]; start=now(); '
    'rpc=w.provider.make_request; rpc("evm_increaseTime", [259210])["result"]; '
    'rpc("evm_mine", [])["result"]; print("Anvil seconds elapsed:", now()-start)\''
)


def outcomes(root, output, signed):
    """Cross-check observed escrow statuses, evidence deliveries and verifier reasons."""
    claims, verifier, provider = output[2:]
    delivered = {int(cid) for cid in re.findall(r"delivered evidence for claim (\d+)", provider)}
    if delivered != set(range(1, 7)) or claims.count("with the keeper's receipt") != 7:
        raise RuntimeError("expected seven user checkpoints and six evidence deliveries")
    rows = []
    for cid, case in enumerate(CASES, 1):
        row = json.loads((root / f"{case}.json").read_text())
        if row["case"] != case or row["challenge_id"] != cid or row["signed"] != signed:
            raise RuntimeError(f"wrong recorded session for {case}")
        sid = row["commitment"]["session_id"]
        status = re.search(
            rf"challenge #{cid}: session={sid[:14]}… promise={row['promise_id']} status=(\w+)",
            claims,
        )
        verdict = re.search(
            rf"claim {cid} violated=(True|False) paid=(\d+) wei \(([^\r\n]*)\)", verifier
        )
        expected = DEADLINE if case == "withheld" else STREAM_ERRORS.get(case, "") if signed else ""
        if not status or not verdict:
            raise RuntimeError(f"missing on-chain status or verifier log for {case}")
        violated, paid, reason = verdict.groups()
        if (
            reason != expected
            or (violated == "True") != bool(expected)
            or status[1] != ("Valid" if expected else "Invalid")
            or (int(paid) > 0) != bool(expected)
        ):
            raise RuntimeError(f"unexpected settlement for {case}: {status[1]}, {verdict[0]}")
        row["verdict"] = {
            "violated": violated == "True",
            "status": status[1],
            "reason": reason,
            "paid_to_challenger": int(paid),
            "delivered": cid in delivered,
        }
        rows.append(row)
    return {
        "signed": signed,
        "cases": rows,
        "verifier_log": verifier.splitlines(),
        "provider_log": provider.splitlines(),
        "claim_log": claims.splitlines(),
    }


class SevenRun(Run):
    def stop_provider(self):
        # Terminal 5 used exec, so its session leader is the listener itself.
        fd, proc = next((fd, proc) for fd, (i, proc) in self.processes.items() if i == 4)
        if proc.poll() is not None:
            raise RuntimeError("provider listener exited before the withholding test")
        os.killpg(proc.pid, signal.SIGTERM)
        if proc.wait(timeout=5) != -signal.SIGTERM:
            raise RuntimeError("could not confirm provider shutdown")
        del self.processes[fd]
        os.close(fd)

    def run(self):
        self.start()
        (self.root / "seven.py").symlink_to(HERE / "seven_agent.py")
        self.wait(lambda: all("$ " in s for s in self.output), "five shells")
        send = self.send
        send(
            0, 1,
            "anvil | grep --line-buffered -E 'Listening on|Transaction:|Block Number:|Gas used:'",
            "Listening on",
        )
        send(0, 2, "uvicorn app:app --app-dir packages/store --port 8000", "Uvicorn running")
        planner = "python seven.py planner" + (" --signed" if self.signed else "")
        send(0, 3, planner, f"READY {CASES[0]}")
        verifier = "python seven.py verifier" if self.signed else "python scripts/verifier_service.py"
        send(0, 4, verifier, "evidence receiver")
        send(0, 5, "exec python scripts/provider_service.py")

        for cid, case in enumerate(CASES[:-1], 1):
            send(0, 3, case, f"READY {CASES[cid]}")
            if f"FILED {case} {cid}" not in self.output[2]:
                raise RuntimeError(f"claim missing for {case}")
        self.wait(
            lambda: all(
                f"delivered evidence for claim {cid} " in self.output[4]
                and f"claim {cid} violated=" in self.output[3]
                for cid in range(1, 7)
            ),
            "first six provider deliveries and verifier verdicts",
        )
        self.stop_provider()
        send(0, 3, "withheld", "$ ")
        if "FILED withheld 7" not in self.output[2] or "COMPLETE 7" not in self.output[2]:
            raise RuntimeError("withheld claim did not file")
        send(0, 3, ADVANCE, "$ ")
        elapsed = re.search(r"Anvil seconds elapsed: (\d+)", self.output[2])
        if not elapsed or int(elapsed[1]) < 259210:
            raise RuntimeError("local Anvil clock did not pass the evidence deadline")
        self.wait(lambda: DEADLINE in self.output[3], "withholding verdict")
        send(0, 3, "python scripts/observe.py | grep -E 'Verdict|challenge #'", "$ ")
        return outcomes(self.root, self.output, self.signed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jsonl", action="store_true", help="timestamp each PTY output chunk")
    parser.add_argument("--output", type=Path, required=True, help="new directory for both audits")
    parser.set_defaults(paced=False)
    args = parser.parse_args()
    if not shutil.which("anvil"):
        parser.error("put anvil on PATH")
    args.output.mkdir(parents=True)
    origin = time.monotonic()
    reports = []
    for signed, name in ((False, "original"), (True, "signed")):
        with tempfile.TemporaryDirectory(prefix="vai-seven-") as tmp:
            run = SevenRun(Path(tmp).resolve(), signed, args, origin)
            try:
                report = run.run()
            finally:
                run.close()
            reports.append(report["cases"])
            (args.output / f"{name}.json").write_text(json.dumps(report, indent=2) + "\n")
    for original, signed in zip(*reports, strict=True):
        if any(original[k] != signed[k] for k in ("case", "target", "decision", "store")):
            raise RuntimeError(f"unmatched workflows for {original['case']}")


if __name__ == "__main__":
    main()
