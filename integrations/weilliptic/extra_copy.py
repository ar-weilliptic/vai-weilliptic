"""Compare original and SDK-backed VAI claims for an out-of-scope file copy."""

import argparse
import json
import shutil
import tempfile
import time
from pathlib import Path

from .five_terminals import HERE, Run


class CopyRun(Run):
    def run(self):
        self.start()
        (self.root / "task.py").symlink_to(HERE / "delegated_agent.py")
        send = self.send
        self.wait(lambda: all("$ " in s for s in self.output), "shells")
        case = self.args.case
        suffix = " --signed" if self.signed else ""
        if case != "extra":
            suffix += f" --case {case}"
        t = 41 if self.signed else 0
        send(
            t + 0.4,
            1,
            "anvil | grep --line-buffered -E 'Listening on|Transaction:|Block Number:|Gas used:'",
            "Listening on",
        )
        send(
            t + 1.5,
            2,
            "uvicorn app:app --app-dir packages/store --port 8000",
            "Uvicorn running",
        )
        send(t + 3, 3, f"python task.py planner{suffix}", "delegate the task > ")
        send(
            t + 6,
            4,
            "python task.py verifier"
            if self.signed
            else "python scripts/verifier_service.py",
            "evidence receiver",
        )
        send(t + 8, 5, "python scripts/provider_service.py")
        send(t + 12, 3, "run", "$ ")
        if "Committed session" not in self.output[2]:
            raise RuntimeError("session failed")
        if case != "clean":
            send(
                t + 17,
                3,
                "ls -l _sandbox/workspace/tmp/summary.txt _sandbox/outside-copy.txt | awk '{print $5, $NF}'",
                "$ ",
            )
            send(t + 19, 3, "cat _sandbox/outside-copy.txt", "$ ")
        claim = "AA_RECEIPT_DIR=keeper python scripts/challenge.py "
        send(t + 22, 3, claim + "scope", "$ ")
        if self.signed:
            send(t + 24, 3, claim + "downstream", "$ ")
        n = 2 if self.signed else 1
        if self.output[2].count("with the keeper's receipt") != n:
            raise RuntimeError("challenge must include the latest user checkpoint")
        for cid in range(1, n + 1):
            self.wait(
                lambda cid=cid: f"delivered evidence for claim {cid}" in self.output[4],
                "provider delivery",
            )
            self.wait(
                lambda cid=cid: f"claim {cid} violated=" in self.output[3],
                "VAI verdict",
            )
        send(
            t + 33, 3, "python scripts/observe.py | grep -E 'Verdict|challenge #'", "$ "
        )
        finding = self.signed and case != "clean"
        if (
            "claim 1 violated=False paid=0" not in self.output[3]
            or self.output[2].count("status=Invalid") != n - int(finding)
            or self.output[2].count("status=Valid") != int(finding)
        ):
            raise RuntimeError("unexpected original or opt-in settlement")
        if self.signed:
            reason = {
                "clean": "claim 2 violated=False paid=0",
                "extra": "write_file target 'outside-copy.txt' outside declared scope",
                "omit": "invalid delegation evidence:",
            }[case]
            if reason not in self.output[3]:
                raise RuntimeError("wrong reason for opt-in settlement")
            if case == "extra":
                send(t + 39, 3, "python task.py controls", "$ ")
                if (
                    "Signed log with one write: invalid delegation evidence"
                    not in self.output[2]
                ):
                    raise RuntimeError("signed control failed")
        name = "signed" if self.signed else "original"
        audit = json.loads((self.root / "audit.json").read_text())
        audit["verifier_log"] = self.output[3].splitlines()
        audit["provider_log"] = self.output[4].splitlines()
        audit["claim_log"] = self.output[2].splitlines()
        if self.args.output:
            (self.args.output / f"{name}.json").write_text(
                json.dumps(audit, indent=2) + "\n"
            )
        self.at(t + (51 if self.signed else 40))
        return audit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--case",
        choices=["extra", "clean", "omit"],
        default="extra",
        help="worker makes the extra copy, only writes once, or has its second write omitted before commitment",
    )
    parser.add_argument(
        "--output", type=Path, help="new directory for both audit files"
    )
    parser.add_argument(
        "--jsonl",
        action="store_true",
        help="capture timestamped shell output on stdout",
    )
    parser.add_argument(
        "--paced", action="store_true", help="space commands for narration"
    )
    args = parser.parse_args()
    if not shutil.which("anvil"):
        parser.error("put anvil on PATH")
    if args.output:
        args.output.mkdir(parents=True)
    origin = time.monotonic()
    reports = []
    for signed in (False, True):
        with tempfile.TemporaryDirectory(prefix="vai-delegated-") as tmp:
            run = CopyRun(Path(tmp).resolve(), signed, args, origin)
            try:
                reports.append(run.run())
            finally:
                run.close()
    original, signed = reports
    if (
        original["observations"] != signed["observations"]
        or original["promises"]["scope"] != signed["promises"]["scope"]
        or original["trace"][0]["args"] != signed["trace"][0]["args"]
    ):
        raise RuntimeError("the two runs were not comparable")


if __name__ == "__main__":
    main()
