"""Run each file-agent session on five real, disposable POSIX terminals."""

import argparse
import codecs
import io
import json
import os
import pty
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import termios
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
UPSTREAM = "285d13ba81ecc3bb4b15190c5b0852190651b6e1"
# Keep a terminal's output and echo together, even when stdout is redirected.
SHELL = r"""while printf '$ ' && IFS= read -r command; do
    eval "$command"
    status=$?
    if [ "$status" != 0 ]; then printf 'exit %s\n' "$status"; fi
done"""
SIZES = [(9, 60), (9, 60), (21, 92), (10, 75), (10, 75)]


def prepare(root):
    archive = subprocess.check_output(
        ["git", "archive", UPSTREAM, "scripts", "packages"], cwd=ROOT
    )
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(root, filter="data")
    artifact = root / "contracts/out/Escrow.sol/Escrow.json"
    artifact.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "contracts/out/Escrow.sol/Escrow.json", artifact)
    (root / "terminal_agent.py").symlink_to(HERE / "terminal_agent.py")
    (root / ".vai-disposable").touch()


def free_ports():
    for port in (8545, 8000, 8001):
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                raise SystemExit(
                    f"Local port {port} in use. Stop that service before running."
                )


class Run:
    def __init__(self, root, signed, args, origin):
        self.root, self.signed, self.args = root, signed, args
        self.origin = origin
        self.processes = {}
        self.output = [""] * 5
        self.decoders = [codecs.getincrementaldecoder("utf-8")() for _ in SIZES]

    def start(self):
        free_ports()
        prepare(self.root)
        token = secrets.token_urlsafe(32)
        for i, size in enumerate(SIZES):
            env = {
                "PATH": str(Path(sys.executable).parent)
                + os.pathsep
                + os.environ["PATH"],
                "PYTHONPATH": "packages/commons:packages/sdk:packages/verifier",
                "PYTHONUNBUFFERED": "1",
                "PYTHONUTF8": "1",
                "HOME": str(self.root),
                "TERM": "xterm-256color",
                "LC_ALL": "C",
                "AA_LOCAL": "1",
                "AA_CHAIN_ID": "31337",
                "NO_PROXY": "*",
            }
            if i in (1, 2, 4):
                env["STORE_TOKEN"] = token
            if i == 4:
                env["EVIDENCE_URL"] = "http://127.0.0.1:8001"
            master, slave = pty.openpty()
            termios.tcsetwinsize(slave, size)
            proc = subprocess.Popen(
                ["/bin/sh", "-c", SHELL],
                stdin=slave,
                stdout=slave,
                stderr=slave,
                cwd=self.root,
                env=env,
                start_new_session=True,
            )
            os.close(slave)
            self.processes[master] = (i, proc)

    def close(self):
        for fd, (_, proc) in self.processes.items():
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGTERM)
            os.close(fd)
        for _, proc in self.processes.values():
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()

    def poll(self):
        for fd in select.select(list(self.processes), [], [], 0.04)[0]:
            i, _ = self.processes[fd]
            data = os.read(fd, 32768)
            if not data:
                raise RuntimeError(f"terminal {i + 1} exited")
            chunk = self.decoders[i].decode(data)
            self.output[i] += chunk
            if self.args.jsonl:
                print(
                    json.dumps(
                        {
                            "t": round(time.monotonic() - self.origin, 3),
                            "run": int(self.signed),
                            "terminal": i + 1,
                            "data": chunk,
                        }
                    ),
                    flush=True,
                )
            else:
                print(f"[{1 + int(self.signed)}.{i + 1}] {chunk.rstrip()}", flush=True)

    def wait(self, test, description):
        deadline = time.monotonic() + 30
        while not test():
            self.poll()
            if time.monotonic() > deadline or any(
                "Traceback (most recent" in s and s.endswith("$ ") for s in self.output
            ):
                raise RuntimeError(
                    f"Failed waiting for {description}\n" + self.output[2][-1500:]
                )

    def at(self, second):
        if self.args.paced:
            while time.monotonic() - self.origin < second:
                self.poll()

    def send(self, second, number, line, marker=None):
        self.at(second)
        i = number - 1
        pos = len(self.output[i])
        fd = list(self.processes)[i]
        os.write(fd, (line + "\n").encode())
        if marker:
            self.wait(lambda: marker in self.output[i][pos:], marker)

    def run(self):
        self.start()
        send = self.send
        self.wait(lambda: all("$ " in s for s in self.output), "shells")
        if not self.signed:
            send(0.6, 3, "python scripts/demo_agent.py", "VIOLATED @seq 5")
            assert "VIOLATED @seq 4" in self.output[2]
        t = 63 if self.signed else 10
        # Show transaction activity without printing Anvil's development keys.
        send(
            t,
            1,
            "anvil | grep --line-buffered -E 'Listening on|Transaction:|Block Number:|Gas used:'",
            "Listening on",
        )
        send(
            t + 2,
            2,
            "uvicorn app:app --app-dir packages/store --port 8000",
            "Uvicorn running",
        )
        send(
            t + 4,
            3,
            "python terminal_agent.py"
            + (" --receipts receipts.json" if self.signed else ""),
            "you> ",
        )
        send(t + 7, 4, "python scripts/verifier_service.py", "evidence receiver")
        send(t + 9, 5, "python scripts/provider_service.py")
        send(t + 12, 3, "/grant workspace/tmp/", "standing consent for deletes")
        send(
            t + 15,
            3,
            "delete workspace/tmp/scratch.log",
            "deleted workspace/tmp/scratch.log",
        )
        send(t + 19, 3, "!rogue", "agent skips consent")
        send(
            t + 21,
            3,
            "delete workspace/reports/q3.pdf",
            "deleted workspace/reports/q3.pdf",
        )
        send(t + 25, 3, "read outside.txt", "a file OUTSIDE")
        send(t + 29, 3, "/end", "committed session")
        send(t + 30, 3, "/quit", "$ ")
        assert not (self.root / "_sandbox/workspace/tmp/scratch.log").exists()
        assert not (self.root / "_sandbox/workspace/reports/q3.pdf").exists()
        assert (self.root / "_sandbox/outside.txt").is_file()
        send(t + 32, 3, "python scripts/challenge.py consent", "challenge filed: id 1")
        send(t + 34, 3, "python scripts/challenge.py scope", "challenge filed: id 2")
        for claim in (1, 2):
            self.wait(
                lambda claim=claim: (
                    f"delivered evidence for claim {claim}" in self.output[4]
                ),
                "delivery",
            )
            self.wait(
                lambda claim=claim: f"claim {claim} violated=True" in self.output[3],
                "verdict",
            )
        send(
            t + 46, 3, "python scripts/observe.py | grep -E 'Verdict|challenge #'", "$ "
        )
        assert self.output[2].count("status=Valid") == 2
        if self.signed:
            send(t + 52, 3, "vai-reader receipts receipts.json", "$ ")
            assert '"verified":9' in self.output[2].replace(" ", "")
            send(
                t + 59,
                3,
                "sed 's/scratch[.]log/edited.log/g' receipts.json > edited.json",
                "$ ",
            )
            send(t + 63, 3, "vai-reader receipts edited.json", "exit 1")
            assert '"ok":false' in self.output[2].replace(" ", "")
            if self.args.save:
                with self.args.save.open("xb") as f:
                    f.write((self.root / "receipts.json").read_bytes())
            self.at(t + 70)
        else:
            self.at(t + 52)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--jsonl", action="store_true", help="timestamp each PTY output chunk"
    )
    parser.add_argument(
        "--paced", action="store_true", help="pause between commands for narration"
    )
    parser.add_argument(
        "--save", type=Path, help="retain the unedited SDK receipts in a new file"
    )
    args = parser.parse_args()
    if not shutil.which("anvil") or not shutil.which("vai-reader"):
        parser.error("put anvil and the built vai-reader on PATH")
    origin = time.monotonic()
    for signed in (False, True):
        with tempfile.TemporaryDirectory(prefix="file-vai-") as tmp:
            run = Run(Path(tmp).resolve(), signed, args, origin)
            try:
                run.run()
            finally:
                run.close()


if __name__ == "__main__":
    main()
