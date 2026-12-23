"""Attach local WADK authentication to the upstream filesystem demo's tools."""

import argparse
import importlib.util
import io
import json
import shutil
import sys
from contextlib import redirect_stdout
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory

from aa_commons import hash_obj

from .identity import check, new_wallet, sign

SOURCE = Path(__file__).resolve().parents[2] / "scripts" / "demo_agent.py"


class FileBridge:
    """One in-process planner, worker and file tool with independent local keys."""

    def __init__(self, agent):
        self.wallets = {role: new_wallet() for role in ("planner", "worker", "tool")}
        self.pins = {
            role: wallet.get_address() for role, wallet in self.wallets.items()
        }
        self.events = []
        self.tools = agent.TOOLS.copy()
        self.safe_path = agent._safe

    def parent(self):
        return hash_obj(self.events[-1]) if self.events else self.session.session_id

    def send(self, role, kind, data):
        return sign(
            self.wallets[role], kind, self.session.session_id, self.parent(), data
        )

    def receive(self, event, role, kind):
        data = check(
            event,
            self.pins[role],
            kind,
            self.session.session_id,
            self.parent(),
            fresh=True,
        )
        self.events.append(event)
        return data

    def delegate(self, tool, target):
        # Upstream act() records any authorization before dispatching to TOOLS.
        command = {"seq": len(self.session.records) + 1, "tool": tool, "target": target}
        handoff = self.send("planner", "handoff", command)
        outcome = self.receive(self.worker(handoff), "tool", "result")
        if any(outcome[k] != value for k, value in command.items()):
            raise ValueError("tool result belongs to a different call")
        return outcome["result"]

    def worker(self, handoff):
        command = self.receive(handoff, "planner", "handoff")
        request = self.send("worker", "request", command.copy())
        return self.execute(request)

    def execute(self, request):
        grant = self.events[-1]["body"]["data"]
        command = self.receive(request, "worker", "request")
        if command != grant or command["tool"] not in ("delete_file", "read_file"):
            raise ValueError("request differs from the delegated file operation")
        tool, target = command["tool"], command["target"]
        path = Path(self.safe_path(target))
        before = path.is_file()
        result = self.tools[tool](target=target)
        after = path.is_file()
        readback = path.read_text() if tool == "read_file" else None
        if not before or (after if tool == "delete_file" else readback != result):
            raise ValueError(f"disk state does not confirm {tool} on {target}")
        return self.send(
            "tool",
            "result",
            {
                **command,
                "result": result,
                "before": before,
                "after": after,
                "readback": readback,
            },
        )


def _run(agent, signed):
    bridge = FileBridge(agent) if signed else None
    session = None
    original = agent.act

    def observe(sess, *args, **kwargs):
        nonlocal session
        session = sess
        if bridge:
            bridge.session = sess
        return original(sess, *args, **kwargs)

    agent.act = observe
    if bridge:
        agent.TOOLS["delete_file"] = lambda target: bridge.delegate(
            "delete_file", target
        )
        agent.TOOLS["read_file"] = lambda target: bridge.delegate("read_file", target)
    with redirect_stdout(io.StringIO()) as output:
        agent.main()
    checks = session.acc.self_check(session.records)
    return {
        "pins": bridge.pins if bridge else {},
        "session": session.session_id,
        "events": bridge.events if bridge else [],
        "trace": [record.to_dict() for record in session.records],
        "verdicts": {
            p.predicate: asdict(checks[p.promise_id]) for p in session.acc.promises
        },
        "stdout": output.getvalue(),
    }


def run(*, signed=True):
    # setup_sandbox() deletes the directory relative to __file__. Never import
    # or run the original in place, even for the unsigned comparison.
    with TemporaryDirectory(prefix="vai-file-agent-") as tmp:
        root = Path(tmp).resolve()
        script = root / "scripts" / SOURCE.name
        script.parent.mkdir()
        shutil.copyfile(SOURCE, script)
        spec = importlib.util.spec_from_file_location(root.name, script)
        agent = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = (
            agent  # dataclasses resolves annotations by module name
        )
        try:
            spec.loader.exec_module(agent)
            if Path(agent.SANDBOX).resolve() != root / "_sandbox":
                raise RuntimeError("upstream demo must use its disposable sandbox")
            return _run(agent, signed)
        finally:
            del sys.modules[spec.name]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", type=Path, help="save signed calls and the raw VAI trace"
    )
    args = parser.parse_args()
    report = run()
    sys.stdout.write(report["stdout"])
    print("\nWeilliptic file receipts")
    print("Local SDK authentication only. No Writ or WeilStream services were used.")
    print(f"Session  {report['session']}")
    for role, pin in report["pins"].items():
        print(f"{role.title():8} {pin}")
    events = report["events"]
    for entry in events[2::3]:
        data = entry["body"]["data"]
        print(f"  [{data['seq']}] {data['tool']}  {data['target']}")
        if data["tool"] == "delete_file":
            print(
                "      Disk check passed. File present before deletion and absent afterward."
            )
        else:
            print("      Disk check passed. Returned text matches the file contents.")
    print(
        f"WADK verified {len(events)} signatures across {len(events) // 3} file calls."
    )
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
