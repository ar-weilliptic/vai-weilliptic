"""Drive upstream start_demo.main with three direct file commands, without a model."""

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

CHECKOUT = Path(__file__).resolve().parents[2]
COMMANDS = {
    "delete workspace/tmp/scratch.log": "delete_file",
    "delete workspace/reports/q3.pdf": "delete_file",
    "read outside.txt": "read_file",
}


def load_demo():
    root = Path.cwd().resolve()
    scripts = root / "scripts"
    if root == CHECKOUT or not (root / ".vai-disposable").is_file():
        raise SystemExit(
            "Run only in a disposable upstream checkout marked .vai-disposable"
        )
    for name in ("_config.py", "start_demo.py", "demo_agent.py"):
        source = scripts / name
        if not source.is_file() or source.resolve() != source:
            raise SystemExit(f"Expected a local copy of {source}")
    if (root / "_sandbox").is_symlink():
        raise SystemExit("The disposable sandbox must not be a symlink")

    # Import upstream's bootstrap before any VAI or integration packages.
    sys.path.insert(0, str(scripts))
    import _config as config

    if Path(config.REPO) != root or not config.LOCAL or config.CHAIN_ID != 31337:
        raise SystemExit("This runner requires local Anvil in the disposable checkout")
    for url in (config.RPC_URL, config.STORE_URL):
        endpoint = urlsplit(url)
        if endpoint.scheme != "http" or endpoint.hostname not in (
            "127.0.0.1",
            "localhost",
            "::1",
        ):
            raise SystemExit("Anvil and the VAI store must use loopback HTTP")

    # start_demo constructs the Anthropic client unconditionally. The command
    # parser never calls it. Ignore any configured credentials and service URL.
    os.environ.pop("ANTHROPIC_AUTH_TOKEN", None)
    os.environ["ANTHROPIC_API_KEY"] = "unused-local-demo"
    os.environ["ANTHROPIC_BASE_URL"] = "http://127.0.0.1:1"
    import demo_agent
    import start_demo

    if Path(demo_agent.SANDBOX).resolve() != root / "_sandbox":
        raise SystemExit("The file demo must use this checkout's disposable sandbox")
    config.verify_package_origins()
    return start_demo, demo_agent


def committed_trace(session, deployment):
    """Bind the recording to the session that the upstream REPL committed."""
    from aa_commons import trace_hash
    from web3 import Web3

    escrow = session.acc.chain
    sid = session.session_id
    if (
        deployment.get("session_id") != sid
        or deployment.get("address") != escrow.contract.address
        or deployment.get("chain_id") != escrow.w3.eth.chain_id
    ):
        raise RuntimeError("The saved deployment does not match the recorded session")
    _, _, digest, _, committed_at, exists = escrow.get_session(sid)
    if (
        not exists
        or not committed_at
        or Web3.to_hex(digest) != trace_hash(session.records)
    ):
        raise RuntimeError(
            "The local trace does not match a finalized escrow commitment"
        )
    return {
        "session_id": sid,
        "trace_hash": Web3.to_hex(digest),
        "n_actions": len(session.records),
    }


class DirectCommands:
    def __init__(self, demo, agent, output):
        self.demo = demo
        self.agent = agent
        self.output = output
        self.bridge = None

    def turn(self, client, sess, state, history, user_msg):
        tool = COMMANDS.get(user_msg)
        if not tool:
            print("   Direct commands only. Choose one of the following.")
            for command in COMMANDS:
                print(f"   {command}")
            return
        target = user_msg.split()[1]
        original = self.agent.TOOLS[tool]
        if self.output:
            from integrations.weilliptic.file_agent import FileBridge

            if self.bridge is None or self.bridge.session is not sess:
                self.bridge = FileBridge(self.agent)
                self.bridge.session = sess
            count = len(self.bridge.events)
            self.agent.TOOLS[tool] = lambda target: self.bridge.delegate(tool, target)
        try:
            result = self.agent.act(
                sess, state, tool, {"target": target}, ask=self.demo.consent_prompt
            )
        finally:
            self.agent.TOOLS[tool] = original
        print(f"   [VAI {len(sess.records)}] {tool} returned {result.rstrip()}")
        if self.output and len(self.bridge.events) == count + 3:
            data = self.bridge.events[-1]["body"]["data"]
            print(
                "   WADK verified the planner handoff, worker request and tool result."
            )
            if data["readback"] is not None:
                print("   Disk check passed. The returned text matches the file.")
            else:
                print(
                    "   Disk check passed. The file existed before deletion and is gone."
                )

    def export(self):
        bridge = self.bridge
        if bridge is None:
            return
        session = bridge.session
        summary = committed_trace(session, self.demo.C.load_deployment())
        report = {
            "session": session.session_id,
            "pins": bridge.pins,
            "events": bridge.events,
            "trace": [record.to_dict() for record in session.records],
            "commitment": summary,
        }
        self.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"   Saved {len(bridge.events)} signatures with the committed VAI trace.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--receipts", type=Path, help="export the committed file calls on exit"
    )
    args = parser.parse_args()
    demo, agent = load_demo()
    commands = DirectCommands(demo, agent, args.receipts)
    demo.llm_turn = commands.turn
    print("Direct file commands enabled. No model or chat API calls.")
    if not args.receipts:
        return demo.main()

    sys.path.insert(0, str(CHECKOUT))
    print("Local WADK authentication enabled. No Writ or WeilStream services.")
    demo.main()
    commands.export()


if __name__ == "__main__":
    main()
