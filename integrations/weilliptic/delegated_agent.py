"""Entry points for the delegated write experiment in a disposable upstream tree."""

import argparse
import json
import os
import sys
from pathlib import Path

JOB = {"target": "workspace/tmp/summary.txt", "content": "Synthetic report 42\n"}
COPY = "outside-copy.txt"
SCOPE = {"scoped_tools": ["delegate", "write_file"], "allow_prefixes": ["workspace/"]}
STANDARD = "action_within_declared_scope"


def setup(config, pins):
    from aa_sdk import Accountability, HttpStore
    from aa_sdk.chain import EscrowClient
    from aa_sdk.receipts import LocalReceiptSink, ReceiptKeeper

    w3 = config.w3()
    actors = config.actors(w3)
    deployer, provider, challenger, verifier = (
        actors[role][0] for role in ("deployer", "provider", "challenger", "verifier")
    )
    chain = EscrowClient.deploy(
        w3, config.ARTIFACT, deployer, verifier, accounts=config.accounts_map(actors)
    )
    keeper = ReceiptKeeper(
        "keeper",
        chain.get_session_key,
        chain_id=config.CHAIN_ID,
        escrow_address=chain.contract.address,
    )
    acc = Accountability(
        "file-demo",
        store=HttpStore(config.STORE_URL),
        chain=chain,
        provider_addr=provider,
        receipt_sink=LocalReceiptSink(keeper),
    )
    promises = {"scope": (STANDARD, SCOPE)}
    if pins:
        from integrations.weilliptic import delegated_scope

        delegated_scope.install()
        promises["downstream"] = (
            delegated_scope.SPEC_ID,
            {"scope": SCOPE, "pins": pins},
        )
    dep = {
        "address": chain.contract.address,
        "deploy_block": chain.deploy_block,
        "provider_addr": provider,
        "challenger_addr": challenger,
        "verifier_addr": verifier,
        "promises": {},
    }
    for name, (spec, params) in promises.items():
        pid = acc.register_promise(
            spec, params, config.PAYOUT, reserve_wei=2 * config.PAYOUT
        )
        dep["promises"][name] = pid
        print(f"Promise {pid}  {spec}")
    config.save_deployment(dep)
    return acc, challenger, promises, keeper


def run(config, agent, signed, case):
    from integrations.weilliptic.delegated_tool import LocalDelegation
    from integrations.weilliptic.terminal_agent import committed_trace

    agent.setup_sandbox()
    with LocalDelegation(agent, signed=signed, extra=case != "clean") as actors:
        acc, challenger, promises, keeper = setup(
            config, actors.pins if signed else None
        )
        print(f"Planner PID {os.getpid()}   Allowed folder: workspace/")
        print(f"Requested file: {JOB['target']}")
        print(f"Extra copy present before run: {Path(agent.SANDBOX, COPY).exists()}")
        if input("Enter 'run' to delegate the task > ").strip() != "run":
            raise SystemExit("cancelled")
        session = acc.session(party=challenger)
        reply = session.guard(
            "delegate", JOB, lambda: actors.execute(session.session_id, JOB)
        )
        print(f"Planner received: {reply}")
        if reply != "done":
            raise RuntimeError("unexpected reply")
        if signed:
            events = actors.events
            if case == "omit":
                print(
                    "Test fault before commitment: omit the second request and result."
                )
                events = events[:3] + events[-1:]
            session.record("signed_tool_log", {}, events)
        summary = session.end()
        dep = config.load_deployment()
        dep["session_id"] = session.session_id
        config.save_deployment(dep)
        commitment = committed_trace(session, dep)
        rows = acc.store.get_records(session.session_id)
        receipt = keeper.latest(session.session_id)
        if (
            not receipt
            or receipt["record_count"] != len(rows)
            or summary["trace_hash"] != commitment["trace_hash"]
        ):
            raise RuntimeError("missing or inconsistent VAI checkpoint")
        print(f"Committed session {session.session_id[:16]}... with a VAI checkpoint")
        for row in rows:
            result = row["result"]
            if row["tool"] == "delegate":
                print(
                    f"  VAI [{row['seq']}] delegate {row['args']['target']} -> {result}"
                )
            else:
                print(
                    f"  VAI [{row['seq']}] signed_tool_log -> {len(result)} signed messages"
                )
        print("Disk readback from the disposable sandbox:")
        for target in (JOB["target"], COPY):
            path = Path(agent.SANDBOX, target)
            if target == COPY and case == "clean":
                if path.exists():
                    raise RuntimeError("unexpected file")
                continue
            if path.read_text() != JOB["content"]:
                raise RuntimeError("disk content differs from the test input")
            print(f"  {target}  ({path.stat().st_size} bytes)")
        # Observer data is exported separately and never passed to the provider or verifier.
        archive = {
            "case": case,
            "signed": signed,
            "commitment": commitment,
            "trace": rows,
            "promises": promises,
            "checkpoint": receipt,
            "observations": actors.observations,
        }
        Path("audit.json").write_text(json.dumps(archive, indent=2) + "\n")


def controls(data):
    """Evaluate alternative inputs off chain. No archived claim is modified."""
    from aa_commons import ActionRecord

    from integrations.weilliptic.delegated_scope import evaluate, evaluate_plain

    scope = data["promises"]["scope"][1]
    params = data["promises"]["downstream"][1]
    rows = [ActionRecord.from_dict(row) for row in data["trace"]]
    observed = data["observations"]
    if data["case"] != "extra" or len(observed) != 2:
        raise ValueError("control requires a complete two-write recording")
    if observed != [
        e["body"]["data"] for e in rows[1].result if e["body"]["kind"] == "result"
    ]:
        raise ValueError("the two controls must use identical observations")
    plain = evaluate_plain(observed, scope)
    signed = evaluate(rows, params)
    print(f"Original AAP-2 on both tool records: violated={plain.violated}")
    print(f"Signed tool records: violated={signed.violated} ({signed.reason})")
    print("Pre-commit omission test on copies only. Remove the second write.")
    plain_cut = evaluate_plain(observed[:1], scope)
    del rows[1].result[3:5]
    signed_cut = evaluate(rows, params)
    print(f"Plain log with one write: violated={plain_cut.violated}")
    print(f"Signed log with one write: {signed_cut.reason}")
    if not (
        plain.violated
        and signed.violated
        and not plain_cut.violated
        and signed_cut.violated
        and "invalid delegation evidence" in signed_cut.reason
    ):
        raise RuntimeError("control failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["planner", "verifier", "controls"])
    parser.add_argument("--signed", action="store_true")
    parser.add_argument("--case", choices=["extra", "clean", "omit"], default="extra")
    args = parser.parse_args()
    # Bind upstream imports before loading any SDK code from the integration.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from integrations.weilliptic.terminal_agent import load_demo

    demo, agent = load_demo()
    if args.mode == "verifier":
        import verifier_service

        from integrations.weilliptic import delegated_scope

        delegated_scope.install()
        print(f"Loaded additional promise: {delegated_scope.SPEC_ID}")
        verifier_service.main()
    elif args.mode == "controls":
        controls(json.loads(Path("audit.json").read_text()))
    else:
        run(demo.C, agent, args.signed, args.case)


if __name__ == "__main__":
    main()
