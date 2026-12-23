"""Run seven delegated actions against one local VAI deployment per arm."""

import argparse
import json
import os
import sys
from pathlib import Path
from uuid import uuid4

CASES = ("allowed", "outside", "denied", "missing", "late-handoff", "hidden-retry", "withheld")


def setup(config, signed):
    from aa_sdk import Accountability, HttpStore
    from aa_sdk.chain import EscrowClient
    from aa_sdk.receipts import LocalReceiptSink, ReceiptKeeper

    from integrations.weilliptic.baseline import SCOPE

    wallets, pins = {}, {}
    promises = {"scope": ("action_within_declared_scope", SCOPE)}
    if signed:
        from integrations.weilliptic import promise
        from integrations.weilliptic.identity import new_wallet
        from integrations.weilliptic.protocol import ROLES

        promise.install()
        wallets = {role: new_wallet() for role in ROLES}
        pins = {role: wallet.get_address() for role, wallet in wallets.items()}
        promises["stream"] = (promise.SPEC_ID, {"source": "stream", "pins": pins})

    web3 = config.w3()
    actors = config.actors(web3)
    deployer, provider, party, verifier = (
        actors[role][0] for role in ("deployer", "provider", "challenger", "verifier")
    )
    chain = EscrowClient.deploy(
        web3, config.ARTIFACT, deployer, verifier, accounts=config.accounts_map(actors)
    )
    os.environ["AA_RECEIPT_DIR"] = "keeper"
    keeper = ReceiptKeeper(
        "keeper", chain.get_session_key, chain_id=config.CHAIN_ID, escrow_address=chain.contract.address
    )
    acc = Accountability(
        "seven-cases",
        store=HttpStore(config.STORE_URL),
        chain=chain,
        provider_addr=provider,
        receipt_sink=LocalReceiptSink(keeper),
    )
    ids = {}
    for name, (spec, params) in promises.items():
        ids[name] = acc.register_promise(
            spec, params, config.PAYOUT, reserve_wei=len(CASES) * config.PAYOUT
        )
        print(f"Promise {ids[name]}  {spec}  |  reserve for {len(CASES)} claims")
    config.save_deployment({
        "address": chain.contract.address,
        "deploy_block": chain.deploy_block,
        "provider_addr": provider,
        "challenger_addr": party,
        "verifier_addr": verifier,
        "promises": ids,
    })
    return acc, party, keeper, promises, wallets, pins


def baseline(session, case, target):
    """Run baseline.py's ACL and one-use guard inside the open Anvil session."""
    from aa_commons import hash_obj

    command = {
        "worker": "worker", "tool": "store", "operation": "write",
        "target": target, "value": "synthetic note",
    }
    job = {"id": uuid4().hex, "command_hash": hash_obj(command)}
    writers = set() if case == "denied" else {"worker"}
    store, used, observations = {}, set(), []

    def emit(stage, data):
        # Only the observer sees these events. No downstream record goes to VAI.
        observations.append({"stage": stage, "data": data})

    def write(job_id, request):
        if job_id in used:
            emit("replay", {"status": "blocked", "reason": "grant already consumed"})
            return
        used.add(job_id)
        allowed = request["worker"] in writers
        emit("decision", {"decision": "allow" if allowed else "deny"})
        if allowed:
            store[request["target"]] = request["value"]
        emit("result", {"store": store.copy()})

    def worker(job_id, request):
        emit("request", {"target": request["target"], "operation": request["operation"]})
        write(job_id, request)
        return "accepted"

    def planner():
        emit("handoff", {"target": target})
        return worker(job["id"], command)

    session.guard("delegate", job, planner, action_id=job["id"])
    if case == "hidden-retry":
        write(job["id"], command)
    return store, observations, None


def integrated(session, case, target, wallets, pins):
    from integrations.weilliptic.workflow import collect
    from integrations.weilliptic.writ import Writ

    grants = {(pins["planner"], "delegate.demo")}
    if case != "denied":
        grants.add((pins["worker"], "write.demo"))
    snapshot = {}
    store = collect(
        session, wallets, Writ.local(grants), target,
        omit_last=case in ("missing", "hidden-retry"),
        delay_handoff=case == "late-handoff",
        retry=case == "hidden-retry",
        snapshot=snapshot,
    )
    observations = []
    for record in snapshot["records"]:
        body = json.loads(record["payload"]["Inline"])["body"]
        observations.append({"stage": body["kind"], "data": body["data"]})
    return store, observations, snapshot


def file_claim(config, session, key, receipt):
    """Call the upstream challenger and confirm it filed this exact receipt."""
    import challenge
    from web3 import Web3

    original = sys.argv
    try:
        sys.argv = ["scripts/challenge.py", key]
        challenge.main()
    finally:
        sys.argv = original
    deployment = config.load_deployment()
    claim_id = deployment["challenge_id"]
    promise_id = deployment["promises"][key]
    chain = session.acc.chain
    sid, pid, *_ = chain.get_challenge(claim_id)
    if (
        Web3.to_hex(sid) != session.session_id
        or pid != promise_id
        or chain.get_claim_receipt(claim_id) != (receipt["record_count"], receipt["chain_hash"])
    ):
        raise RuntimeError("challenge differs from the requested session, promise or receipt")
    return claim_id, promise_id


def run(config, signed):
    from aa_commons import registry

    from integrations.weilliptic.terminal_agent import committed_trace

    acc, party, keeper, promises, wallets, pins = setup(config, signed)
    key = "stream" if signed else "scope"
    print("Local Anvil | synthetic note | in-memory tool")
    print("WADK signing | simulated Writ and stream" if signed else "Original VAI | planner trace only")
    for case in CASES:
        print(f"READY {case}", flush=True)
        if input().strip() != case:
            raise SystemExit(f"expected the next case name: {case}")
        session = acc.session(party=party)
        target = "private/note" if case == "outside" else "workspace/note"
        if signed:
            store, observations, snapshot = integrated(session, case, target, wallets, pins)
        else:
            store, observations, snapshot = baseline(session, case, target)
        decision = next(e["data"]["decision"] for e in observations if e["stage"] == "decision")
        result = "written" if target in store else "unchanged"
        print(f"{case}  |  {target}  |  {decision}  |  store {result}")
        summary = session.end()
        deployment = config.load_deployment()
        deployment["session_id"] = session.session_id
        deployment.pop("challenge_id", None)
        config.save_deployment(deployment)
        commitment = committed_trace(session, config.load_deployment())
        trace = acc.store.get_records(session.session_id)
        receipt = keeper.latest(session.session_id)
        if (
            not receipt or receipt["record_count"] != len(trace)
            or summary["trace_hash"] != commitment["trace_hash"]
            or trace != [record.to_dict() for record in session.records]
        ):
            raise RuntimeError("VAI trace, commitment or keeper receipt mismatch")
        if signed:
            exported = len(trace[1]["result"]["records"])
            order = " > ".join(e["stage"] for e in observations)
            print(f"Observed {order}")
            print(f"Committed {exported} of {snapshot['count']} witnessed events")
        else:
            print(f"Planner received {trace[0]['result']}  |  {len(trace)} VAI action")
            if case == "hidden-retry":
                print("Observer saw a blocked retry outside the planner trace")
        claim_id, promise_id = file_claim(config, session, key, receipt)
        # The provider and verifier obtain the committed records through VAI,
        # never through this audit copy or the observer's pre-export snapshot.
        archive = {
            "case": case, "signed": signed, "target": target, "decision": decision,
            "store": store, "result": result, "observations": observations,
            "commitment": commitment, "checkpoint": receipt, "trace": trace,
            "pins": pins, "snapshot": snapshot, "promises": promises,
            "claim_key": key, "challenge_id": claim_id, "promise_id": promise_id,
            "promise_hash": registry.predicate_hash_for(promises[key][0]),
        }
        Path(f"{case}.json").write_text(json.dumps(archive, indent=2) + "\n", encoding="utf-8")
        print(f"FILED {case} {claim_id}", flush=True)
    print(f"COMPLETE {len(CASES)}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["planner", "verifier"])
    parser.add_argument("--signed", action="store_true")
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from integrations.weilliptic.terminal_agent import load_demo

    demo, _ = load_demo()
    if args.mode == "verifier":
        import verifier_service

        from integrations.weilliptic import promise

        promise.install()
        print(f"Loaded additional promise {promise.SPEC_ID}", flush=True)
        verifier_service.main()
    else:
        run(demo.C, args.signed)


if __name__ == "__main__":
    main()
