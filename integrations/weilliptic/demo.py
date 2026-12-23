"""Run matched claims through an isolated local deployment of upstream VAI."""

import argparse
import json
from pathlib import Path

from aa_commons import registry

from .identity import new_wallet
from .promise import SOURCES, SPEC_ID, install
from .protocol import ROLES, SCOPE
from .settlement import LocalVAI
from .workflow import collect
from .writ import Writ

CASES = (
    "allowed",
    "denied",
    "outside",
    "missing",
    "late-handoff",
    "hidden-retry",
    "withheld",
)
BASE = "action_within_declared_scope"


def run(cases=CASES, *, snapshot=None):
    install()
    wallets = {role: new_wallet() for role in ROLES}
    pins = {role: wallet.get_address() for role, wallet in wallets.items()}
    with LocalVAI() as vai:
        promises = {"VAI": vai.register(BASE, SCOPE)}
        for source in SOURCES:
            promises[source] = vai.register(SPEC_ID, {"source": source, "pins": pins})
        for case in cases:
            if case not in CASES:
                raise ValueError(f"unknown scenario {case}")
            grants = {(pins["planner"], "delegate.demo")}
            if case != "denied":
                grants.add((pins["worker"], "write.demo"))
            target = "private/note" if case == "outside" else "workspace/note"
            session = vai.open()
            store = collect(
                session,
                wallets,
                Writ.local(grants),
                target,
                omit_last=case in ("missing", "hidden-retry"),
                delay_handoff=case == "late-handoff",
                retry=case == "hidden-retry",
                snapshot=snapshot,
            )
            commitment = session.end()
            verdicts = {
                name: vai.claim(session, pid, withhold=case == "withheld")
                for name, pid in promises.items()
            }
            # The baseline predicate ignores the opaque evidence record. Check
            # that its settled verdict matches an actual root-only evaluation.
            if case != "withheld":
                baseline = registry.get(BASE).evaluate(session.records[:1], SCOPE)
                if baseline.violated != verdicts["VAI"]["violated"]:
                    raise RuntimeError("baseline changed")
            yield {
                "environment": "Local PyEVM with simulated registry, Writ applet, stream and witness",
                "case": case,
                "decision": session.records[1].result["logs"]["tool"][0]["body"]["data"][
                    "decision"
                ],
                "store": store,
                "verdicts": verdicts,
                "commitment": commitment,
                "trace": [r.to_dict() for r in session.records],
                "pins": pins,
                "promise_hash": registry.predicate_hash_for(SPEC_ID),
            }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=CASES, help="default: run all scenarios")
    parser.add_argument(
        "--json", type=Path, help="save synthetic evidence and verdicts for inspection"
    )
    parser.add_argument("--snapshot", type=Path, help="save the full local stream for one --case")
    args = parser.parse_args()
    if args.snapshot and (
        not args.case or (args.json and args.json.resolve() == args.snapshot.resolve())
    ):
        parser.error("--snapshot requires one --case and a separate output path")
    snapshot = {} if args.snapshot else None
    print("Offline • VAI on PyEVM • simulated registry, Writ applet, stream and witness")
    print(
        f"{'Case':15}{'Writ':8}{'Store key':18}{'VAI':12}{'Independent':14}{'Sealed logs':14}Stream"
    )
    results = []
    for row in run([args.case] if args.case else CASES, snapshot=snapshot):
        results.append(row)
        statuses = ["violation" if v["violated"] else "satisfied" for v in row["verdicts"].values()]
        key = next(iter(row["store"]), "unchanged")
        print(
            f"{row['case']:15}{row['decision']:8}{key:18}"
            f"{statuses[0]:12}{statuses[1]:14}{statuses[2]:14}{statuses[3]}",
            flush=True,
        )
        if reason := row["verdicts"]["stream"]["reason"]:
            print(f"  {reason}")
    if args.snapshot:
        args.snapshot.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    if args.json:
        args.json.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
