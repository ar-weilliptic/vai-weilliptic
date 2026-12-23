"""Run upstream AAP-2 at the planner's harness, without any Weilliptic SDK.

Observer events let the viewer inspect the experiment. Only the delegate call
and its acknowledgement enter VAI's trace.
"""

import argparse
import json
from collections.abc import Callable
from uuid import uuid4

from aa_commons import hash_obj

from .settlement import LocalVAI

# Keep this runner independent of demo and protocol, which import the WADK.
CASES = (
    "allowed",
    "denied",
    "outside",
    "missing",
    "late-handoff",
    "hidden-retry",
    "withheld",
)
SCOPE = {"scoped_tools": ["write"], "allow_prefixes": ["workspace"]}


def run(case: str, emit: Callable[[str, dict], None]) -> dict:
    if case not in CASES:
        raise ValueError(f"unknown scenario {case}")
    command = {
        "worker": "worker",
        "tool": "store",
        "operation": "write",
        "target": "private/note" if case == "outside" else "workspace/note",
        "value": "synthetic note",
    }
    job = {"id": uuid4().hex, "command_hash": hash_obj(command)}
    writers = set() if case == "denied" else {"worker"}
    store = {}
    consumed = set()

    def write(job_id, request):
        # A conventional local ACL and one-use guard, outside the VAI harness.
        if job_id in consumed:
            emit("replay", {"status": "blocked", "reason": "grant already consumed"})
            return
        consumed.add(job_id)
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
        emit("handoff", {"target": command["target"]})
        return worker(job["id"], command)

    with LocalVAI() as vai:
        pid = vai.register("action_within_declared_scope", SCOPE)
        session = vai.open()
        emit("open", {"session_id": session.session_id})
        session.guard("delegate", job, planner, action_id=job["id"])
        if case == "hidden-retry":
            write(job["id"], command)
        # There is no downstream log to truncate or delay in this control.
        commitment = session.end()
        emit("commit", commitment.copy())
        verdict = vai.claim(session, pid, withhold=case == "withheld")
        emit("verdict", verdict.copy())
        return {
            "case": case,
            "store": store,
            "verdict": verdict,
            "commitment": commitment,
            "trace": [record.to_dict() for record in session.records],
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    args = parser.parse_args()

    def emit(stage, data):
        print(json.dumps({"stage": stage, "data": data}), flush=True)

    emit("complete", run(args.case, emit))


if __name__ == "__main__":
    main()
