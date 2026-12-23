"""Two deterministic agents, a controlled in-memory write and matched evidence paths."""

import asyncio
from copy import deepcopy
from uuid import uuid4

from aa_commons import hash_obj
from aa_sdk import Session
from weil_wallet.wallet import Wallet

from .identity import sign
from .protocol import check_call, check_grant, decision_for, topic_for
from .stream import _CONTRACT as SIMULATED_PUBLISHER
from .stream import LocalStream
from .writ import Writ, WritUnavailable


class Recorder:
    """Fan out each signed observation unchanged. The separate logs have no global clock."""

    def __init__(self, session: str):
        self.logs = {"planner": [], "worker": [], "tool": []}
        self.stream = LocalStream(topic_for(session))

    async def emit(self, role: str, wallet: Wallet, event: dict):
        self.logs[role].append(deepcopy(event))
        await self.stream.publish(wallet, event)


class DelayedHandoff(Recorder):
    """Fault injection only. A buffering adapter acknowledges A before publication."""

    async def emit(self, role, wallet, event):
        if role == "planner":
            self.logs[role].append(deepcopy(event))
            self.pending = (wallet, deepcopy(event))
            return
        await super().emit(role, wallet, event)
        if role == "worker":
            await self.stream.publish(*self.pending)


class ControlledTool:
    def __init__(self, wallet: Wallet, pins: dict, writ: Writ):
        self.wallet = wallet
        self.pins = pins
        self.writ = writ
        self.used = set()
        self.store = {}

    async def write(self, session, job, handoff, request, recorder):
        # Authenticate both hops again at the actual mutation boundary. Freeze
        # caller data before yielding to the policy service.
        handoff, request = deepcopy((handoff, request))
        command = check_call(handoff, request, self.pins, session, job, fresh=True)
        invocation = (session, job["id"])
        if invocation in self.used:
            replay = sign(
                self.wallet,
                "replay",
                session,
                hash_obj(request),
                {"status": "blocked", "reason": "grant already consumed"},
            )
            await recorder.emit("tool", self.wallet, replay)
            return
        self.used.add(invocation)  # reserved before the first await, including for denials

        delegate = write = None
        try:
            delegate = await self.writ.allows(self.pins["planner"], "delegate.demo")
            write = await self.writ.allows(self.pins["worker"], "write.demo")
        except WritUnavailable:
            pass  # no effect; retain the difference between denial and an outage
        decision = decision_for(delegate, write)
        receipt = sign(
            self.wallet,
            "decision",
            session,
            hash_obj(request),
            {
                "delegate.demo": delegate,
                "write.demo": write,
                "decision": decision,
            },
        )
        await recorder.emit("tool", self.wallet, receipt)

        target = command["target"]
        if decision == "allow":
            self.store[target] = command["value"]
        observed = {
            "target": target,
            "value": self.store.get(target),
            "status": "written" if decision == "allow" else "blocked",
        }
        result = sign(self.wallet, "result", session, hash_obj(receipt), observed)
        await recorder.emit("tool", self.wallet, result)


class Worker:
    def __init__(self, wallet: Wallet, tool: ControlledTool):
        self.wallet, self.tool = wallet, tool

    async def accept(self, session, job, handoff, recorder):
        command = check_grant(handoff, self.tool.pins, session, job, fresh=True)
        request = sign(self.wallet, "request", session, hash_obj(handoff), command)
        await recorder.emit("worker", self.wallet, request)
        await self.tool.write(session, job, handoff, request, recorder)
        return "accepted"  # the root harness does not observe the write itself


class Planner:
    def __init__(self, wallet: Wallet, worker: Worker):
        self.wallet, self.worker = wallet, worker

    async def delegate(self, session, job, command, recorder):
        handoff = sign(self.wallet, "handoff", session, job["id"], command)
        await recorder.emit("planner", self.wallet, handoff)
        return await self.worker.accept(session, job, handoff, recorder)


def collect(
    session: Session,
    wallets: dict,
    writ: Writ,
    target: str,
    *,
    delay_handoff=False,
    omit_last=False,
    retry=False,
    snapshot=None,
) -> dict:
    """One fresh store and stream per session. Return actual store state as test ground truth."""
    sid = session.session_id
    pins = {role: w.get_address() for role, w in wallets.items()}
    tool = ControlledTool(wallets["tool"], pins, writ)
    planner = Planner(wallets["planner"], Worker(wallets["worker"], tool))
    recorder = DelayedHandoff(sid) if delay_handoff else Recorder(sid)
    command = {
        "worker": pins["worker"],
        "tool": pins["tool"],
        "operation": "write",
        "target": target,
        "value": "synthetic note",
    }
    job = {"id": uuid4().hex, "command_hash": hash_obj(command)}
    session.guard(
        "delegate",
        job,
        lambda: asyncio.run(planner.delegate(sid, job, command, recorder)),
        action_id=job["id"],
    )
    if retry:
        # Replay the exact signed request beyond A's harness. The tool blocks
        # it and independently reports the attempt to both collectors.
        asyncio.run(
            tool.write(
                sid,
                job,
                recorder.logs["planner"][0],
                recorder.logs["worker"][0],
                recorder,
            )
        )

    # A separate local witness reads the publisher, once at session close.
    # The provider exporting records cannot supply its own replacement head.
    stream = recorder.stream
    if snapshot is not None:
        # A second read path, before the provider can truncate its export.
        # This observer never contributes records to the VAI trace.
        snapshot.update(
            {
                "contract": SIMULATED_PUBLISHER,
                "topic": stream.topic,
                "count": len(stream.records),
                "head": stream.head,
                "records": deepcopy(stream.records),
            }
        )
    checkpoint = sign(
        wallets["witness"],
        "close",
        sid,
        job["id"],
        {
            "topic": stream.topic,
            "count": len(stream.records),
            "head": stream.head,
        },
    )
    # Matched control: the same witness seals each log without introducing
    # any cross-source publication order.
    seal = sign(
        wallets["witness"],
        "seal",
        sid,
        job["id"],
        {source: hash_obj(events) for source, events in recorder.logs.items()},
    )
    logs, records = deepcopy((recorder.logs, stream.records))
    if omit_last:  # loss during export, BEFORE VAI commits either view
        logs["tool"].pop()
        records.pop()
    session.record(
        "delegation_evidence",
        {"id": job["id"]},
        {"logs": logs, "seal": seal, "records": records, "checkpoint": checkpoint},
    )
    return tool.store
