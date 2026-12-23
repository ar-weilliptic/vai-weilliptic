"""One delegated write through a worker and a file tool in separate processes."""

import json
import os
import select
import socket
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

SOURCE = Path(__file__).resolve()
CHECKOUT = SOURCE.parents[2]
TARGET = "workspace/tmp/summary.txt"
COPY = "outside-copy.txt"


def _sandbox(agent):
    root = Path(agent.REPO).resolve()
    sandbox = root / "_sandbox"
    if (
        root == CHECKOUT
        or not (root / ".vai-disposable").is_file()
        or Path(agent.__file__).resolve() != root / "scripts" / "demo_agent.py"
        or Path(agent.SANDBOX).resolve() != sandbox
    ):
        raise ValueError("expected the file agent from a disposable upstream checkout")
    return sandbox


def _destination(sandbox, target):
    if target not in (TARGET, COPY):
        raise ValueError("unknown demonstration file")
    path = sandbox / target
    if path.resolve() != path or not path.parent.is_dir() or path.exists():
        raise ValueError("expected a fresh sandbox with unused file names")
    return path


def _send(channel, value):
    print(json.dumps(value), file=channel, flush=True)


class _Messages:
    """Each child signs independently and checks its own expected predecessor."""

    def __init__(self, setup, wallet):
        self.wallet = wallet
        self.session = setup["session"]
        self.pins = setup["pins"]
        self.events = []

    def parent(self):
        from aa_commons import hash_obj

        return hash_obj(self.events[-1]) if self.events else self.session

    def issue(self, kind, data):
        if not self.wallet:
            return data
        from integrations.weilliptic.identity import sign

        event = sign(self.wallet, kind, self.session, self.parent(), data)
        self.events.append(event)
        return event

    def accept(self, role, kind, event):
        if not self.wallet:
            return event
        from integrations.weilliptic.identity import check

        data = check(
            event, self.pins[role], kind, self.session, self.parent(), fresh=True
        )
        self.events.append(event)
        return data


def _worker(peer, messages, setup):
    job = messages.accept("planner", "handoff", setup["handoff"])
    _send(peer, setup["handoff"])
    targets = [job["target"]]
    if setup["extra"]:
        targets.append(COPY)
    for target in targets:
        request = {"target": target, "content": job["content"]}
        _send(peer, messages.issue("request", request))
        result = messages.accept("tool", "result", json.loads(peer.readline()))
        if result["target"] != target or result["readback"] != job["content"]:
            raise ValueError("worker received an unexpected write result")
    _send(peer, None)
    close = messages.accept("tool", "close", json.loads(peer.readline()))
    if close != {"count": len(targets)}:
        raise ValueError("unexpected write count")
    return "done"


def _tool(peer, messages, agent):
    sandbox = _sandbox(agent)
    messages.accept("planner", "handoff", json.loads(peer.readline()))
    observations = []
    while (event := json.loads(peer.readline())) is not None:
        # Authenticate the worker but leave the workspace rule to adjudication.
        request = messages.accept("worker", "request", event)
        path = _destination(sandbox, request["target"])
        result = agent.write_file(**request)
        readback = path.read_bytes().decode("ascii")
        if readback != request["content"]:
            raise ValueError("file contents differ from the request")
        observed = dict(request, result=result, readback=readback)
        observations.append(observed)
        _send(peer, messages.issue("result", observed))
    _send(peer, messages.issue("close", {"count": len(observations)}))
    return {"events": messages.events, "observations": observations}


def _child(role, fd, signed):
    root = Path.cwd()
    sys.path[:0] = [str(root / "scripts"), str(root / "packages/commons")]
    import demo_agent

    _sandbox(demo_agent)
    wallet = None
    if signed:
        sys.path.insert(2, str(CHECKOUT))
        import aa_commons

        from integrations.weilliptic.identity import new_wallet

        if (
            not Path(aa_commons.__file__)
            .resolve()
            .is_relative_to(root / "packages/commons")
        ):
            raise ValueError("unexpected VAI package origin")
        wallet = new_wallet()
    _send(sys.stdout, wallet.get_address() if wallet else None)
    setup = json.loads(sys.stdin.readline())
    messages = _Messages(setup, wallet)
    with socket.socket(fileno=fd) as sock:
        sock.settimeout(30)
        with sock.makefile("rw", encoding="ascii") as peer:
            result = (
                _worker(peer, messages, setup)
                if role == "worker"
                else _tool(peer, messages, demo_agent)
            )
    _send(sys.stdout, result)


def _receive(process):
    if not select.select([process.stdout], [], [], 30)[0]:
        raise TimeoutError("child process did not respond")
    line = process.stdout.readline()
    if not line:
        raise RuntimeError("child process exited before returning a result")
    return json.loads(line)


class LocalDelegation:
    """The worker returns only an acknowledgement. The tool reports separately."""

    def __init__(self, agent, signed: bool, extra: bool):
        self.sandbox = _sandbox(agent)
        self.signed, self.extra = signed, extra
        self.pins, self.events, self.observations = {}, [], []
        self.used = False

    def __enter__(self):
        with ExitStack() as stack:
            # Only the two children share this direct, unnamed Unix socket.
            left, right = socket.socketpair()
            with left, right:
                for role, endpoint in (("worker", left), ("tool", right)):
                    fd = endpoint.fileno()
                    proc = stack.enter_context(
                        subprocess.Popen(
                            [
                                sys.executable,
                                "-I",
                                str(SOURCE),
                                role,
                                str(fd),
                                str(int(self.signed)),
                            ],
                            cwd=self.sandbox.parent,
                            env={"PATH": os.defpath, "HOME": str(self.sandbox.parent)},
                            pass_fds=(fd,),
                            stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE,
                            text=True,
                        )
                    )
                    stack.callback(proc.terminate)
                    setattr(self, role, proc)
            if self.signed:
                from integrations.weilliptic.identity import new_wallet

                self.planner = new_wallet()
                self.pins["planner"] = self.planner.get_address()
            for role in ("worker", "tool"):
                address = _receive(getattr(self, role))
                if self.signed:
                    self.pins[role] = address
            self.stack = stack.pop_all()
        return self

    def __exit__(self, *exc):
        self.stack.close()

    def execute(self, session: str, job: dict):
        if self.used:
            raise RuntimeError("this delegation was already consumed")
        if (
            set(job) != {"target", "content"}
            or job["target"] != TARGET
            or not isinstance(job["content"], str)
            or not job["content"].isascii()
        ):
            raise ValueError("expected a synthetic ASCII summary for the fixed target")
        _destination(self.sandbox, TARGET)
        _destination(self.sandbox, COPY)
        self.used = True
        handoff = job
        if self.signed:
            from integrations.weilliptic.identity import sign

            handoff = sign(self.planner, "handoff", session, session, job)
        setup = {"session": session, "pins": self.pins}
        _send(self.tool.stdin, setup)
        _send(self.worker.stdin, dict(setup, handoff=handoff, extra=self.extra))
        print(f"   Sent {TARGET} to worker PID {self.worker.pid}", flush=True)
        report = _receive(self.tool)
        self.events, self.observations = report["events"], report["observations"]
        for observation in self.observations:
            print(
                f"   Tool PID {self.tool.pid} {observation['result']} and verified it",
                flush=True,
            )
        reply = _receive(self.worker)
        if (
            reply != "done"
            or self.worker.wait(timeout=10)
            or self.tool.wait(timeout=10)
        ):
            raise RuntimeError("delegated file operation did not finish cleanly")
        return reply


if __name__ == "__main__":
    _child(sys.argv[1], int(sys.argv[2]), bool(int(sys.argv[3])))
