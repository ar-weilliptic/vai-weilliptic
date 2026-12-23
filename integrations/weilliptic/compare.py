"""Serve paired local runs on loopback, or export a self-contained comparison."""

import argparse
import json
import os
import subprocess
import sys
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock

from .baseline import CASES

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TEMPLATE = HERE / "compare.html"
MARKER = "/*VAI_DATA*/ null"


def default_reader() -> Path:
    target = Path(os.environ.get("CARGO_TARGET_DIR", HERE / "reader" / "target"))
    return target / "debug" / "vai-reader"


def _python(module, *args):
    return subprocess.run(
        [sys.executable, "-m", f"integrations.weilliptic.{module}", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=90,
        check=True,
    ).stdout


def _read(reader: Path, row: dict, snapshot: Path) -> dict:
    proc = subprocess.run(
        [reader.resolve(), "report", "-", "--snapshot", snapshot],
        check=False,
        input=json.dumps(row),
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    # Exit 1 is an expected negative finding only with a matching JSON verdict.
    if proc.returncode not in (0, 1):
        proc.check_returncode()
    result = json.loads(proc.stdout)
    if (
        not isinstance(result, dict)
        or result.get("ok") is not (proc.returncode == 0)
        or not isinstance(result.get("reason"), str)
    ):
        raise ValueError("reader output and exit status disagree")
    return result


def compare(case: str, reader: Path) -> dict:
    """Run each implementation in its own Python process and isolated EVM."""
    if case not in CASES:
        raise ValueError(f"unknown scenario {case}")
    with (
        TemporaryDirectory(prefix="vai-compare-") as tmp,
        ThreadPoolExecutor(1) as pool,
    ):
        report, snapshot = Path(tmp) / "report.json", Path(tmp) / "snapshot.json"
        baseline = pool.submit(_python, "baseline", case)
        _python("demo", "--case", case, "--json", report, "--snapshot", snapshot)
        [row] = json.loads(report.read_text(encoding="utf-8"))
        events = [json.loads(line) for line in baseline.result().splitlines()]
        complete = events.pop()
        if (
            complete["stage"] != "complete"
            or complete["data"]["case"] != case
            or row["case"] != case
        ):
            raise ValueError("missing or mismatched comparison results")
        observations = {event["stage"]: event["data"] for event in events}
        baseline_result = complete["data"]
        request = row["trace"][1]["result"]["logs"]["worker"][0]["body"]["data"]
        if (
            observations["request"] != {k: request[k] for k in ("operation", "target")}
            or observations["decision"]["decision"] != row["decision"]
            or baseline_result["store"] != row["store"]
        ):
            raise ValueError("the two workflows disagree on the task, decision or effect")
        return {
            "case": case,
            "baseline": baseline_result,
            "observations": observations,
            "integrated": row,
            "snapshot": json.loads(snapshot.read_text(encoding="utf-8")),
            "reader": _read(reader, row, snapshot),
        }


def export(path: Path, reader: Path):
    html = TEMPLATE.read_text(encoding="utf-8")
    if html.count(MARKER) != 1:
        raise ValueError("comparison template needs one data marker")
    # Each pair uses two Python interpreters. Bound both memory and CPU use.
    workers = min(3, max(1, (os.cpu_count() or 2) // 2))
    with ThreadPoolExecutor(workers) as pool:
        data = dict(zip(CASES, pool.map(lambda case: compare(case, reader), CASES)))
    encoded = json.dumps(data, ensure_ascii=True, separators=(",", ":")).replace("<", "\\u003c")
    path.write_text(html.replace(MARKER, encoded), encoding="utf-8")


def make_server(port: int, reader: Path) -> ThreadingHTTPServer:
    busy = Lock()

    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status, data):
            html = isinstance(data, str)
            body = (data if html else json.dumps(data)).encode("utf-8")
            mime = "text/html" if html else "application/json"
            self.send_response(status)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.end_headers()
            self.wfile.write(body)

        def _local(self):
            host = self.headers.get("Host")
            allowed = {f"{name}:{self.server.server_port}" for name in ("127.0.0.1", "localhost")}
            if self.server.server_port == 80:
                allowed.update(("127.0.0.1", "localhost"))
            if host not in allowed or len(self.headers.get_all("Host")) != 1:
                return False
            # A link opened from another app can be a cross-site navigation.
            # Serve the static shell to those links. Keep all run requests local.
            if self.command == "GET" and self.headers.get("Sec-Fetch-Mode") == "navigate":
                return self.headers.get("Sec-Fetch-Dest") == "document"
            return (
                self.headers.get_all("Origin", []) in ([], [f"http://{host}"])
                and self.headers.get("Sec-Fetch-Site", "none") in ("none", "same-origin")
            )

        def do_GET(self):
            if not self._local():
                return self._reply(403, {"error": "Local requests only"})
            if self.path != "/":
                return self._reply(404, {"error": "Unknown page"})
            self._reply(200, TEMPLATE.read_text(encoding="utf-8"))

        def do_POST(self):
            if not self._local():
                return self._reply(403, {"error": "Local requests only"})
            # BaseHTTPRequestHandler normalizes multiple leading slashes.
            if self.requestline.split()[1] not in {f"/run/{case}" for case in CASES}:
                return self._reply(404, {"error": "Unknown scenario"})
            lengths = self.headers.get_all("Content-Length", [])
            if "Transfer-Encoding" in self.headers or lengths not in ([], ["0"]):
                return self._reply(400, {"error": "Expected an empty request"})
            if not busy.acquire(blocking=False):
                return self._reply(409, {"error": "Another comparison is running"})
            try:
                result = compare(self.path.removeprefix("/run/"), reader)
            except (
                OSError,
                ValueError,
                KeyError,
                TypeError,
                IndexError,
                subprocess.SubprocessError,
            ) as exc:
                self.log_error("Comparison failed: %s", getattr(exc, "stderr", None) or exc)
                return self._reply(500, {"error": "Local comparison failed. Check the server log."})
            finally:
                busy.release()
            self._reply(200, result)

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--open", action="store_true", help="open the viewer in your default browser"
    )
    parser.add_argument("--export", type=Path, metavar="HTML")
    parser.add_argument("--reader", type=Path, default=default_reader())
    args = parser.parse_args()
    if not args.reader.is_file() or not os.access(args.reader, os.X_OK):
        parser.error(f"build the Rust reader or pass --reader PATH (missing {args.reader})")
    if args.export:
        export(args.export, args.reader)
        print(f"Saved {args.export}")
        return
    with make_server(args.port, args.reader) as server:
        url = f"http://127.0.0.1:{server.server_port}/"
        print(url, flush=True)
        if args.open:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
