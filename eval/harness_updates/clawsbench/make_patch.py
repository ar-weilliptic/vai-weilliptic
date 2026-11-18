#!/usr/bin/env python3
"""Write records.patch: the response log and admin gate for the eight env0 mock services.

The edits are anchored on lines that occur exactly once in each mock's
`state/action_log.py` and in its `ActionLogMiddleware` (`api/app.py`), as of env0 v0.2
(the sources installed in ghcr.io/benchflow-ai/env0:0.2.0). Any missing or repeated anchor is
an error, so the patch cannot silently skip a service. Paths in the patch are relative to
site-packages, for `patch -p1` there.

    python make_patch.py <env0 checkout> [--check]
"""
from __future__ import annotations

import argparse
import difflib
import sys
from pathlib import Path

MOCKS = ("auth", "discord", "gcal", "gdoc", "gdrive", "gmail", "slack", "stripe")
PATCH = Path(__file__).resolve().parent / "records.patch"

ENTRY_FIELDS = [
    '    started_at: str = ""',
    "    response_body: object = None",
    "    response_body_truncated: bool = False",
    "    admin_denied: bool = False",
    "    request_auth: object = None",
]
ENTRY_KEYS = [
    '                "started_at": e.started_at,',
    '                "response_body": e.response_body,',
    '                "response_body_truncated": e.response_body_truncated,',
    '                "admin_denied": e.admin_denied,',
    '                "request_auth": e.request_auth,',
]
GATE = [
    "        started_at = _vai_records.now()",
    "        denied = _vai_records.admin_denied(path)",
    "        if denied is not None:",
    "            action_log.record(method=request.method, path=full_path, response_status=403,",
    "                              started_at=started_at, admin_denied=True)",
    "            return denied",
]
READ_BODY = "        response, response_body, response_body_truncated = await _vai_records.read_response(response)"
RECORD_FIELDS = [
    "            started_at=started_at,",
    "            response_body=response_body,",
    "            response_body_truncated=response_body_truncated,",
    "            request_auth=_vai_records.request_auth(request),",
]


def _index(lines: list[str], predicate, start: int = 0, what: str = "") -> int:
    hits = [i for i in range(start, len(lines)) if predicate(lines[i])]
    if not hits:
        raise ValueError(f"anchor not found: {what}")
    return hits[0]


def _unique(lines: list[str], text: str) -> int:
    hits = [i for i, line in enumerate(lines) if line == text]
    if len(hits) != 1:
        raise ValueError(f"expected one line {text!r}, found {len(hits)}")
    return hits[0]


def patch_action_log(text: str) -> str:
    lines = text.splitlines()
    at = _unique(lines, "    response_status: int = 200")
    lines[at + 1:at + 1] = ENTRY_FIELDS
    record = _index(lines, lambda line: line == "    def record(", what="def record(")
    close = _index(lines, lambda line: line == "    ):", record, "record signature end")
    lines.insert(close, "        **extra,")
    append = _index(lines, lambda line: line == "        self._entries.append(ActionLogEntry(", record, "entry")
    end = _index(lines, lambda line: line == "        ))", append, "entry end")
    lines.insert(end, "            **extra,")
    key = _unique(lines, '                "response_status": e.response_status,')
    lines[key + 1:key + 1] = ENTRY_KEYS
    return "\n".join(lines) + "\n"


def patch_app(text: str) -> str:
    lines = text.splitlines()
    imported = _unique(lines, "from starlette.middleware.base import BaseHTTPMiddleware")
    lines.insert(imported + 1, "import vai_env0_records as _vai_records")
    cls = _unique(lines, "class ActionLogMiddleware(BaseHTTPMiddleware):")
    full_path = _index(lines, lambda line: line.startswith("        full_path = "), cls, "full_path")
    lines[full_path + 1:full_path + 1] = GATE
    call = _index(lines, lambda line: line == "        response = await call_next(request)", cls, "call_next")
    lines.insert(call + 1, READ_BODY)
    record = _index(lines, lambda line: line.strip() == "action_log.record(", call, "record call")
    status = _index(lines, lambda line: line.strip() == "response_status=response.status_code,", record, "status")
    lines[status + 1:status + 1] = RECORD_FIELDS
    return "\n".join(lines) + "\n"


def build_patch(env0: Path) -> str:
    parts = []
    for mock in MOCKS:
        package = env0 / "packages" / "environments" / f"mock-{mock}" / f"mock_{mock}"
        for relative, edit in (("state/action_log.py", patch_action_log), ("api/app.py", patch_app)):
            source = (package / relative).read_text()
            name = f"mock_{mock}/{relative}"
            parts.extend(difflib.unified_diff(
                source.splitlines(keepends=True), edit(source).splitlines(keepends=True),
                fromfile=f"a/{name}", tofile=f"b/{name}"))
    return "".join(parts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("env0", type=Path, help="env0 checkout at v0.2")
    parser.add_argument("--check", action="store_true", help="fail if records.patch differs")
    args = parser.parse_args(argv)
    patch = build_patch(args.env0)
    if args.check:
        if not PATCH.exists() or PATCH.read_text() != patch:
            print(f"STALE: {PATCH}")
            return 1
        print("OK: records.patch matches the generator")
        return 0
    PATCH.write_text(patch)
    print(f"wrote {PATCH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
