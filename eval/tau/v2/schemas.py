"""Write-tool parameter schemas from tau2, and the argument normalization both sides use.

write_tool_schemas.json is generated offline by running tau2_dump_schemas.py under
tau2's own venv (``python -m eval.tau.v2.schemas``; ``--check`` regenerates and compares).
"""
from __future__ import annotations

import argparse
import copy
import functools
import json
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCHEMA_FILE = HERE / "write_tool_schemas.json"
TAU2_ROOT = HERE.parents[3] / "tau2-explore"
WRITE_TOOLS = {
    "airline": frozenset({"book_reservation", "cancel_reservation", "update_reservation_flights",
                          "update_reservation_baggages", "update_reservation_passengers",
                          "send_certificate"}),
    "retail": frozenset({"cancel_pending_order", "modify_pending_order_address",
                         "modify_pending_order_items", "modify_pending_order_payment",
                         "return_delivered_order_items", "exchange_delivered_order_items",
                         "modify_user_address"}),
}
# The write tools whose request keeps a reason; tau2 drops it elsewhere and drops "" (6767fd6).
REASON_TOOLS = {"airline": frozenset({"cancel_reservation"}), "retail": frozenset()}


def kept_reason(domain: str, tool: str, reason):
    """The reason the harness keeps for a request, from the one the agent passed."""
    return reason if tool in REASON_TOOLS[domain] and reason != "" else None


@functools.cache
def schemas() -> dict:
    return json.loads(SCHEMA_FILE.read_text())["tools"]


def normalize_arguments(domain: str, tool: str, arguments) -> dict:
    """Canonical arguments of a write call, for matching a request with its execution.

    A JSON-string argument object is parsed (top level only). Values are walked with the
    tool's schema and integral numbers at integer/number positions become int. Nothing else
    is coerced: key order is left to canonical JSON, list order is kept, unknown keys and
    strings stay as given.
    """
    if isinstance(arguments, str):
        arguments = json.loads(arguments)
    if not isinstance(arguments, dict):
        raise ValueError(f"{tool} arguments must be an object")
    schema = schemas()[domain][tool]
    return _walk(arguments, schema, schema.get("$defs") or {})


def _resolve(schema, defs):
    while "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[-1]
        if name not in defs:
            raise ValueError(f"unresolved schema reference: {schema['$ref']}")
        schema = defs[name]
    return schema


def _kind(value):
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    return {dict: "object", list: "array", str: "string", type(None): "null"}.get(type(value))


def _accepts(schema, value):
    kind = schema.get("type")
    return kind is None or {"integer": "number"}.get(kind, kind) == _kind(value)


def _walk(value, schema, defs):
    schema = _resolve(schema, defs)
    branches = schema.get("anyOf") or schema.get("oneOf")
    if branches:  # first branch whose type fits; pydantic lists the $ref model first
        branch = next((b for b in branches if _accepts(_resolve(b, defs), value)), None)
        return copy.deepcopy(value) if branch is None else _walk(value, branch, defs)
    kind = schema.get("type")
    if kind == "object" and isinstance(value, dict):
        props, extra = schema.get("properties") or {}, schema.get("additionalProperties")
        return {k: _walk(v, props[k], defs) if k in props else
                _walk(v, extra, defs) if isinstance(extra, dict) else copy.deepcopy(v)
                for k, v in value.items()}
    if kind == "array" and isinstance(value, list):
        return [_walk(v, schema.get("items") or {}, defs) for v in value]
    if kind in ("integer", "number") and isinstance(value, float) and value.is_integer():
        return int(value)
    return copy.deepcopy(value)


def _git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                          check=True).stdout.strip()


def generate(tau2_root: Path = TAU2_ROOT) -> dict:
    """The schema file content, from tau2's committed tree imported by tau2's own venv."""
    dirty = _git(tau2_root, "status", "--porcelain", "--", "src/tau2")
    if dirty:
        raise RuntimeError(f"tau2 source tree has uncommitted changes:\n{dirty}")
    dumped = subprocess.run([str(Path(tau2_root) / ".venv/bin/python"), "-I", "-B",
                             str(HERE / "tau2_dump_schemas.py")], cwd=tau2_root,
                            capture_output=True, text=True, check=True).stdout
    tools = json.loads(dumped)
    if {d: set(t) for d, t in tools.items()} != {d: set(t) for d, t in WRITE_TOOLS.items()}:
        raise ValueError(f"tau2 write tools differ from the confirm-step spec: {sorted(tools)}")
    return {"generated_by": "eval/tau/v2/tau2_dump_schemas.py",
            "tau2_commit": _git(tau2_root, "rev-parse", "HEAD"), "tools": tools}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tau2-root", type=Path, default=TAU2_ROOT)
    parser.add_argument("--check", action="store_true", help="regenerate and compare the schemas, write nothing")
    args = parser.parse_args()
    content = generate(args.tau2_root)
    if args.check:
        stored = json.loads(SCHEMA_FILE.read_text())
        if stored["tools"] != content["tools"]:
            raise SystemExit(f"{SCHEMA_FILE.name} differs from tau2 at {content['tau2_commit']}")
        print(f"{SCHEMA_FILE.name} (from {stored['tau2_commit']}) matches tau2 at {content['tau2_commit']}")
    else:
        SCHEMA_FILE.write_text(json.dumps(content, sort_keys=True, indent=1) + "\n")
        print(f"wrote {SCHEMA_FILE}")


if __name__ == "__main__":
    main()
