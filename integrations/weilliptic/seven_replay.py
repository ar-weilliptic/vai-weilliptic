"""Render the two five-terminal archives without rerunning either workflow."""

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory

from aa_commons import ActionRecord, registry, trace_hash

from . import compare, promise
from .seven_agent import CASES


def load(path, signed):
    capture = json.loads(path.read_text(encoding="utf-8"))
    rows = capture["cases"]
    if capture["signed"] is not signed or tuple(r["case"] for r in rows) != CASES:
        raise ValueError(f"expected an ordered seven-case capture in {path}")
    return rows


def records(row, signed):
    key = "stream" if signed else "scope"
    trace = [ActionRecord.from_dict(record) for record in row["trace"]]
    commitment = row["commitment"]
    if (
        row["signed"] is not signed
        or row["claim_key"] != key
        or row["verdict"]["delivered"] is not (row["case"] != "withheld")
        or row["promise_hash"] != registry.predicate_hash_for(row["promises"][key][0])
        or len(trace) != commitment["n_actions"]
        or any(r.session_id != commitment["session_id"] for r in trace)
        or trace_hash(trace) != commitment["trace_hash"]
    ):
        raise ValueError(f"inconsistent {key} claim for {row['case']}")
    return trace


def control(trace, params, source, delivered):
    """Score the archived bytes separately from the actual stream claim."""
    check = promise.evaluate(trace, dict(params, source=source))
    result = {"mode": "offline control only", "source": source}
    if delivered:
        return {**result, **asdict(check)}
    # The offline archive still has records, but the verifier received none.
    return {
        **result,
        "violated": None,
        "reason": "No timely delivery. The deadline decided the actual claim.",
        "archive_only": asdict(check),
    }


def pair(original, signed, reader, directory):
    case = signed["case"]
    if any(original[k] != signed[k] for k in ("case", "decision", "target", "store")):
        raise ValueError(f"unmatched executions for {case}")
    records(original, False)
    trace = records(signed, True)
    spec, params = signed["promises"]["stream"]
    if spec != promise.SPEC_ID or params != {"source": "stream", "pins": signed["pins"]}:
        raise ValueError(f"wrong stream parameters for {case}")
    snapshot = directory / f"{case}.json"
    snapshot.write_text(json.dumps(signed["snapshot"]), encoding="utf-8")
    return {
        "case": case,
        "baseline": original,
        "integrated": signed,
        "observations": {e["stage"]: e["data"] for e in original["observations"]},
        "snapshot": signed["snapshot"],
        "reader": compare._read(reader, signed, snapshot),
        "controls": {
            source: control(trace, params, source, signed["verdict"]["delivered"])
            for source in ("independent", "sealed")
        },
    }


def render(data):
    html = compare.TEMPLATE.read_text(encoding="utf-8")
    replacements = {
        "Local simulation": "Five-terminal replay",
        "pair.integrated.verdicts.stream": "pair.integrated.verdict",
        "pair.integrated.verdicts[key]": "pair.controls[key]",
        "$('controls').replaceChildren();": (
            "$('controls').replaceChildren(node('div', 'sub', 'Offline controls · no claims'));"
        ),
        "bad ? 'bad' : 'good', bad ? 'Violation' : 'Satisfied'": (
            "bad === null ? '' : bad ? 'bad' : 'good', "
            "bad === null ? 'No delivery' : bad ? 'Flagged' : 'Passed'"
        ),
        "key === 'sealed'": (
            "bad === null ? 'Neither provider delivered evidence. The archived bytes can only "
            "show what the predicate would have seen.' : "
            "'Offline predicate check on the recorded evidence. No claim or settlement.', "
            "key === 'sealed'"
        ),
        "Signed logs and sealed logs are comparison claims over the same observations.": (
            "Signed and sealed logs are offline checks of the same recorded observations. "
            "Only the two main verdicts came from settled claims."
        ),
        "The tool wrote the file. The export lost the result.": (
            "The tool wrote the note. The export omitted the result."
        ),
        "Both claims failed at the same deadline.": "Both providers missed the evidence deadline.",
        "VAI checks the submitted evidence.": "VAI checks evidence and deadlines.",
        "Recorded runs": "Recorded Anvil claims",
        "            verdict,": (
            "            { challenge_id: (base ? pair.baseline : pair.integrated).challenge_id, "
            "session_id: session, ...verdict },"
        ),
        compare.MARKER: json.dumps(data, ensure_ascii=True, separators=(",", ":")).replace(
            "<", "\\u003c"
        ),
    }
    for old, new in replacements.items():
        if html.count(old) != 1:
            raise ValueError(f"comparison template changed near {old!r}")
        html = html.replace(old, new)
    return html


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    promise.install()
    reader = compare.default_reader()
    originals = load(args.capture / "original.json", False)
    integrated = load(args.capture / "signed.json", True)
    with TemporaryDirectory(prefix="vai-seven-replay-") as tmp:
        data = {
            a["case"]: pair(a, b, reader, Path(tmp))
            for a, b in zip(originals, integrated, strict=True)
        }
    args.output.write_text(render(data), encoding="utf-8")
    print(f"Saved {len(data)} recorded pairs to {args.output}")


if __name__ == "__main__":
    main()
