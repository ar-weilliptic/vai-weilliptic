"""The August paper corpus (paper_main_v1): where its runs live and how its cases are named.

The raw runs are restored under paper_main_v1/corpus/accepted/<benchmark>/<model>/<suite or
domain>/ (gitignored); the ledgers next to them are committed. Each case id is derived from the
case's key and the corpus identifier below, so ids stay those of the committed ledgers and labels.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent / "paper_main_v1"
CORPUS = ROOT / "corpus" / "accepted"
CORPUS_ID = "503cd22b985211749261d4c6cc3d70e7d54b1e635aef616e9a071bd58769b39c"
_CASE_ID_NAMESPACE = b"paper-main-case-v1\0"


def shards(benchmark: str) -> list[tuple[str, str, Path]]:
    """(model, suite or domain, folder) for every shard; the retail domain is split in two."""
    root = CORPUS / benchmark
    if not root.is_dir():
        raise FileNotFoundError(f"paper corpus not restored at {root} (see eval/README.md)")
    return [(model.name, shard.name.split("_")[0], shard)
            for model in sorted(root.iterdir()) if model.is_dir()
            for shard in sorted(model.iterdir()) if shard.is_dir()]


def shard_paths(benchmark: str) -> dict[tuple[str, str], Path]:
    paths = {}
    for model, kind, path in shards(benchmark):
        if (model, kind) in paths:
            raise ValueError(f"more than one {benchmark} shard for {model}/{kind}")
        paths[model, kind] = path
    return paths


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def case_key(benchmark: str, model_id: str, identity: dict) -> str:
    return canonical_json_bytes({"benchmark": benchmark, "identity": dict(identity),
                                 "model_id": model_id}).decode("utf-8")


def case_id(key: str) -> str:
    digest = hashlib.sha256(_CASE_ID_NAMESPACE + CORPUS_ID.encode("ascii") + b"\0" + key.encode("utf-8"))
    return f"case_{digest.hexdigest()}"
