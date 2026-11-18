"""ClawsBench rule checks of the AAP-2 kind (scope and state conditions).

Unregistered evaluation code, not a catalog predicate: no promise selects these rules by hash,
and nothing here goes through the SDK. The rules, their observation code and their conditions
live in eval/reference_v2/runtime.py (ARMS, observe_records) and
eval/clawsbench/analysis (adapter.py, promises.py); this file names the rules of this kind and turns one rule's
fires into a verdict.
"""
from __future__ import annotations

from aa_commons import ActionRecord, Verdict
from eval.policy.rule_check import BENCHMARK_REASON_FIELDS, frozen, rule_verdict
from eval.reference_v2 import runtime

KIND = 'scope'
BENCHMARKS = ('clawsbench',)


def rules(benchmark: str) -> tuple[str, ...]:
    if benchmark not in BENCHMARKS:
        raise ValueError(f'not a benchmark of this file: {benchmark}')
    return tuple(arm for arm in runtime.ARMS[benchmark] if runtime.rule_family(arm) == KIND)


def evaluate(records: list[ActionRecord], benchmark: str, rule: str) -> Verdict:
    if rule not in rules(benchmark):
        raise ValueError(f'{rule} is not a {KIND} rule of {benchmark}')
    observed = runtime.observe_records(records, frozen({'benchmark': benchmark}))
    return rule_verdict(records, observed, rule, BENCHMARK_REASON_FIELDS)
