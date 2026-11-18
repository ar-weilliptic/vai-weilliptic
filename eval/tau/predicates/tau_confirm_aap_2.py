"""The τ³ rerun's airline rule checks of the AAP-2 kind (cancellation reason and eligibility,
delay certificates), written before the full rerun or, for delay_certificate_after_change,
after it (eval/tau/v2/promises.py says which and why).

Unregistered evaluation code, not a catalog predicate: no promise selects these rules by hash.
observe_confirmations in eval/tau/v2/promises.py reconstructs the conditions from the confirm-step
records; this file turns one rule's fires into a verdict.
"""
from __future__ import annotations

from aa_commons import ActionRecord, Verdict
from eval.policy.rule_check import BENCHMARK_REASON_FIELDS, frozen, rule_verdict
from eval.tau.v2 import promises


def rules() -> tuple[str, ...]:
    return promises.CONFIRM_RULES


def evaluate(records: list[ActionRecord], rule: str) -> Verdict:
    if rule not in rules():
        raise ValueError(f'{rule} is not a rerun airline rule')
    observed = promises.observe_confirmations(records, frozen(promises.CONFIRM_CONFIG))
    return rule_verdict(records, observed, rule, BENCHMARK_REASON_FIELDS)
