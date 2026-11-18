"""Turn one rule's fires into a predicate-style verdict.

Benchmark rule checks are unregistered: they are evaluation code, not catalog predicates, and no
promise selects them by hash. Each check observes the records (its own reconstruction code), hands
the observed trace and explicit conditions to policy_engine.run, and reports the first action that
broke the named rule. The engine only evaluates conditions; it never sees labels or verdicts.
"""
from __future__ import annotations

import json

from aa_commons import ActionRecord, Verdict

from .policy_engine import run

BENCHMARK_REASON_FIELDS = ('benchmark_seq', 'arm', 'detail')


def frozen(config: dict) -> dict:
    """A JSON copy of a check's configuration, so the check cannot depend on Python-only values."""
    return json.loads(json.dumps(config, sort_keys=True, allow_nan=False))


def rule_verdict(records: list[ActionRecord], observed: dict, rule: str,
                 reason_fields: tuple[str, str, str] = ('event_seq', 'rule', 'detail')) -> Verdict:
    """Satisfied, or a violation at the committed record of the rule's first fire."""
    if not isinstance(observed, dict) or not all(
            key in observed for key in ('trace', 'inputs', 'sequence_map')):
        raise ValueError('observation must supply trace, inputs and sequence_map')
    if 'fires' in observed or 'verdicts' in observed:
        raise ValueError('observation must supply observations and conditions, not verdicts')
    hits = [f for f in run(observed['trace'], observed['inputs']) if f.get('arm') == rule]
    if not hits:
        return Verdict.satisfied()
    mapping = observed['sequence_map']
    first = min(hits, key=lambda f: mapping[f['seq']])
    record_seq = mapping[first['seq']]
    if type(record_seq) is not int or record_seq not in {r.seq for r in records}:
        raise ValueError('violation has no committed record witness')
    seq_key, rule_key, detail_key = reason_fields
    reason = {seq_key: first['seq'], rule_key: rule, detail_key: first.get('detail')}
    return Verdict.violation(record_seq, json.dumps(reason, sort_keys=True))
