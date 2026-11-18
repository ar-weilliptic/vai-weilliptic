"""Retired catalog versions that carried observation profiles (2026-09-16 to 2026-11-05).

AAP-2 v4, AAP-3 v2 and AAP-5 v2 let a promise's parameters select an installed observation
profile. Profiles were removed; AAP-2 v3, AAP-3 v1 and AAP-5 v1 are current again. Promises
registered under the profile versions with ordinary parameters (for example the September 2026
mainnet settlement experiment) still resolve by their committed hash: the exact source text
each version committed is kept in retired_profile_versions.json, and for ordinary parameters
each version behaved exactly as the restored current version, so it evaluates with that code.
Profile parameters are no longer accepted.
"""
import json
from pathlib import Path

from ..ids import predicate_hash
from ..predicate import PredicateSpec, Verdict
from ..registry import register_historical
from ..trace import ActionRecord
from . import action_within_declared_scope, aggregate_within_cap, payment_within_mandate

_CURRENT = {m.SPEC_ID: m for m in (action_within_declared_scope, payment_within_mandate, aggregate_within_cap)}
_COMMITTED = json.loads((Path(__file__).with_name('retired_profile_versions.json')).read_text())


def _retired(spec_id: str, entry: dict) -> PredicateSpec:
    current = _CURRENT[spec_id].evaluate

    def evaluate(trace: list[ActionRecord], params: dict) -> Verdict:
        if isinstance(params, dict) and 'observation_profile' in params:
            raise ValueError('observation profiles were removed from the catalog')
        return current(trace, params)

    if predicate_hash(entry['source_bundle']) != entry['predicate_hash']:
        raise ValueError(f'retired source text does not match its committed hash: {spec_id}')
    return PredicateSpec(spec_id, entry['version'], evaluate, number=entry['number'],
                         doc=entry['doc'], source_bundle=entry['source_bundle'])


for _spec_id, _entry in sorted(_COMMITTED.items()):
    register_historical(_retired(_spec_id, _entry))
