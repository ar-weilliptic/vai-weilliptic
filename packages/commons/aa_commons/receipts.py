"""The record chain and receipt digests — shared by the SDK, the receipt keeper, and the verifier.

A session's record chain binds every record, in order, to everything before it:

    h_0 = keccak256(CHAIN_DOMAIN || session_id)
    h_n = keccak256(h_{n-1} || keccak256(canonical record n))

so one chain value covers the session's first n records. The provider's SDK signs, for each new
record, the digest of (chain id, escrow address, session id, n, h_n) with a key registered for the
session on chain. A user who holds the newest receipt holds the provider's signed statement about
the whole prefix; a committed trace that drops, reorders, or edits any of those records no longer
reproduces h_n. The on-chain checkpoints and final commitment keep their own encoding; the chain
is used only for receipts.

Intents. Records are made after their action runs, so a provider could withhold the receipt for
the newest action and leave that action unbound. Before a covered action runs, the SDK therefore
signs an intent with the same digest and key: at count m+1 over the value

    keccak256(h_m || d_intent),   d_intent = keccak256(INTENT_DOMAIN || canonical call)

where m is the number of records so far and the call is the action's tool, arguments, and
identity (``intent_digest``). The contract sees an ordinary (count, value) pair. The verifier
accepts it when the first m records reproduce h_m and record m+1 is that call, executed
(``check_filed_receipt``); the SDK re-signs an outstanding intent after every record appended
while the call runs, so an honest trace always meets this. The domain prefix keeps an intent digest from
ever equalling a record digest (which hashes canonical JSON, starting with "{").

``receipt_digest`` must equal ``Escrow.receiptDigest`` byte for byte (abi.encode of six static
words).
"""
from __future__ import annotations

import json
import re
from typing import Iterable

from .ids import canonical_bytes, keccak256
from .trace import ActionRecord, is_blocked

CHAIN_DOMAIN = b"VAI record chain v1"
INTENT_DOMAIN = b"VAI intent v1"
RECEIPT_TYPEHASH = keccak256(b"VAI record receipt v1")


def _b32(hexstr: str) -> bytes:
    if not (isinstance(hexstr, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", hexstr)):
        raise ValueError(f"not a bytes32 hex string: {hexstr!r}")
    return bytes.fromhex(hexstr[2:])


def chain_start(session_id: str) -> bytes:
    return keccak256(CHAIN_DOMAIN + _b32(session_id))


def record_digest(record: "ActionRecord | dict") -> bytes:
    data = record.to_dict() if isinstance(record, ActionRecord) else record
    return keccak256(canonical_bytes(data))


def chain_step(previous: bytes, digest: bytes) -> bytes:
    if len(previous) != 32 or len(digest) != 32:
        raise ValueError("chain values and record digests are 32 bytes")
    return keccak256(previous + digest)


def _ordered(records: Iterable["ActionRecord | dict"]) -> list:
    return sorted((r if isinstance(r, ActionRecord) else ActionRecord.from_dict(r) for r in records),
                  key=lambda r: r.seq)


def _prefix(ordered: list, session_id: str, count: int) -> bytes:
    """h_count over ``ordered[:count]`` (h_0 when count is 0), which must be seq 1..count."""
    if count < 0 or count > len(ordered):
        raise ValueError(f"the trace has {len(ordered)} records; the receipt covers {count}")
    value = chain_start(session_id)
    for index, record in enumerate(ordered[:count], 1):
        if record.seq != index or record.session_id != session_id:
            raise ValueError(f"record {index} is not seq {index} of the session")
        value = chain_step(value, record_digest(record))
    return value


def chain_hash(records: Iterable["ActionRecord | dict"], session_id: str, count: int) -> str:
    """h_count over the first ``count`` records, which must be seq 1..count of ``session_id``."""
    if count < 1:
        raise ValueError(f"a receipt covers at least one record, not {count}")
    return "0x" + _prefix(_ordered(records), session_id, count).hex()


def intent_identity(metadata: "dict | None") -> dict:
    """The invocation identity an intent names: the action id if the call has one, else its event
    id, else none. One field only, so a harness that knows only the action id before the call
    (OpenClaw) names the same call as the record it appends afterwards under a new event id."""
    metadata = metadata if isinstance(metadata, dict) else {}
    for key in ("action_id", "event_id"):
        if isinstance(metadata.get(key), str) and metadata[key]:
            return {key: metadata[key]}
    return {}


def intent_digest(tool: str, args, metadata: "dict | None" = None) -> bytes:
    """d_intent of a call: tool, arguments, and identity (``intent_identity`` of the metadata).

    The arguments are hashed in their JSON round-tripped form, the form the record of the call
    will hold (``Session._append_event`` keeps it): a tuple or a non-string key would otherwise
    hash one way before the call and another way in the stored record."""
    call = {"tool": tool, "args": json.loads(canonical_bytes(args)), **intent_identity(metadata)}
    return keccak256(INTENT_DOMAIN + canonical_bytes(call))


def record_intent_digest(record: "ActionRecord | dict") -> bytes:
    """d_intent of the call a finished record describes; equals the one signed before the call."""
    record = record if isinstance(record, ActionRecord) else ActionRecord.from_dict(record)
    return intent_digest(record.tool, record.args, record.metadata)


def check_filed_receipt(records: Iterable["ActionRecord | dict"], session_id: str, count: int,
                        value: str) -> str:
    """Check a filed (count, value) against a trace; return "record" or "intent", else raise.

    A record receipt: the first ``count`` records reproduce ``value``. An intent: the first
    count-1 records reproduce h_{count-1}, and record ``count`` itself is the announced call. The
    SDK re-signs an outstanding intent after every record appended while the call runs, so in an
    honest trace the newest intent always names the very next record; a record inserted between
    the prefix and the call (a forged approval, say) therefore fails. Record ``count`` must not
    say the call did not run: every predicate skips such a record, so accepting one would let a
    provider erase the very action the intent binds (an honest nonexecution is shown by that
    record's own receipt instead)."""
    ordered = _ordered(records)
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        raise ValueError(f"a filed receipt covers at least one record, not {count!r}")
    if count <= len(ordered):
        try:
            if "0x" + _prefix(ordered, session_id, count).hex() == value:
                return "record"
        except ValueError:
            pass                                    # an intent at this count may still match
    if count > len(ordered):
        raise ValueError(f"the trace has {len(ordered)} records; the receipt covers {count}")
    previous = _prefix(ordered, session_id, count - 1)
    record = ordered[count - 1]
    if (record.seq == count and record.session_id == session_id
            and "0x" + chain_step(previous, record_intent_digest(record)).hex() == value):
        if is_blocked(record):
            raise ValueError(f"the call announced at {count} has a record saying it did not run")
        return "intent"
    raise ValueError(f"record {count} neither reproduces the receipt nor is the announced call")


def receipt_digest(chain_id: int, escrow_address: str, session_id: str, count: int, chain_value: str) -> bytes:
    """keccak256(abi.encode(RECEIPT_TYPEHASH, chainid, escrow, sessionId, count, chainHash))."""
    if not (isinstance(escrow_address, str) and re.fullmatch(r"0x[0-9a-fA-F]{40}", escrow_address)):
        raise ValueError("escrow address must be 20-byte hex")
    address = bytes.fromhex(escrow_address[2:])
    if not 0 < count < 2**64 or not 0 <= chain_id < 2**256:
        raise ValueError("receipt count or chain id out of range")
    words = (RECEIPT_TYPEHASH + chain_id.to_bytes(32, "big") + b"\x00" * 12 + address
             + _b32(session_id) + count.to_bytes(32, "big") + _b32(chain_value))
    return keccak256(words)
