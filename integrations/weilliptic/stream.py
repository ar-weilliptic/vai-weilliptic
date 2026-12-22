"""Offline WeilStream publisher and verifier for one fresh topic per workflow.

WeilClient builds and signs real publish requests. Only the in-memory publisher
assigns positions here. No Sentinel registration, consensus or finality is tested.
The wire format and v1 hash domains follow WADK weilstream/core/src/lib.rs.
"""

from __future__ import annotations

import json
from hashlib import sha3_256

from coincurve import PublicKey
from coincurve.ecdsa import cdata_to_der, deserialize_compact
from weil_wallet import (
    ContractId,
    TransactionResult,
    TransactionStatus,
    Wallet,
    WeilClient,
)
from weil_wallet.utils import get_address_from_public_key

_CONTRACT = "a" * 58  # base32 of 36 zero bytes, only for this simulation
_RECEIPT = (
    "topic",
    "seq",
    "payload_hash",
    "entry_hash",
    "txn_id",
    "block_height",
    "block_timestamp",
)
_RECORD_FIELDS = {*_RECEIPT, "prev_entry_hash", "publisher", "payload"}


def _json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _u64(value: int) -> bytes:
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("invalid WeilStream u64")
    return value.to_bytes(8, "little")


def _digest(*fields: str | bytes) -> str:
    digest = sha3_256()
    for field in fields:
        raw = field.encode() if isinstance(field, str) else field
        digest.update(_u64(len(raw)))
        digest.update(raw)
    return digest.hexdigest()


def _genesis(topic: str) -> str:
    if not isinstance(topic, str) or not topic:
        raise ValueError("missing topic")
    return _digest("weilstream.genesis.v1", _CONTRACT, topic)


def _entry_hash(record: dict) -> str:
    return _digest(
        "weilstream.entry.v1",
        record["prev_entry_hash"],
        record["topic"],
        _u64(record["seq"]),
        record["payload_hash"],
        record["publisher"],
        record["txn_id"],
        _u64(record["block_height"]),
        record["block_timestamp"],
    )


def verify_stream(records: list[dict], topic: str, head: str) -> list[tuple[str, dict]]:
    """Check a complete inline stream against a head retained outside the export.

    This checks the linkage and payload bytes. Publisher attribution still
    depends on the authority that supplied the trusted checkpoint.
    """
    if not isinstance(records, list) or not records:
        raise ValueError("missing stream")
    previous = _genesis(topic)
    events = []
    for seq, r in enumerate(records):
        if not isinstance(r, dict) or r.keys() != _RECORD_FIELDS:
            raise ValueError(f"unexpected stream record fields at {seq}")
        try:
            if r["topic"] != topic or r["seq"] != seq or r["prev_entry_hash"] != previous:
                raise ValueError(f"unexpected topic, position or predecessor at {seq}")
            metadata = (r["publisher"], r["txn_id"], r["block_timestamp"])
            if not all(isinstance(value, str) and value for value in metadata):
                raise ValueError(f"missing publisher or transaction metadata at {seq}")
            raw = r["payload"]["Inline"]
            if not isinstance(raw, str) or len(r["payload"]) != 1:
                raise ValueError(f"expected inline data at {seq}")
            digest = sha3_256(raw.encode()).hexdigest()
            if digest != r["payload_hash"] or _entry_hash(r) != r["entry_hash"]:
                raise ValueError(f"invalid stream digest at {seq}")
            event = json.loads(raw)
            if not isinstance(event, dict) or _json(event) != raw:
                raise ValueError(f"expected canonical event object at {seq}")
        except (KeyError, TypeError, RecursionError) as exc:
            raise ValueError(f"malformed stream record at {seq}") from exc
        previous = r["entry_hash"]
        events.append((r["publisher"], event))
    if previous != head:
        raise ValueError("stream disagrees with the retained head")
    return events


class _OfflineClient(WeilClient):
    """Intercept the SDK after signing, before any transport or discovery."""

    def __init__(self, wallet: Wallet, stream: LocalStream):
        super().__init__(wallet, sentinel_host="https://offline.invalid")
        self.stream = stream

    @staticmethod
    def _new_http_client(*args, **kwargs):
        raise RuntimeError("network disabled for this prototype")

    async def _get_publisher_contract_id(self, svc_name):
        return ContractId(_CONTRACT)

    async def _submit(self, payload, *, is_non_blocking):
        # Rebuild the signed subset from the Python SDK's wire request.
        tx = payload.to_payload_dict()["transaction"]
        h, call = tx["txn_header"], tx["user_txn"]
        if (
            is_non_blocking
            or call["contract_address"] != _CONTRACT
            or call["contract_method"] != "publish"
        ):
            raise ValueError("expected local blocking publish")
        key = PublicKey(bytes.fromhex(h["public_key"]))
        if h["from_addr"] != "00000000" + get_address_from_public_key(key):
            raise ValueError("publisher address does not match local key")
        signed = {k: h[k] for k in ("from_addr", "to_addr", "nonce", "salt")}
        signed["user_txn"] = call
        if h["org"] is not None:
            signed["org"] = h["org"]
        signature = cdata_to_der(deserialize_compact(bytes.fromhex(h["signature"])))
        if not key.verify(signature, _json(signed).encode()):
            raise ValueError("invalid SDK publish signature")
        args = json.loads(call["contract_input_bytes"])
        if args["topic"] != self.stream.topic:
            raise ValueError("unexpected publisher topic")
        txn_id = sha3_256(_json(tx).encode()).hexdigest()
        receipt = self.stream._append(h["from_addr"], args["payload"], txn_id)
        # Simulate the settled Result<String, WeilError> envelope in proxy.rs.
        return TransactionResult(
            status=TransactionStatus.FINALIZED,
            txn_result=_json({"Ok": _json(receipt)}),
        )


class LocalStream:
    def __init__(self, topic: str):
        self.topic = topic
        self.head = _genesis(topic)
        self.records: list[dict] = []

    async def publish(self, wallet: Wallet, event: dict) -> None:
        if not isinstance(event, dict):
            raise TypeError("expected event object")
        raw = _json(event)
        if len(raw.encode()) >= 10240:  # Rust producer.rs MAX_PAYLOAD_SIZE
            raise ValueError("event too large")
        result = await _OfflineClient(wallet, self).publish(self.topic, raw)
        if result.status != TransactionStatus.FINALIZED:
            raise ValueError("missing simulated confirmation")
        receipt = json.loads(json.loads(result.txn_result)["Ok"])
        if receipt["entry_hash"] != self.head:
            raise ValueError("simulated receipt disagrees with stream")

    def _append(self, publisher: str, raw: str, txn_id: str) -> dict:
        # The local transaction ID, height and timestamp have no chain meaning.
        record = {
            "topic": self.topic,
            "seq": len(self.records),
            "payload": {"Inline": raw},
            "payload_hash": sha3_256(raw.encode()).hexdigest(),
            "publisher": publisher,
            "txn_id": txn_id,
            "block_height": len(self.records) + 1,
            "block_timestamp": "2000-01-01T00:00:00Z",
            "prev_entry_hash": self.head,
        }
        self.head = record["entry_hash"] = _entry_hash(record)
        self.records.append(record)
        return {k: record[k] for k in _RECEIPT}
