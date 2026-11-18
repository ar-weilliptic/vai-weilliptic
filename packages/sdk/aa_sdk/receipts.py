"""Signed record receipts: the provider side (signing) and the user side (the receipt keeper).

Provider side. The SDK generates a fresh key per session, registers its address when the session
opens on chain (``openSessionWithKey``), and signs, after each record, the session's record-chain
value over its first n records (``aa_commons.receipts``). Each receipt goes to the user's receipt
keeper; the SDK runs no further guarded action until the keeper has acknowledged every receipt
issued so far, so a provider that blocks delivery stops its own agent rather than acting
unreceipted.

Intents. A record is made after its action runs, so withholding the newest receipt would still
leave the newest action unbound. Before a covered action runs, the SDK signs an intent over the
call at the current prefix (count m+1, value keccak(h_m || d_intent); same digest and key) and
runs the action only once the keeper has acknowledged it. While the call is outstanding, each new
record n is followed by the intent re-signed at n+1, so the keeper's newest unresolved intent
binds every record so far plus the pending call. The record of the call resolves the intent; its
receipt carries an unsigned ``resolves`` hint naming the intent digest. The hint is trusted as far
as acknowledgments are: whoever could edit messages in transit could forge an acknowledgment
outright and let the action run unannounced.

User side. ``ReceiptKeeper`` checks each receipt before acknowledging it: the signature recovers to
the session's registered key, the count is exactly one past the last one kept, and the new chain
value extends the kept one by the record digest the receipt carries. An intent is checked the same
way against the kept receipt (count one past it, value extending it by the intent digest). The
keeper keeps the newest receipt per session (the chain value covers every earlier record) and the
newest intent per unresolved call; for a claim it returns the newest unresolved intent if there is
one, else the newest receipt. The keeper runs inside the user's own client: in process for a
harness on the user's machine (``LocalReceiptSink``), or as a loopback HTTP service
(``create_keeper_app`` + ``HttpReceiptSink``).

A receipt cannot be edited or made up by its holder: any change breaks the signature, and only the
SDK holds the session key. A provider that later commits a trace not reproducing a receipt it
signed has signed one history and committed another; the verifier rules a violation.
"""

import json
import logging
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Callable

from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3

from aa_commons.receipts import chain_start, chain_step, receipt_digest

log = logging.getLogger("aa_sdk.receipts")
VERSION = 1
_B32 = re.compile(r"0x[0-9a-fA-F]{64}")
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
_SIGNATURE = re.compile(r"0x[0-9a-fA-F]{130}")
RECEIPT_KEYS = frozenset({"version", "chain_id", "escrow_address", "session_id", "record_count",
                          "chain_hash", "record_digest", "signature"})
INTENT_KEYS = frozenset({"version", "kind", "chain_id", "escrow_address", "session_id", "record_count",
                         "chain_hash", "intent_digest", "signature"})
INTENT = "intent"


class ReceiptsUnacknowledged(RuntimeError):
    """Raised by ``Session.guard`` (or ``Session.announce``) before executing when the receipt
    keeper has not acknowledged every receipt issued so far, or the call's intent. The action does
    not run."""


class ReceiptRejected(ValueError):
    """The keeper refused a receipt (bad signature, gap, or a chain value that does not extend)."""


class ReceiptSigner:
    """One fresh key per session, held only in the SDK's memory."""

    def __init__(self, chain_id: int, escrow_address: str, session_id: str):
        self._account = Account.create()
        self.address = self._account.address
        self.chain_id = int(chain_id)
        self.escrow_address = Web3.to_checksum_address(escrow_address)
        self.session_id = session_id
        self._value = chain_start(session_id)

    def next(self, record_count: int, digest: bytes) -> dict:
        """Advance the chain by one record and return its signed receipt. Nothing changes unless
        signing succeeds, so a failure cannot leave the chain one record ahead of its receipts."""
        advanced = chain_step(self._value, digest)
        value = "0x" + advanced.hex()
        message = encode_defunct(primitive=receipt_digest(self.chain_id, self.escrow_address,
                                                           self.session_id, record_count, value))
        signature = self._account.sign_message(message).signature
        self._value = advanced
        return {"version": VERSION, "chain_id": self.chain_id,
                "escrow_address": self.escrow_address.lower(), "session_id": self.session_id,
                "record_count": record_count, "chain_hash": value,
                "record_digest": "0x" + digest.hex(), "signature": Web3.to_hex(signature)}

    def intent(self, record_count: int, digest: bytes) -> dict:
        """Sign an intent at the current prefix without advancing the chain: count ``record_count``
        (records so far + 1) over keccak(h_{count-1} || intent digest)."""
        value = "0x" + chain_step(self._value, digest).hex()
        message = encode_defunct(primitive=receipt_digest(self.chain_id, self.escrow_address,
                                                           self.session_id, record_count, value))
        signature = self._account.sign_message(message).signature
        return {"version": VERSION, "kind": INTENT, "chain_id": self.chain_id,
                "escrow_address": self.escrow_address.lower(), "session_id": self.session_id,
                "record_count": record_count, "chain_hash": value,
                "intent_digest": "0x" + digest.hex(), "signature": Web3.to_hex(signature)}


def receipt_signer(receipt: dict) -> str:
    """The address that signed ``receipt``'s (chain, escrow, session, count, chain value)."""
    digest = receipt_digest(int(receipt["chain_id"]), receipt["escrow_address"], receipt["session_id"],
                            int(receipt["record_count"]), receipt["chain_hash"])
    return Account.recover_message(encode_defunct(primitive=digest), signature=receipt["signature"])


class ReceiptKeeper:
    """The user's receipt store. ``key_for(session_id)`` returns the session's registered receipt
    key (an on-chain read, ``EscrowClient.get_session_key``); it is called once per session."""

    def __init__(self, directory, key_for: Callable[[str], str], *, chain_id: int | None = None,
                 escrow_address: str | None = None):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self._key_for = key_for
        self._keys: dict[str, str] = {}
        self.chain_id = chain_id
        self.escrow_address = escrow_address.lower() if escrow_address else None
        self._lock = threading.Lock()

    def _path(self, session_id: str, suffix: str = "") -> Path:
        if not isinstance(session_id, str) or not _B32.fullmatch(session_id):
            raise ReceiptRejected("session id must be bytes32 hex")
        return self.directory / f"{session_id.lower()}{suffix}.json"

    def _read(self, path: Path):
        return json.loads(path.read_text()) if path.exists() else None

    def latest_record_receipt(self, session_id: str) -> "dict | None":
        """The newest receipt over records (``{session}.json``, the same file as before intents)."""
        return self._read(self._path(session_id))

    def intents(self, session_id: str) -> dict:
        """The newest intent per unresolved call, keyed by intent digest."""
        return self._read(self._path(session_id, ".intents")) or {}

    def latest(self, session_id: str) -> "dict | None":
        """What a claim files: the newest unresolved intent (it binds the kept prefix plus a call
        that may have run unrecorded), else the newest record receipt."""
        pending = self.intents(session_id)
        if pending:
            return max(pending.values(), key=lambda i: (i["record_count"], i["intent_digest"]))
        return self.latest_record_receipt(session_id)

    def _check_common(self, receipt: dict, digest_field: str) -> None:
        if not (all(isinstance(receipt[k], str) and _B32.fullmatch(receipt[k])
                    for k in ("session_id", "chain_hash", digest_field))
                and isinstance(receipt["escrow_address"], str) and _ADDRESS.fullmatch(receipt["escrow_address"])
                and isinstance(receipt["signature"], str) and _SIGNATURE.fullmatch(receipt["signature"])
                and type(receipt["chain_id"]) is int):
            raise ReceiptRejected("malformed receipt field")
        if self.chain_id is not None and receipt["chain_id"] != self.chain_id:
            raise ReceiptRejected("receipt is for another chain")
        if self.escrow_address is not None and receipt["escrow_address"].lower() != self.escrow_address:
            raise ReceiptRejected("receipt is for another escrow")
        count = receipt["record_count"]
        if type(count) is not int or count < 1:
            raise ReceiptRejected("record count must be a positive integer")

    def _check_signer(self, receipt: dict) -> None:
        """Under the lock: the receipt is signed by the session's registered key."""
        session_id = receipt["session_id"]
        key = self._keys.get(session_id)
        if key is None:
            key = self._key_for(session_id)
            if not key or int(key, 16) == 0:
                raise ReceiptRejected("session has no registered receipt key")
            self._keys[session_id] = key
        try:
            signer = receipt_signer(receipt)
        except Exception as error:
            raise ReceiptRejected(f"unreadable signature: {error}") from error
        if signer.lower() != key.lower():
            raise ReceiptRejected("receipt not signed by the session's registered key")

    def deliver(self, receipt: dict) -> int:
        """Check, keep, and acknowledge one receipt or intent; return its count."""
        if isinstance(receipt, dict) and receipt.get("kind") == INTENT:
            return self._deliver_intent(receipt)
        resolves = receipt.get("resolves") if isinstance(receipt, dict) else None
        if resolves is not None:
            if not (isinstance(resolves, str) and _B32.fullmatch(resolves)):
                raise ReceiptRejected("malformed resolves hint")
            receipt = {k: v for k, v in receipt.items() if k != "resolves"}   # unsigned: not kept
        if not isinstance(receipt, dict) or set(receipt) != RECEIPT_KEYS or receipt["version"] != VERSION:
            raise ReceiptRejected("not a version-1 receipt")
        self._check_common(receipt, "record_digest")
        session_id = receipt["session_id"]
        count = receipt["record_count"]
        with self._lock:
            self._check_signer(receipt)
            kept = self.latest_record_receipt(session_id)
            if kept is not None and count <= kept["record_count"]:
                if count == kept["record_count"] and kept == receipt:
                    self._resolve(session_id, resolves)     # a crash may have kept the receipt only
                    return count                                # retransmission: acknowledge again
                raise ReceiptRejected(f"receipt {count} does not follow kept receipt {kept['record_count']}")
            expected = 1 if kept is None else kept["record_count"] + 1
            if count != expected:
                raise ReceiptRejected(f"gap: expected receipt {expected}, got {count}")
            previous = chain_start(session_id) if kept is None else bytes.fromhex(kept["chain_hash"][2:])
            digest = bytes.fromhex(receipt["record_digest"][2:])
            if "0x" + chain_step(previous, digest).hex() != receipt["chain_hash"]:
                raise ReceiptRejected("chain value does not extend the kept receipt")
            # The receipt first, then the resolution: a crash in between leaves the resolved
            # intent kept, which is still valid (if weaker) evidence, never a lost receipt.
            self._write(self._path(session_id), receipt)
            self._resolve(session_id, resolves)
            return count

    def _resolve(self, session_id: str, resolves: "str | None") -> None:
        if resolves is None:
            return
        pending = self.intents(session_id)
        if pending.pop(resolves.lower(), None) is not None:
            self._write(self._path(session_id, ".intents"), pending)

    def _deliver_intent(self, intent: dict) -> int:
        if set(intent) != INTENT_KEYS or intent["version"] != VERSION:
            raise ReceiptRejected("not a version-1 intent")
        self._check_common(intent, "intent_digest")
        session_id = intent["session_id"]
        count = intent["record_count"]
        digest = intent["intent_digest"].lower()
        with self._lock:
            self._check_signer(intent)
            pending = self.intents(session_id)
            if pending.get(digest) == intent:
                return count                                    # retransmission: acknowledge again
            kept = self.latest_record_receipt(session_id)
            expected = 1 if kept is None else kept["record_count"] + 1
            if count != expected:
                raise ReceiptRejected(f"intent at {count} does not follow kept receipt {expected - 1}")
            previous = chain_start(session_id) if kept is None else bytes.fromhex(kept["chain_hash"][2:])
            if "0x" + chain_step(previous, bytes.fromhex(digest[2:])).hex() != intent["chain_hash"]:
                raise ReceiptRejected("intent value does not extend the kept receipt")
            pending[digest] = intent                            # replaces the call's older intent
            self._write(self._path(session_id, ".intents"), pending)
            return count

    def _write(self, path: Path, data) -> None:
        fd, temp = tempfile.mkstemp(dir=self.directory, prefix=".receipt-", suffix=".json")
        try:
            with os.fdopen(fd, "w") as handle:
                json.dump(data, handle, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, path)
            directory = os.open(self.directory, os.O_RDONLY)
            try:
                os.fsync(directory)                     # the rename itself survives a crash
            finally:
                os.close(directory)
        except BaseException:
            if os.path.exists(temp):
                os.unlink(temp)
            raise


class LocalReceiptSink:
    """Deliver straight to a keeper in the user's own process (a harness on the user's machine)."""

    def __init__(self, keeper: ReceiptKeeper):
        self.keeper = keeper

    def deliver(self, receipt: dict) -> int:
        return self.keeper.deliver(receipt)


class HttpReceiptSink:
    """Deliver to a keeper service; an acknowledgment is the keeper's 200 reply naming the count
    (of the record, or for an intent the count it was signed at)."""

    def __init__(self, base_url: str, timeout: float = 5):
        from .evidence import require_secure_url
        require_secure_url(base_url, "receipt delivery")
        import requests
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._http = requests.Session()

    def deliver(self, receipt: dict) -> int:
        response = self._http.post(f"{self.base_url}/receipts", json=receipt, timeout=self.timeout,
                                   allow_redirects=False)
        response.raise_for_status()
        ack = response.json().get("ack")
        if type(ack) is not int or ack != receipt["record_count"]:
            raise ReceiptRejected(f"keeper acknowledged {ack!r}, not {receipt['record_count']}")
        return ack


def create_keeper_app(keeper: ReceiptKeeper):
    """The keeper as a small HTTP service the user runs (loopback by default)."""
    from fastapi import FastAPI, HTTPException, Request
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.post("/receipts")
    async def receive(request: Request):
        try:
            receipt = await request.json()
        except ValueError as error:
            raise HTTPException(400, "malformed receipt") from error
        try:
            return {"ack": keeper.deliver(receipt)}
        except ReceiptRejected as error:
            raise HTTPException(400, str(error)) from error
        except (ValueError, TypeError, KeyError, AttributeError) as error:
            raise HTTPException(400, "malformed receipt") from error

    @app.get("/sessions/{session_id}/receipt")
    def latest(session_id: str):
        try:
            receipt = keeper.latest(session_id)
        except ReceiptRejected as error:
            raise HTTPException(400, str(error)) from error
        if receipt is None:
            raise HTTPException(404, "no receipt kept for this session")
        return receipt

    return app


__all__ = ["ReceiptSigner", "ReceiptKeeper", "LocalReceiptSink", "HttpReceiptSink", "create_keeper_app", "sink_from_env",
           "ReceiptsUnacknowledged", "ReceiptRejected", "receipt_signer", "VERSION", "INTENT"]


def sink_from_env(chain):
    """The receipt sink a harness on the user's machine configures by environment:

    AA_RECEIPT_URL=http://127.0.0.1:PORT  deliver to a keeper service the user runs;
    AA_RECEIPT_DIR=/path                  run the keeper in process, keeping receipts in that
                                          user-owned directory (session keys read from the chain).
    Neither set, or no chain: no receipts (``None``).
    """
    url, directory = os.environ.get("AA_RECEIPT_URL"), os.environ.get("AA_RECEIPT_DIR")
    if not (url or directory):
        return None
    if chain is None:
        log.warning("AA_RECEIPT_URL/AA_RECEIPT_DIR is set but no chain is configured: receipts are off")
        return None
    if url:
        return HttpReceiptSink(url)
    return LocalReceiptSink(ReceiptKeeper(directory, key_for=chain.get_session_key,
                                          chain_id=int(chain.w3.eth.chain_id),
                                          escrow_address=chain.contract.address))
