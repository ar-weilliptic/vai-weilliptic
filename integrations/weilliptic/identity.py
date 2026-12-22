"""Autos-style WeilAgent authentication with ephemeral, locally pinned roles."""

import json
from hashlib import sha256

import coincurve
from coincurve.ecdsa import cdata_to_der, deserialize_compact
from weil_ai import WeilAgent
from weil_ai.auth import verify_weil_request
from weil_wallet.utils import get_address_from_public_key
from weil_wallet.wallet import PrivateKey, Wallet


def new_wallet() -> Wallet:
    key = coincurve.PrivateKey()
    # Stand in for Sentinel's pod counter while retaining the SDK signing address.
    address = "00000000" + get_address_from_public_key(key.public_key)
    return Wallet.from_private_key_and_address(PrivateKey.from_bytes(key.secret), address)


def sign(wallet: Wallet, kind: str, session: str, parent: str, data: dict) -> dict:
    body = {"kind": kind, "session": session, "parent": parent, "data": data}
    trace = {"trace_id": session, "parent_id": parent}
    headers = WeilAgent(wallet=wallet).get_auth_headers(body=body, trace_context=trace)
    return {"body": body, "headers": headers, "key": wallet.get_public_key().format().hex()}


def check(event: dict, address: str, kind: str, session: str, parent: str, *, fresh=False) -> dict:
    """Verify an SDK message against a role pin, expected trace and predecessor.

    Ingress also requires SDK freshness. Claim replay must never consult today's
    clock. Verify the same compact signature with the supplied public key and
    match the signed fields exactly, including timestamp and nonce mirrors.
    """
    body, h = event["body"], event["headers"]
    key = coincurve.PublicKey(bytes.fromhex(event["key"]))
    short = get_address_from_public_key(key)
    if "00000000" + short != address or h["X-Wallet-Address"] != short:
        raise ValueError(f"unexpected {kind} signer")
    if body != {"kind": kind, "session": session, "parent": parent, "data": body["data"]}:
        raise ValueError(f"wrong {kind} session, kind or parent")
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    trace = {"trace_id": session, "parent_id": parent}
    expected = {
        "timestamp": h["X-Timestamp"],
        "nonce": h["X-Nonce"],
        "address": address,
        "trace": trace,
        "body_sha256": sha256(raw).hexdigest(),
    }
    if (
        not h["X-Nonce"]
        or h["X-Body-SHA256"] != expected["body_sha256"]
        or h["X-Weil-Trace-Id"] != session
        or h["X-Weil-Trace-Parent-Id"] != parent
        or json.loads(h["X-Message"]) != expected
    ):
        raise ValueError(f"unbound {kind} body or headers")
    signature = cdata_to_der(deserialize_compact(bytes.fromhex(h["X-Signature"])))
    if not key.verify(signature, h["X-Message"].encode()):
        raise ValueError(f"invalid {kind} signature")
    if fresh and not verify_weil_request(h, body):
        raise ValueError(f"stale or invalid {kind} request")
    return body["data"]
