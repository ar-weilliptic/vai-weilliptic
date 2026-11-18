"""Challenger: file a challenge on a promise for this session.

    python scripts/challenge.py [consent|scope]      (default: consent)

The challenger is the party recorded on the session, so the privacy check passes. Posts a
challenge bond. The provider listener delivers the session's evidence to the verifier within
three days of filing; the always-on verifier settles the claim (a violation if no valid evidence
arrived by then).

With AA_RECEIPT_DIR set (the user's receipt keeper directory), what the keeper would file for the
session (its newest unresolved intent, else its newest receipt) is filed with the claim; the
contract checks its signature at filing.
"""
import os
import sys
from pathlib import Path

import _config as C
from aa_sdk.receipts import ReceiptKeeper


def main() -> None:
    which = sys.argv[1] if len(sys.argv) > 1 else "consent"
    w3 = C.w3()
    ws = C.actors(w3)
    escrow = C.escrow_client(w3, ws)
    chal_addr, _ = ws["challenger"]

    d = C.load_deployment()
    session_id = d["session_id"]
    promise_id = d["promises"][which]
    print(f"challenging session {session_id[:14]}… on {which} promise {promise_id} "
          f"(bond {C.CHALLENGE_BOND} wei) …")
    receipt = None
    receipts = os.environ.get("AA_RECEIPT_DIR")
    if receipts and Path(receipts).is_dir():
        # The keeper chooses: the newest unresolved intent if one is kept, else the newest receipt.
        receipt = ReceiptKeeper(receipts, key_for=escrow.get_session_key).latest(session_id)
        if receipt is not None:
            kind = "intent" if receipt.get("kind") == "intent" else "receipt"
            print(f"  with the keeper's {kind} at record {receipt['record_count']}")
    cid = escrow.challenge(chal_addr, session_id, promise_id, C.CHALLENGE_BOND, receipt=receipt)
    d["challenge_id"] = cid
    C.save_deployment(d)
    print(f"challenge filed: id {cid} — watch the verifier service adjudicate it.")
    print(f"  {C.addr_url(escrow.contract.address)}")


if __name__ == "__main__":
    main()
