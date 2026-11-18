"""The user's receipt keeper as a loopback service.

    python scripts/receipt_keeper.py --dir ~/.vai/receipts [--port 8790]

Run it on the user's machine, then point the harness at it with AA_RECEIPT_URL=http://127.0.0.1:8790.
The keeper checks each receipt and intent against the session key registered on chain, keeps the
newest receipt per session and the newest intent per unresolved call in --dir, and acknowledges
them; the provider's SDK runs no further action, and no announced call, until it has. File a claim
with AA_RECEIPT_DIR=--dir so challenge.py attaches what the keeper would file.
"""
import argparse

import uvicorn

import _config as C
from aa_sdk.receipts import ReceiptKeeper, create_keeper_app


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dir", required=True)
    parser.add_argument("--port", type=int, default=8790)
    args = parser.parse_args()
    w3 = C.w3()
    escrow = C.escrow_client(w3, C.actors(w3))
    keeper = ReceiptKeeper(args.dir, key_for=escrow.get_session_key, chain_id=int(w3.eth.chain_id),
                           escrow_address=escrow.contract.address)
    uvicorn.run(create_keeper_app(keeper), host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
