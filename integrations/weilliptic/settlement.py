"""Exercise upstream VAI on an in-memory EVM, with no RPC or HTTP servers."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from aa_sdk import Accountability, Session
from aa_sdk.chain import EscrowClient
from aa_sdk.evidence import EvidenceClient, create_envelope, evidence_deadline
from aa_sdk.receipts import LocalReceiptSink, ReceiptKeeper
from aa_verifier import process_challenge
from aa_verifier.inbox import EvidenceInbox, create_app
from eth_account import Account
from eth_tester import EthereumTester, PyEVMBackend
from starlette.testclient import TestClient, httpx
from web3 import EthereumTesterProvider, Web3

ARTIFACT = Path(__file__).resolve().parents[2] / "_sandbox" / "Escrow.json"
PAYOUT = 1_000
BOND = 10


class LocalVAI:
    """One disposable escrow, receipt keeper and verifier inbox per demo."""

    def __enter__(self):
        source = ARTIFACT.parents[1] / "contracts" / "src" / "Escrow.sol"
        expected = Web3.to_hex(Web3.keccak(source.read_bytes()))
        if (
            not ARTIFACT.exists()
            or json.loads(ARTIFACT.read_text())["metadata"]["sources"]["src/Escrow.sol"]["keccak256"]
            != expected
        ):
            raise RuntimeError(
                "Run python -m integrations.weilliptic.build_escrow to compile Escrow.sol"
            )
        backend = PyEVMBackend()
        self.tester = EthereumTester(backend=backend)
        w3 = Web3(EthereumTesterProvider(self.tester))
        deployer, provider, self.party, self.verifier = w3.eth.accounts[:4]
        # PyEVM's publicly known test keys are only for this isolated chain.
        self.signer = Account.from_key(backend.account_keys[1].to_bytes())
        self.escrow = EscrowClient.deploy(w3, str(ARTIFACT), deployer, self.verifier)
        self._tmp = TemporaryDirectory(prefix="vai-local-")
        root = Path(self._tmp.name)
        domain = {"chain_id": w3.eth.chain_id, "escrow_address": self.escrow.contract.address}
        self.inbox = EvidenceInbox(root / "inbox.sqlite", **domain)
        self.keeper = ReceiptKeeper(root / "receipts", key_for=self.escrow.get_session_key, **domain)
        self.acc = Accountability(
            "demo",
            chain=self.escrow,
            provider_addr=provider,
            receipt_sink=LocalReceiptSink(self.keeper),
        )
        return self

    def __exit__(self, *exc):
        self._tmp.cleanup()

    def register(self, spec_id: str, params: dict) -> int:
        return self.acc.register_promise(spec_id, params, PAYOUT, reserve_wei=100 * PAYOUT)

    def open(self) -> Session:
        return self.acc.session(party=self.party)

    def claim(self, session: Session, pid: int, withhold: bool = False) -> dict:
        """File against the finalized trace. Only the verifier decides the verdict."""
        receipt = self.keeper.latest(session.session_id)
        cid = self.escrow.challenge(self.party, session.session_id, pid, BOND, receipt=receipt)
        if withhold:
            # Advance only the test chain's clock beyond VAI's inclusive deadline.
            self.tester.time_travel(evidence_deadline(self.escrow, cid) + 1)
            self.tester.mine_block()
        else:
            params = next(p.params for p in self.acc.promises if p.promise_id == pid)
            records = [record.to_dict() for record in session.records]
            envelope = create_envelope(self.escrow, cid, records, params, self.signer)
            with TestClient(create_app(self.escrow, self.inbox)) as http:
                # The in-process ASGI transport expects its own default timeout.
                EvidenceClient(
                    "http://127.0.0.1", session=http, timeout=httpx.USE_CLIENT_DEFAULT
                ).submit(envelope)
        return process_challenge(self.escrow, self.inbox, cid, self.verifier)
