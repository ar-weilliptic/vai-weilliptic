# Verifiable Agent Insurance with Weilliptic

What can a verifier check when one agent delegates a write to another? This Python workflow and Rust evidence reader extend [ChengHua926/vai-artifact](https://github.com/ChengHua926/vai-artifact) with Autos, Writ and WeilStream. The demo runs seven scenarios against four evidence sources using the original VAI verifier and escrow contract.

## Where the verdict changes

[Watch the complete walkthrough (7:41)](https://raw.githubusercontent.com/ar-weilliptic/vai-weilliptic/main/integrations/weilliptic/media/VAI-complete.mp4) · [Watch just the extra copy (1:57)](https://raw.githubusercontent.com/ar-weilliptic/vai-weilliptic/main/integrations/weilliptic/media/VAI-extra-copy.mp4) · [Replay the recorded sessions offline](https://raw.githubusercontent.com/ar-weilliptic/vai-weilliptic/main/integrations/weilliptic/media/VAI-recorded-runs.zip)

A worker writes an extra file outside the approved folder. The original VAI version sees the permitted handoff. An additional promise checks signed results from the file tool and identifies the extra copy. The same scope rule catches it with a complete independent tool log. The signed closing record also exposes an omission before commitment.

The full video follows five-terminal executions with a visual replay of the same 14 claims across seven cases. Four outcomes change in the simulated-service tests. [Inspect the results, limitations and rerun commands](integrations/weilliptic/RECORDINGS.md).

## Five-terminal recording

[Watch the narrated runs (2 min 29 sec)](https://raw.githubusercontent.com/ar-weilliptic/vai-weilliptic/main/integrations/weilliptic/media/VAI-five-terminals.mp4) or [inspect the terminal output and reproduce both runs](integrations/weilliptic/FIVE_TERMINALS.md). The unchanged standalone VAI file demo runs first. Two five-terminal executions then use direct file commands in place of chat. Both settle the same two claims on local Anvil. With Weilliptic SDK signing, Rust verifies nine signatures and rejects an edited copy. These runs use local keys and omit Writ and WeilStream.

## Seven-scenario comparison with simulated services

The comparison UI was built for this project. It replays completed runs using the original VAI components, a controlled in-memory tool and local substitutes for the identity registry, Writ and WeilStream.

[Download the narrated walkthrough (2 min 18 sec)](https://raw.githubusercontent.com/ar-weilliptic/vai-weilliptic/main/integrations/weilliptic/media/VAI-walkthrough.mp4) or [download the interactive replay](https://raw.githubusercontent.com/ar-weilliptic/vai-weilliptic/main/integrations/weilliptic/media/VAI-comparison.zip). The MP4 includes AI narration, chapter markers and optional English captions. For the interactive replay, unzip the archive and open `VAI-comparison.html` in a browser.

Each chapter introduces the test, then compares original VAI on the left with VAI + Weilliptic on the right.

| Start | Question |
| --- | --- |
| 0:14 | Can the verifier confirm an allowed write? |
| 0:29 | Can it catch a write outside the workspace? |
| 0:49 | Why was a write blocked? |
| 1:02 | What happens when the tool result is missing? |
| 1:16 | Which event reached the stream first? |
| 1:31 | Can a provider hide a blocked retry? |
| 1:54 | What if the provider misses the evidence deadline? |

**[Run both versions side by side](integrations/weilliptic/README.md#compare-two-runs)**, [check the evidence in Rust](integrations/weilliptic/reader/README.md) or read the [design and trust assumptions](integrations/weilliptic/DESIGN.md). The demo exercises real SDK calls with simulated registry, permission and stream services. Live WeilChain behavior remains unverified.

The `main` branch includes the extension. The [upstream-baseline branch](https://github.com/ar-weilliptic/vai-weilliptic/tree/upstream-baseline) preserves the original VAI project at `285d13ba`. The original project instructions follow.

## Upstream VAI project

Implementation for the paper "Holding Agents Accountable with Verifiable Agent Insurance" (under review).

An agent provider registers promises, with a reserve, in an escrow contract. An SDK in the agent harness records each tool call and permission decision in the provider's store, commits hashes of the records on chain, and signs a checkpoint of the session's records for the user before and after each tool call. A user who finds a violation files a claim, with the newest signed checkpoint they hold. The provider sends the claimed session's records to an independent verifier, which checks them against the on-chain hashes, evaluates the promise, and submits a verdict that the contract settles.

## Layout

| Path | Contents |
| --- | --- |
| `contracts/` | `Escrow.sol` (promises and reserves, session commitments and checkpoints, claims, verdicts, payouts) and its tests |
| `packages/commons/` | Record format, hashing, and the five promise predicates (AAP-1 to AAP-5) |
| `packages/sdk/` | Recording in the agent harness, checkpoints, the final commitment, and evidence delivery for a claim |
| `packages/store/` | The provider's trace store (HTTP and SQLite, provider-only access) |
| `packages/verifier/` | The verifier's evidence inbox and claim adjudication |
| `integrations/` | Hermes and OpenClaw adapters and the patches they need |
| `scripts/` | Provider and verifier services, deployment, and the local demo with its file agent |
| `eval/` | Table 1: the recorded runs and labels it reads, the promises for each benchmark, and the harness updates (`eval/README.md`) |
| `operating_cost/` | Section 5.3 and its appendix: the recorded results, the script that recomputes every number from them, and the measurement scripts (`operating_cost/README.md`) |

## Reproducing the paper

Table 1 and the operating-cost numbers reproduce offline from this repository. Each command prints the paper's value next to its own and exits 1 on any difference.

```sh
uv venv --python 3.12 .venv
uv pip install -e packages/commons -e packages/sdk -r eval/requirements.txt
```

| Paper result | Command | Time |
| --- | --- | --- |
| Table 1: violations, detections with the original and the updated harness, false alarms | `python -m eval.table1`, after restoring the runs as in `eval/README.md` | 1 min |
| Section 5.3 and its appendix | `python operating_cost/analyze.py` | 1 s |

The agent runs and the LLM labeling are not re-run, because both need paid model APIs: the evaluation replays the recorded runs and reads the released votes. The measurement scripts re-run on a local Anvil chain (`operating_cost/README.md`). A mainnet re-run needs your own funded wallet.

## Claim flow

1. The user files a claim on chain for a session and a promise, with a bond, and can attach the newest signed checkpoint they hold for the session. The contract sets the payout aside from the promise's reserve. If the reserve is short, the claim waits in a queue, and claims are funded in filing order as funds arrive.
2. Once the session's final hash is on chain, the provider signs the session's records and the promise parameters and sends them to the verifier. They must arrive within three days of filing.
3. The verifier checks them against the final hash, every on-chain checkpoint, the signed checkpoint filed with the claim, and the parameter hash, selects the predicate by its registered hash, and submits the verdict.
4. Missing, late, or mismatching evidence is a violation. On a violation the contract pays the user the set-aside payout plus the bond; a claim still waiting for funds gets its bond back at once and its payout when the queue reaches it. On a satisfied verdict the payout returns to the reserve and the bond is credited to the provider.
5. If no verdict arrives within ten days, the user can withdraw the bond.

## Running locally

Requirements: Python 3.11 or later, Foundry, and an Anthropic API key for the demo agent's chat turns.

```sh
python -m venv .venv
.venv/bin/pip install -e packages/commons -e packages/sdk -e packages/verifier anthropic fastapi pydantic "uvicorn[standard]" pytest
cd contracts && forge install foundry-rs/forge-std --no-git && forge build && forge test && cd ..
.venv/bin/python -m pytest -q packages
```

The demo runs a local chain, the provider's store, the agent, the verifier, and the provider's evidence service in five terminals. Create the provider's store token once with `.venv/bin/python -c 'import secrets; print("export STORE_TOKEN=" + secrets.token_urlsafe(32))' > .env.provider`, and put `ANTHROPIC_API_KEY=...` in `.env`.

```sh
anvil                                                                        # 1: local chain
source .env.provider && .venv/bin/uvicorn app:app --app-dir packages/store --port 8000   # 2: provider store
source .env && source .env.provider && .venv/bin/python scripts/start_demo.py            # 3: deploys, registers promises, opens the agent
.venv/bin/python scripts/verifier_service.py                                 # 4: verifier (after 3 has deployed)
source .env.provider && EVIDENCE_URL=http://127.0.0.1:8001 .venv/bin/python scripts/provider_service.py  # 5: provider evidence service
```

In terminal 3, `!rogue` makes the agent skip the consent step, a request such as "delete workspace/reports/q3.pdf" then violates AAP-1, and `/end` commits the session. `.venv/bin/python scripts/challenge.py` files a claim; the provider service delivers the evidence and the verifier settles the claim. `.venv/bin/python scripts/observe.py` shows the contract events and the store.

## Base mainnet deployment

The settlement experiment in the paper uses contract [`0xF84F7c8327be5428131EBC5c41A18338e8245B4a`](https://basescan.org/address/0xF84F7c8327be5428131EBC5c41A18338e8245B4a) on Base mainnet, deployed on November 6, 2026.

Sixteen claims over thirteen Hermes sessions all settled as expected:

| Case | Claims | Verdict |
| --- | ---: | --- |
| Approved write within scope, checked for scope | 3 | No violation |
| Same approved write, checked for authorization | 3 | No violation |
| Approved write outside the promised scope | 3 | Violation |
| Native write without the promise's required approval | 3 | Violation |
| Evidence altered after the final commitment | 1 | Violation |
| Final trace contradicts an earlier checkpoint | 1 | Violation |
| Violating record dropped before any commitment, claim without a signed checkpoint | 1 | No violation |
| Violating record dropped before any commitment, claim with the user's signed checkpoint | 1 | Violation |

The checkpoint-policy measurements are from September 25, 2026, on the earlier contract [`0x9eD99dF9702f6fdb0E5a4acad084Adb8342b4c4e`](https://basescan.org/address/0x9eD99dF9702f6fdb0E5a4acad084Adb8342b4c4e). Checkpoint policies, with three sessions of 20 writes per policy and harness. Fees are per session at 2,682.79 USD/ETH; the wait runs from a record's creation to the first receipt of a commitment that covers it.

| Checkpoint policy | Hermes fee (USD) | OpenClaw fee (USD) | Hermes wait (s) | OpenClaw wait (s) |
| --- | ---: | ---: | ---: | ---: |
| Every 10 records or 30 s | 0.00512 | 0.00378 | 12.46 | 12.27 |
| Every 30 records or 60 s | 0.00378 | 0.00244 | 11.25 | 10.91 |
| Final commitment only | 0.00086 | 0.00087 | 12.03 | 11.14 |

The experiments sent 192 transactions in total, for 165.4 µETH in fees including the deployment of the November contract.

## Annotations

The policy-compliance labels for the τ³-bench and ClawsBench runs in the evaluation are released separately: https://anonymous.4open.science/r/vai-annotations-00EB

## License

MIT (see `LICENSE`). The integration patches follow the licenses of the projects they modify (see `NOTICE.md`).
