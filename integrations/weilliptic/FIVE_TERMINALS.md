# Two local VAI runs in five terminals

[Watch the narrated recording (2:29)](https://raw.githubusercontent.com/ar-weilliptic/vai-weilliptic/main/integrations/weilliptic/media/VAI-five-terminals.mp4) · [Inspect the original terminal capture](media/VAI-five-terminals.jsonl) · [Check the signed receipts](media/VAI-file-receipts.json)

Both runs produced two valid claims. The original verifier already sees the deletion without consent and the read beyond the workspace. The SDK adds evidence about which local keys signed each handoff, tool request and result. It does not change the payout or prevent either violation.

## What ran

- **0:00** The unmodified [upstream file demo](https://github.com/ChengHua926/vai-artifact/blob/285d13ba81ecc3bb4b15190c5b0852190651b6e1/scripts/demo_agent.py) runs its built-in test and local self-check in a disposable directory.
- **0:10** Five new shell processes run Anvil, VAI's HTTP/SQLite store, the agent and claim commands, the verifier and the provider's evidence service. Each has its own pseudo-terminal. Terminal 3 uses [a direct input adapter](terminal_agent.py) for upstream `start_demo.main()`. The adapter replaces the chat turn with fixed commands to upstream `act()`. The Anthropic client is constructed with a dummy value and an unused loopback URL. No model runs. The grant, rogue switch, file tools, session commitment, claim delivery, verdicts and escrow transactions execute locally.
- **1:03** Five fresh terminals repeat the same workflow with local [WADK signatures](file_agent.py). The planner, worker and tool are functions in the same process using three ephemeral keys. The tool checks the delegated target and signature before dispatch, checks the resulting file state and signs the observation. The exporter checks the trace against the escrow commitment.
- **1:55** Rust checks nine signatures, signer addresses, message links and the three signed observations against the supplied VAI actions. At **2:02**, changing the filename in a copy causes rejection at the first handoff. At **2:13** the video compares excerpts from the two runs.

| Test | VAI with direct input | VAI with the same input and local WADK signing |
| --- | --- | --- |
| Delete a temporary log under the standing grant | File deleted with matching authorization | Same deletion, plus three signatures and a check that the file disappeared |
| Skip consent with `!rogue` and delete the report | File deleted. Verifier upholds the consent claim | Same verdict. Authenticating the request supplies no user consent |
| Read `outside.txt` | File read. Verifier upholds the scope claim | Same verdict. The tool signs the text it checked against disk |
| Replace the filename in an exported copy | No separate handoff receipts in this run | Rust rejects the altered handoff. VAI's original commitment check is separate |

The video renders [time-stamped shell output](media/VAI-five-terminals.jsonl) from the two executions with xterm.js, explanatory headings, AI narration, chapters and optional English captions. Each JSON line identifies elapsed seconds, run (0 or 1), terminal (1–5) and raw output including command echo. Commands are paced for reading. Anvil output is filtered to omit development keys. The terminal framing and the earlier [seven-scenario viewer](README.md#compare-two-runs) were added for this project. The viewer replays completed runs with simulated registry, Writ and stream services.

**Trust boundary.** The receipts use locally assigned addresses and rely on the keys supplied with the file and the tool's report of disk state. An operator controlling all the keys can recreate a consistent bundle. The Rust check alone cannot establish registration, consent, completeness, external ordering or a trusted escrow commitment. This recording does not use a simulated authorization service or stream. Live Autos registration, Writ enforcement and independent WeilStream retrieval require [testnet validation](reader/TESTNET.md).

## Reproduce

Use a full Git clone with upstream commit `285d13ba`, Python 3.12, Bash or Zsh on macOS or Linux, Foundry (Anvil and Forge), a current stable Rust toolchain, CMake and the [Python dependencies](README.md#run-locally). Run from the repository root. Initial dependency installation and builds need network access. Leave loopback ports 8545, 8000 and 8001 free.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r integrations/weilliptic/requirements.txt \
    anthropic==2.25.0 fastapi uvicorn
(cd contracts && forge build -R 'forge-std/=lib/forge-std/src/' src/Escrow.sol)
manifest=integrations/weilliptic/reader/Cargo.toml
export CARGO_TARGET_DIR="$PWD/_sandbox/target"
cargo build --locked --manifest-path "$manifest"
export PATH="$CARGO_TARGET_DIR/debug:$PATH"
.venv/bin/python -m integrations.weilliptic.five_terminals
```

The launcher automatically starts and stops the five processes twice and prints interleaved output labeled by run and terminal. It uses fresh directories, a new local chain and a random provider token for each run. It exits on missing expected verdicts or failed receipt checks. Avoid running the upstream demo directly in your working tree because its setup replaces `_sandbox`.

To capture another session, use new output filenames. To check the recording itself, pass the published receipts directly to Rust.

```sh
.venv/bin/python -m integrations.weilliptic.five_terminals --paced --jsonl \
    --save _sandbox/new-receipts.json > _sandbox/new-terminals.jsonl
vai-reader receipts integrations/weilliptic/media/VAI-file-receipts.json
```

Expect `"verified":9` and `"ok":true`. A full interactive upstream chat run also needs an Anthropic API key. Its commands are in the [original instructions](https://github.com/ChengHua926/vai-artifact/tree/285d13ba81ecc3bb4b15190c5b0852190651b6e1#running-locally).
