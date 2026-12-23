# VAI evidence reader

The Rust binary reconstructs the stream and authenticates the observations in a Python VAI report. It ignores the supplied verdict, the reported store and any earlier reader output. The VAI verifier evaluates scope, deadlines and settlement separately. A correctly signed record of an out-of-scope write passes this reader and still violates the VAI promise.

## Reproduce a check

Complete the [local Python setup](../README.md#run-locally). From the repository root, use a current stable Rust toolchain with a C/C++ build environment and CMake. The initial build needs network access. Subsequent commands use the locked files offline.

```sh
manifest=integrations/weilliptic/reader/Cargo.toml
cargo build --locked --manifest-path "$manifest"
cargo test --locked --offline --manifest-path "$manifest"
.venv/bin/python -m pytest -q integrations/weilliptic
.venv/bin/python -m integrations.weilliptic.demo --case allowed \
  --json _sandbox/export.json --snapshot _sandbox/observed.json
cargo run --locked --offline --manifest-path "$manifest" -- \
  report _sandbox/export.json --snapshot _sandbox/observed.json
```

Repeat with `--case hidden-retry`. Expect exit 1 and “export contains 4 of 5 observed records”. The second file captures the local publisher before the omission. Both files originate in the same simulated environment. Independent administration and consensus remain untested.

The viewer’s **Save run JSON** button bundles both executions and the full capture. Read that file directly with `report PATH`. The reader selects the integrated run and checks the bundled capture. A separate `--snapshot PATH` overrides it. The usual demo export can also be a list of cases or a single object on stdin via `report -`. An explicit snapshot or anchor requires one case. Input files are limited to 16 MiB.

| Exit | Meaning |
|---|---|
| 0 | All requested evidence checks passed |
| 1 | One or more evidence checks failed. Inspect the JSON reasons |
| 2 | Invalid arguments, unreadable input or an unsuccessful query |

## What is checked

1. Recreate the two-action VAI trace hash and bind the session, command, job and evidence to that commitment.
2. Verify the signed witness close. Compare the exported records with the second capture if supplied. Use the pinned Rust WeilStream core for genesis, inline payload hashes and each chain link. Require a contiguous sequence from zero, the named topic, expected count and head.
3. For a complete export, verify each signed message, role, parent, publisher and publication order. Check the one-use command, permission decision, tool report and optional blocked retry. The demo accepts only canonical ASCII event bodies. It does not query current policy or enforce ingress freshness during historical replay.

In the demo, the report itself supplies wallet addresses and the VAI commitment. This proves internal consistency only. For separate trust, append `--anchor trusted.json` to a single-case command. Supply an independently obtained object containing `contract` (Publisher address), `pins` (planner, worker, tool and witness wallet addresses) and `commitment` (session_id, trace_hash and n_actions from the trusted VAI session). Copying these values from the provider’s export adds no assurance.

**No network access occurs in report mode.** The [testnet reader](TESTNET.md) queries the Publisher independently. No tool can infer an unrecorded side effect solely from a valid stream. A dishonest tool, bypassed boundary or compromised witness remains a risk.
