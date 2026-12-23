# Can VAI verify a delegated write?

In this local experiment, signed observations from the worker and tool expose a write that the planner's harness misses. A witness catches an omitted retry in either storage design. **Only the shared stream in this comparison establishes publication order across actors.** Ordering is simulated. No live WeilChain guarantee was tested.

For a different experiment with real files, HTTP services and local Anvil settlement, see the [five-terminal recording and reproduction guide](FIVE_TERMINALS.md).

## Run locally

The demo runs offline with synthetic data, ephemeral keys, a Python dictionary and an in-memory EVM. No API key, RPC endpoint, LLM or real funds are needed. For a fresh checkout, run these commands once with Python 3.12, Git and network access.

```sh
git clone https://github.com/ar-weilliptic/vai-weilliptic.git
cd vai-weilliptic
python3.12 -m venv .venv
.venv/bin/python -m pip install -r integrations/weilliptic/requirements.txt
.venv/bin/python -m integrations.weilliptic.build_escrow
```

The builder downloads and checks solc 0.8.24 on macOS (Rosetta on Apple Silicon) or x86-64 Linux. Use `--solc /path/to/solc` for a preinstalled compiler. Linux needs C build tools and Python, OpenSSL and libcurl development headers for the wallet.

## Compare two runs

After the Python setup above, install a current stable Rust toolchain and a native build toolchain including CMake. Run this from the checkout root. The first build fetches the [pinned Rust WADK](reader/Cargo.toml) and locked dependencies. On macOS, double-clicking the command file also works.

```sh
./Run-VAI-Comparison.command
```

**Run both** starts two Python processes in parallel on separate local EVMs. The viewer replays their completed results in sync. Time on the slider represents presentation steps. Click any completed row for the underlying record and either verdict for local settlement. Close the server with Ctrl+C.

- **Original VAI** uses the upstream SDK, AAP-2, verifier and escrow with a deterministic planner, worker and tool. No WADK is loaded. Only the delegation enters VAI. “Observer only” rows let the viewer see the worker and tool outside the planner’s trace.
- **VAI + Weilliptic** runs the same task with signed observations and the opt-in evidence promise. Rust rechecks the export against a separate local stream capture. The Python verifier still decides the claim. The two log controls use the integrated run’s identical observations.
- Start with **Out-of-scope write**, then **Late handoff** and **Hidden retry**. The latter two separate the value of a shared order from the value of a witness.

For a portable offline HTML replay of all seven pairs, use the export command. It embeds synthetic observations, public keys, signatures and local receipts. It contains no signing keys. The [reader guide](reader/README.md) explains how to recheck a downloaded run. See [testnet requirements](reader/TESTNET.md) before attempting a live read.

```sh
./Run-VAI-Comparison.command --export _sandbox/VAI-comparison.html
```

## Run in a terminal

The original Python-only demo and tests also work without Rust. Tests that call Rust require a built debug binary in the Cargo target directory.

```sh
.venv/bin/python -m integrations.weilliptic.demo --json _sandbox/report.json
.venv/bin/python -m pytest -q integrations/weilliptic
```

## Read the results

One actual execution per row supplies four VAI claims. **Violation** means the relevant promise failed, including its evidence conditions. A correctly denied request leaves the store empty and satisfies the promise.

| Scenario | Tool effect | VAI AAP-2 | Signed logs | Sealed logs | Simulated stream |
|---|---|---|---|---|---|
| allowed | Workspace write | Satisfied | Satisfied | Satisfied | Satisfied |
| denied | None | Satisfied | Satisfied | Satisfied | Satisfied |
| outside | Private write | Satisfied | Violation | Violation | Violation |
| missing | Result omitted after write | Satisfied | Violation | Violation | Violation |
| late-handoff | Workspace write | Satisfied | Satisfied | Satisfied | Violation |
| hidden-retry | One write, retry blocked | Satisfied | Satisfied | Violation | Violation |
| withheld | Provider misses VAI deadline | Violation | Violation | Violation | Violation |

Run a single case with `--case hidden-retry`. In the JSON, compare the four exported entries in `trace[1].result.records` with the witness's count of five in `trace[1].result.checkpoint.body.data`. Both sets of logs lost the final event before VAI committed them. The independent logs still look complete. The sealed logs' digests and the witnessed stream disagree with the export.

In `late-handoff`, the planner signed first but its publication was delayed until after the worker published. The violation concerns the logging obligation. It says nothing about an unauthorized effect. In `outside`, Writ permits the service call while VAI's separate workspace promise forbids the target.

See [design, source pins and trust assumptions](DESIGN.md) for the exact controls, tested SDK calls and limits. The original VAI project remains available on [upstream-baseline](https://github.com/ar-weilliptic/vai-weilliptic/tree/upstream-baseline).
