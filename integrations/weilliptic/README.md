# Can VAI verify a delegated write?

In this local experiment, signed observations from the worker and tool expose a write that the planner's harness misses. A witness catches an omitted retry in either storage design. **Only the shared stream in this comparison establishes publication order across actors.** Ordering is simulated. No live WeilChain guarantee was tested.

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

From the checkout root, run the demo and tests offline.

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
