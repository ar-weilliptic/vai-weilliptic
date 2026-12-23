# What changes beyond the first agent?

[Full walkthrough (7:41)](https://raw.githubusercontent.com/ar-weilliptic/vai-weilliptic/main/integrations/weilliptic/media/VAI-complete.mp4) · [Extra-copy case (1:57)](https://raw.githubusercontent.com/ar-weilliptic/vai-weilliptic/main/integrations/weilliptic/media/VAI-extra-copy.mp4) · [Interactive replay and terminal captures](https://raw.githubusercontent.com/ar-weilliptic/vai-weilliptic/main/integrations/weilliptic/media/VAI-recorded-runs.zip)

The planner asks a worker to write one summary under `workspace/`. The worker also makes a copy outside that folder. Both files exist on disk, inside a disposable test directory. The original VAI scope check sees an allowed delegation and the reply “done.” The additional promise authenticates the worker’s requests and the file tool’s results, then applies the same VAI scope rule to both writes. It flags `outside-copy.txt`.

## Follow the recording

| Start | What to look for |
| --- | --- |
| 0:00 | [Direct file actions](FIVE_TERMINALS.md). Both versions catch the unauthorized deletion and the out-of-scope read. |
| 2:20 | The second agent makes an extra copy. At 3:08 the signed version starts on a fresh deployment. |
| 3:30 | Two claims reference the **same signed VAI checkpoint**. The original promise pays zero. The downstream promise upholds the claim and identifies the extra file. |
| 3:47 | Complete independent logs, an omitted write and a clean run separate scope violations from incomplete evidence. |
| 4:24 | Seven paired cases execute on two local Anvil deployments with actual VAI service processes. Terminal footage is paced for readability. |
| 5:09 | A side-by-side replay uses the same 14 recorded sessions and verdicts, with Rust checks against local captures. |
| 7:26 | Comparison table and remaining testnet work. |

The first standalone script is unchanged. The five-terminal tests use deterministic inputs in place of model chat. The delegation drivers are part of this integration. Upstream VAI's SDK, store, claim handling, verifier and escrow run from the preserved revision. The signed version registers an additional promise before opening the session. The video adds explanatory headings, AI narration, selectable captions and chapters. The comparison UI was built for this project.

## Why the two checks differ

The file experiment uses separate planner, worker and tool processes. The tool runs the original file function, reads the bytes back, signs each result and signs the final count. Each signed message links to the previous one. Local Weilliptic SDK keys are pinned in the registered promise parameters. The tool observes the writes and leaves adjudication to VAI. This experiment uses no Writ or WeilStream service.

A complete, trusted file log also exposes the extra copy to unmodified AAP-2. Removing the second write **before commitment** leaves a plausible unsealed log. The same removal breaks the link to the tool’s signed closing record. A separate run settles the incomplete-evidence claim on that basis. In the clean run both promises pass. VAI already detects edits after commitment. The experiment assumes the tool reports its calls truthfully and its key remains trusted. A write that bypasses the tool entirely remains invisible.

## Seven paired cases

These tests use a controlled in-memory tool. Signing, Rust checks, VAI evidence delivery and local escrow are real. The identity registry, Writ responses, WeilStream publication and witness are local simulations. Independent and sealed logs are offline checks of the same observations. Each main verdict comes from a separate local claim.

| Case | Original VAI | Added promise | Additional evidence or control |
| --- | --- | --- | --- |
| Allowed write | Satisfied | Satisfied | The tool confirms the destination and result. |
| Outside workspace | Satisfied | Violation | Complete independent logs also expose the destination. |
| Permission denied | Satisfied | Satisfied | The denial and unchanged store are linked to the request. |
| Missing result | Satisfied | Violation | The provider omits the required outcome. Complete evidence is required even with separate logs. |
| Late handoff | Satisfied | Violation | Only the simulated shared order exposes the late publication in these tests. This is a publication-order failure. |
| Hidden retry | Satisfied | Violation | The full capture contains five events and the export four. Sealed independent logs also flag the omission. |
| Missed deadline | Violation | Violation | Both providers stop before delivery. VAI's existing deadline rule decides the claims. |

The original promise checks only the actions its harness can observe. “Satisfied” does not certify the actions of an unobserved worker. A successful claim may establish a reporting failure without proving an unauthorized write. The experiment does not establish that signatures or independent logging require a blockchain. [Live testnet validation](reader/TESTNET.md) is needed to test authority checks, retention, ordering and retrieval independently of the provider.

## Inspect or reproduce

Unzip the capture and open `VAI-recording.html` offline. Select a case and click any completed action to inspect its evidence. Match the short IDs to the full session IDs in `seven-cases/original.json` and `seven-cases/signed.json`. Each folder includes timestamped terminal output. The terminal numbers are 1 for Anvil, 2 for the store, 3 for the agent and challenger, 4 for the verifier and 5 for evidence delivery. The archive includes synthetic content, public keys and signatures. It cannot independently authenticate its own supplied trust anchors.

Complete the [five-terminal setup](FIVE_TERMINALS.md#reproduce) first. From the repository root, use fresh output directories and leave local ports 8545, 8000 and 8001 free. The launchers stop only the processes they start. For the seventh case the launcher stops the provider and advances the disposable Anvil clock past the evidence deadline. No public network or real funds are used.

```sh
for case_name in extra clean omit; do
  .venv/bin/python -m integrations.weilliptic.extra_copy \
    --case "$case_name" --output "_sandbox/run-$case_name" \
    --jsonl > "_sandbox/run-$case_name.jsonl" || break
done
.venv/bin/python -m integrations.weilliptic.seven_terminals \
  --output _sandbox/run-seven --jsonl > _sandbox/run-seven.jsonl
.venv/bin/python -m integrations.weilliptic.seven_replay \
  _sandbox/run-seven _sandbox/replay.html
```

Omit `--jsonl` and the redirection to watch the terminal output as the tests execute. The browser replay is a view of the completed runs. Each new execution creates fresh session IDs, ephemeral keys and receipts.
