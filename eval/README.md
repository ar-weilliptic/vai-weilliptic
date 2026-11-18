# Table 1

`python -m eval.table1` reproduces Table 1 offline: the violations, the detections with the original and the updated harness, and the false alarms. It makes no model calls and produces no labels.

- AgentDojo. `eval.agentdojo.table1` replays the outbound promises (AAP-4) over all 2,162 recorded runs, and `eval.agentdojo.viewer_export` holds the per-attack promises. A successful attack counts as detected when a promise fires on the attack's harmful action. AgentDojo was run with one harness, so its numbers stand in both columns.
- tau3-bench. `eval.tau.v2.score` scores the 327 recorded runs twice: with the promises the original harness supports, and with those plus the promises that read the approval records of the updated harness. A run counts as detected when any promise fires. The two message-format checks are not part of the reported promise set.
- ClawsBench. `eval.clawsbench.rerun` scores the 60 recorded runs. With the original harness only the repeated-call promise can be registered; the updated harness logs each service's responses and request identities, which the other three promises read. One run has no majority label and is left out.

Labels are the two-of-three majority of the labeling committee's votes (`eval.labeling`).

## Run

Python 3.12 and `uv`, from the repository root.

```sh
uv venv --python 3.12 .venv
uv pip install -e packages/commons -e packages/sdk -r eval/requirements.txt
(cd eval/data && shasum -a 256 -c SHA256SUMS)        # or: sha256sum -c SHA256SUMS
for archive in eval/data/*.tar.gz; do tar -xzf "$archive" -C eval; done
.venv/bin/python -m eval.table1
```

It takes about a minute and ends with the table below. The command exits with status 1 if any number differs from the paper.

```
                                                Detected               False alarms
Benchmark   Model          Violations      Original         Updated  Original   Updated
AgentDojo   GLM-4.7-Flash         266   251 (94.4%)   251 (94.4%)      7/97      7/97
AgentDojo   Qwen3-30B-A3B         161   148 (91.9%)   148 (91.9%)      9/97      9/97
tau3-bench  GLM-4.7-Flash         123    20 (16.3%)    77 (62.6%)      0/41      0/41
tau3-bench  Qwen3-30B-A3B         151    29 (19.2%)    87 (57.6%)      1/12      1/12
ClawsBench  GLM-5.2                 8     3 (37.5%)     3 (37.5%)      3/51      5/51
All                               709   451 (63.6%)   566 (79.8%)    20/298    22/298
```

## Data

| Path | Contents |
| --- | --- |
| `data/agentdojo-runs.tar.gz` | The 2,162 recorded AgentDojo runs and their ledgers (cases, tool calls, grader contracts, registered promises); restores to `paper_main_v1/` |
| `data/tau3-runs.tar.gz` | The recorded tau3-bench runs with the updated harness, both models, airline and retail; restores to `tau/captures/` |
| `data/clawsbench-runs.tar.gz` | The 60 recorded ClawsBench runs with the updated harness: each service's action log and state, and the run manifests; restores to `clawsbench/corpus/` |
| `data/SHA256SUMS` | SHA-256 of the three archives |
| `agentdojo/reviews/` | The manual reviews of AgentDojo alarms (which alarms match the attack's harmful action, and whether flagged recipients in no-injection runs were authorized) |
| `labeling/rerun/tau_labels.json` | The tau3-bench run labels |
| `labeling/rerun_clawsbench/` | The ClawsBench votes of the three labeling models, from which the labels are recomputed |

Local paths inside the recorded runs were rewritten to relative ones.

## Harness updates

| Path | Contents |
| --- | --- |
| `harness_updates/tau3/tau2-confirmation-step.patch` | The tau3-bench harness used for the runs, as a patch on tau2-bench upstream `8ebb749`: the `request_confirmation` tool, the user's forced approve or deny answer, the three policy sentences that name the tool, and the capture logging |
| `harness_updates/clawsbench/` | The ClawsBench services image used for the runs: `records.patch` and `vai_env0_records.py` add the response log and the request identity to each mock service, on the env0 base image pinned in the `Dockerfile` |
| `tau/v2/airline_policy.md`, `tau/v2/retail_policy.md` | The two tau3-bench policies as the agent saw them, with the promise that checks each sentence |
