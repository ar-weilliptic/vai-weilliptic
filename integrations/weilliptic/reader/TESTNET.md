# Reading a dedicated WeilStream topic

The optional Rust reader can check the history returned by a testnet Publisher against the head read from that same Publisher. **Only offline fixtures have been tested.** The Python demo does not deploy an applet or publish its events to a network.

## Run the offline checks

From the checkout root, use a recent stable Rust toolchain. Fetch the pinned dependencies once with network access. The tests use a captured unsigned request and simulated responses.

```sh
manifest=integrations/weilliptic/reader/Cargo.toml
cargo fetch --locked --manifest-path "$manifest"
cargo test --locked --offline --manifest-path "$manifest" live::tests
```

## Read an existing testnet topic

Only run this command when authorized to query the selected network. Verify the network and Publisher address independently. Set `PUBLISHER` to the full lowercase base32 **Publisher applet** address and `TOPIC` to the dedicated synthetic topic. The [Weilliptic network guide](https://docs.weilliptic.ai/docs/howtos/install_webwallet/) identifies the cloud testnet shown here.

```sh
cargo run --locked --manifest-path "$manifest" -- testnet \
  https://sentinel.weilliptic.ai "${PUBLISHER:?}" "${TOPIC:?}"
```

To compare against a corresponding single-case demo export, append the local JSON file path as the fourth argument after `testnet`. The file stays local. An unrelated demo run has fresh keys and a different session. It cannot authenticate existing testnet data.

The endpoint is mandatory. For private testnets use a bare HTTPS origin whose DNS name includes a `testnet` component delimited by dots or hyphens. This name check cannot establish the network's identity. The reader disables redirects and proxies and never loads a wallet or signs a request.

## What the reader checks

The pinned Rust wallet's general executor signs calls. To keep reads unsigned, the connector reproduces the [Python SDK's query envelope](https://github.com/weilliptic-public/wadk/blob/28d8b34c5df7c6ea1fc0a5e9906972a53f3a5ac4/adk/python/weil_wallet/client.py) in Rust. It uses the Rust SDK's contract, transaction, topic and stream types. The only POST requests are the [Publisher views](https://github.com/weilliptic-public/wadk/blob/28d8b34c5df7c6ea1fc0a5e9906972a53f3a5ac4/weilstream/weilstream-sdk/src/proxy.rs) `topic_info` and `read_batch_data`. No consumer position is committed.

The reader requires finalized responses and an untrimmed topic containing 1–128 inline events. It reads from sequence zero, checks that the count and head stay stable across the read, and rejects gaps and reference payloads. If the deployed applet has another interface or disallows unsigned reads, the command fails. There is no fallback to local data or to a signed query.

The [WeilStream protocol](https://github.com/weilliptic-public/wadk/blob/28d8b34c5df7c6ea1fc0a5e9906972a53f3a5ac4/weilstream/core/src/lib.rs) binds the genesis hash to both the contract and the topic. A consistent chain still relies on the chosen Sentinel for a truthful head. The reader does not verify consensus independently and cannot detect an action that was never published.

## Inputs for a validation run

1. **Read-only compatibility check.** Confirm the Sentinel, pod and deployed Publisher address. Provide a dedicated, untrimmed synthetic topic containing at least one inline event, permission to query it and the expected head and count from a separate source. Confirm that the Publisher permits unsigned views. The standalone command checks linkage only and outputs the records locally. It needs no wallet. A Consumer address is unnecessary for these Publisher views.
2. **Match an existing VAI run.** Retain the provider export for the same session and a trusted anchor as described in the [reader guide](README.md). The topic must be `vai-` plus the session ID without `0x`. The producer must use the deployed Publisher in the genesis hash. The local simulator uses a dummy address. Publishing the local JSON unchanged cannot establish a live match.
3. **Exercise the full workflow.** Use a test organization with [WeilStream enabled on the pod](https://docs.weilliptic.ai/docs/org-onboarding/enable-weilstream/). [Register separate test identities](https://docs.weilliptic.ai/docs/org-onboarding/add-agents/) for the planner, worker and tool. Independently provision the witness. Grant the planner delegation and selectively grant the worker write access in the corresponding Writ Execution subgroups. Avoid broad root grants that would defeat the denial case. Permit the producers to publish to the same dedicated topic. Keep signers and any test-only funding local. Never put keys in chat, command arguments or committed files.

The Python workflow currently uses local identity, Writ and publisher adapters. Full validation requires connecting those producers to the deployment and confirming wallet addressing, service names, response format, access rules, topic retention and finality behavior. Keep VAI settlement on the local EVM. Compare the independent read at session close with the provider export for all seven scenarios. Recheck after finality, test access revocation, a read outage and a trimmed topic, and retain any failures as failures. A second endpoint or independently retained checkpoint is needed to evaluate whether the Sentinel reports a consistent history.
