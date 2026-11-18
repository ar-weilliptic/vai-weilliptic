# Third-party material

- Hermes Agent (Nous Research) and OpenClaw: the patches in `integrations/*/patches/` are derived from these projects and are distributed under their licenses. The upstream commits are recorded in `integrations/*/upstream.json`.
- tau2-bench (Sierra) and env0 (BenchFlow): `eval/harness_updates/tau3/tau2-confirmation-step.patch` and `eval/harness_updates/clawsbench/records.patch` are derived from these projects and are distributed under their licenses. The recorded runs in `eval/data/` contain task content from AgentDojo, tau2-bench and ClawsBench under the licenses of those benchmarks.
- The contract tests use forge-std. The Python dependencies are listed in `packages/*/pyproject.toml`.
