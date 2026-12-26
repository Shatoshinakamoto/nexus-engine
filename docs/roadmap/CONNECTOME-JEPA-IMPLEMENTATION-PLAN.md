# Connectome and JEPA Model Integration Plan

**Owner:** NEXUS model/runtime with arena research support; NEXUS P2P owns remote worker execution.
**Status:** research survey and initial contracts committed 2026-12-23; model adapters and P2P inference are not implemented.
**Primary design:** [Connectome-Inspired Models and JEPA World Models in NEXUS](../research/connectome-and-jepa-world-models.md).

## Principles

- Build on existing NNSR, OGEC, NXM v2.1, .nxn/.nxu, DBRT, NXDB and network-training implementations. Do not create competing runtimes or formats.
- Local/offline inference is a first-class profile; remote discovery and federated training are optional.
- Reproduce small published baselines before designing a new architecture.
- Keep raw private data local by default. Treat all model predictions and updates as untrusted.
- No model output can grant permission or directly actuate a device.
- Mark work complete only with reproducible native runs, quality/performance comparisons, artifact digests and adversarial tests.

## Work items

| ID | Work | Status | Acceptance |
|---|---|---|---|
| CWM-01 | Survey ConnectomeGPT, FlyWire/Male CNS, BrainGFM, I-JEPA, V-JEPA 2/2.1, JEPA-WMs, RoboJEPA and Lensemble; record licenses/provenance gates. | [x] initial survey | Candidate source links and explicit limits documented; exact revisions/licenses still need pinning before import. |
| CWM-02 | Define world-model profile schema and example. | [~] | Schema and non-deployable fixture added. Run JSON Schema validation in CI; replace fixture placeholders only with verified metadata. |
| CWM-03 | Build offline JEPA encoder/predictor adapter. | [ ] | CPU smoke test, optional GPU test, no network/remote-code path, bounded inputs and measured latency/memory. |
| CWM-04 | Reproduce Generational Connectome GPT learned/random/no-connectome controls. | [ ] | Matched dataset/tokenizer/compute, held-out evaluation, parameter/latency/memory and quality results. |
| CWM-05 | Package specialist profiles and weights through NXM v2.1; reuse .nxn profile semantics where appropriate. | [ ] | Signed component manifest, loader compatibility, tamper/unknown-component/round-trip tests. |
| CWM-06 | NXDB observation/episode/graph lineage integration. | [ ] | Tenant-local records, retention, content digests, export consent and replay tests. |
| CWM-07 | P2P whole-request inference worker support. | [ ] | Capability advertisement, lease validation, worker-local resource/egress policy, Docker and multi-host tests. |
| CWM-08 | Federated adapter experiment using existing NT/.nxu pipeline. | [ ] | Signed experiment manifest, base digest, update bounds, poison/replay tests, privacy accounting and held-out promotion gate. |
| CWM-09 | Embodied simulation integration. | [ ] | JEPA prediction evaluated in fixed simulator; deterministic controller, bounded action space, watchdog and independent verification. |
| CWM-10 | Public model catalog and desktop model workshop integration. | [ ] | License visibility, source digest, local/remote residency, capability metadata and truthful unsupported states. |

## Current implementation evidence

- NEXUS Engine: profile schema at registry/schemas/world-model-profile-v1.schema.json and a clearly non-deployable fixture at registry/examples/world-model-profile-v1/jepa-video-profile.example.json.
- NEXUS Engine: Rust workflow-v1 typed contract validator at crates/nexus-proxy/src/workflow_contract.rs; validates identifiers, budgets, artifacts, metadata and dependency DAGs.
- NXDB: durable workflow ledger primitives at crates/nexus-store/src/workflow.rs provide atomic run/task creation, tenant-scoped compare-and-swap state transitions and append-only sequenced event replay. This is persistence infrastructure, not yet connected to HTTP dispatch or worker leases.
- P2P: Go workflow contract validator and duplicate-JSON-key rejection are implemented, but gateway dispatch and node execution wiring remain open.

## Next execution order

1. Validate the new world-model JSON Schema and fixture in repository CI; pin exact upstream model revisions and license records.
2. Run focused Rust tests for nexus-proxy workflow_contract and nexus-store workflow ledger; fix compile/test failures before adding routes.
3. Add durable task-attempt and lease operations with tenant/worker binding, expiry, stale-attempt rejection and atomic claim semantics.
4. Wire authenticated workflow creation, status and event replay routes; retain existing sequential /nexus/workflows/execute behavior until parity and authorization tests pass.
5. Connect Go gateway/node to the same contract and durable lifecycle.
6. Build frozen local JEPA adapter and connectome baseline reproducer before any federated model updates.
