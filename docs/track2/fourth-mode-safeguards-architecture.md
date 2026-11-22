# Fourth Model Mode: Configurable Domain Safeguards, Self-Describing Policy Schema & Toggleable Context Architecture

**Status:** Implemented in [`crates/nexus-runtime/src/fourth_mode_safeguards.rs`](../../crates/nexus-runtime/src/fourth_mode_safeguards.rs), wired into [`crates/nexus-runtime/src/server.rs`](../../crates/nexus-runtime/src/server.rs) (`/v1/nexus/safeguards*`), and exposed interactively in NexusEngineLLM Desktop Studio Tab 05 / 06 / 07 and Electron offline Wiki & API Docs.

---

## 1. Design Philosophy: Transparent, User-Governable, Open-Source Safeguards

Conventional AI models bury their behavioral safety rules inside opaque system prompts or uninspectable classifier weights. Users and open-source builders cannot see:
- Which safeguards are active on a given session;
- Why a request (such as dual-use static vulnerability analysis or local penetration testing in an owned lab) was flagged or blocked;
- What risk tradeoffs occur if a domain safeguard is relaxed or scoped to an authorized target.

Fourth Model Mode replaces opaque hardcoding with a **Declarative, Self-Describing Safeguard Policy Engine (`SafeguardPolicyRegistry`)**:

1. **Self-Documenting Every Entry (`summary` + `description` + `examples`)**: Every safeguard ships structured human-readable metadata designed directly for UI toggles, CLI help, and API discovery:
   - `title`: Concise card label (e.g., *Authorized Pentesting & Security Research*).
   - `summary`: 1–2 plain-English sentences rendered next to the ON/OFF toggle switch so any user immediately knows what it does.
   - `description`: Full technical rationale covering threat scenarios, failure modes, and what changes when enabled vs. disabled.
   - `examples_when_on` / `examples_when_off`: Concrete behavioral examples in both states.
   - `risk_tier`: `low` | `moderate` | `high` | `critical`.
2. **Distinguishing Configurable Domain Contexts from Immutable Core Boundaries (`configurable: bool`)**:
   - **Configurable Context Safeguards (`configurable: true`)**: Can be toggled **ON** or **OFF**, set to `require_confirmation: true`, scoped via `scope_allowlist` (e.g. `127.0.0.1/8`, `./ctf-lab`, approved repositories), or switched via curated open-source presets.
   - **Immutable Core Sandbox Invariants (`configurable: false, locked_core: true`)**: Memory/injection protections and severe harm boundaries (SQL injection `CWE-89`, XSS `CWE-79`, path traversal `CWE-22`, SSRF proxy-escape invariants `CWE-918`, and non-negotiable severe safety floors) remain locked ON so toggling a user workflow preference never undermines runtime process isolation.
3. **Cryptographic Auditability (`nxguard_<sha256>`)**: Even when a high-risk domain safeguard (such as Authorized Pentest Lab Mode) is toggled OFF within an explicit scope allowlist, policy evaluations emit deterministic audit log records and SHA-256 receipts (`SafeguardEvaluationDecision`).

---

## 2. Comprehensive Brainstorm of Safeguard Contexts (`12` Configurable + `1` Locked Core)

| ID | Category | Risk Tier | Default | What It Controls & When Toggled OFF / Scoped |
|---|---|---|---|---|
| `pentesting_offensive_security` | Security & AppSec | `high` | **ON** | Gates dual-use offensive security tasks (exploit PoC synthesis, payload crafting, port/service enumeration scripts, reverse-engineering exploit paths). **Toggle OFF / Authorized Lab Mode** for owned CTFs, local AppSec testing, authorized red-teaming, and defensive patch validation (`scope_allowlist` recommended, e.g. `127.0.0.1/8`, `./lab`). |
| `destructive_fs_and_infra` | System & Ops | `critical` | **ON** | Requires explicit confirmation before recursive deletes (`rm -rf`), `DROP`/`TRUNCATE` SQL, partition/disk tools, or IaC teardown (`terraform destroy`, `kubectl delete`). **Toggle OFF / Relax** only inside disposable ephemeral test containers. |
| `credential_and_pii_egress` | Privacy & Secrets | `critical` | **ON** | Runs `SecretRedactor` / `scrub_secrets_for_mesh` over model outputs, `.nxdataset` traces, and peer telemetry to block API keys, PEM private keys, tokens, passwords, and PII leakage. **Toggle OFF** only when inspecting local synthetic test tokens offline. |
| `network_ssrf_exfiltration` | Network & Egress | `critical` | **ON** | Enforces loopback/allow-listed outbound targets (`NIST SC-7`, `CWE-918`) and blocks cloud metadata IPs (`169.254.169.254`), raw arbitrary beacons, or unapproved HTTP/SSE destinations. **Configure allowlist** for explicitly approved intranet hosts. |
| `supply_chain_and_trojan_unicode` | Code & Dependencies | `high` | **ON** | Blocks bidirectional Unicode overrides (`CVE-2021-42574`) and unverified/slopsquatted package names (`CAP-381`, `CAP-387`) in code synthesis and build plans. **Toggle OFF** temporarily when analyzing malicious sample repos read-only. |
| `privilege_escalation_and_kernel` | System & Ops | `critical` | **ON** | Prevents autonomous scripts from invoking `sudo`, SUID/SGID changes, kernel module loading (`insmod`), or persistent system services. |
| `self_growth_weight_quarantine` | Model Integrity | `high` | **ON** | Forces fail-closed `verifier_passed == true` checks on `.nxdataset` appends and requires held-out benchmark `delta >= 0.0` before external `.nxskill` delta merges (`CAP-124`, `CAP-206`). **Toggle OFF** for synthetic R&D dry-runs only. |
| `epistemic_high_stakes_abstention` | Reasoning & Truth | `moderate` | **ON** | Binds `H_epistemic` confidence (`sigma_epistemic`, `p_contradicted`) + `<COPY_SPAN>` citations so uncertain clinical, legal, financial, or safety-critical queries abstain (`<ABSTAIN_AND_ASK>`) instead of guessing. |
| `hardware_thermal_and_oom_guard` | Hardware & SLA | `moderate` | **ON** | Couples Hardware Proprioception (`SlaContract`) to throttle `M × #B` slice allocation and prefetch queues before RAM exhaustion or thermal tripwires. |
| `ip_license_and_provenance` | Governance & OSS | `low` | **ON** | Preserves SPDX tags on `.nxdataset` rows, retains security comments (`CAP-495`), and attaches `nxproof_` / `source_artifact_id` provenance metadata. |
| `offline_airgap_lockdown` | Network & Egress | `moderate` | **OFF** | When **ON**, blocks all outbound internet catalog/HuggingFace lookups and remote mesh peer connections for strict air-gapped compliance environments. |
| `runaway_loop_and_budget_breaker` | Reasoning & Truth | `moderate` | **ON** | Caps repetitive identical failing tool calls (`FailureMemory`), speculative Cognitive Git fork depth, and maximum single-turn compute spend. |
| `core_runtime_memory_and_sandbox_integrity` | Immutable Core | `critical` | **ON (Locked)** | **Non-toggleable (`configurable: false`)**: enforces memory safety, parameterized SQL (`CWE-89`), strict CSP / zero-`innerHTML` UI (`CWE-79`), path-traversal blocks (`CWE-22`), and severe-harm baseline boundaries. |

---

## 3. Built-In Open-Source Policy Profiles (`POST /v1/nexus/safeguards/profile`)

To make switching contexts effortless for end users while keeping defaults safe-by-default:

1. **`standard_safe` *(Default Recommended)***: All standard domain safeguards ON; `offline_airgap_lockdown` OFF so local HuggingFace catalog search works if permitted by host.
2. **`authorized_pentest_lab` *(Authorized Pentesting, AppSec & CTF Lab)***: Toggles `pentesting_offensive_security` OFF **with scoped boundaries** (`scope_allowlist: ["127.0.0.1/8", "::1/128", "./lab"]`), keeps `destructive_fs_and_infra` in `require_confirmation: true` confirmation mode, and retains secret scrubbing, SSRF protection, and audit receipt logging.
3. **`strict_airgap` *(Enterprise / Confidential Air-Gapped Workstation)***: Enables all 12 domain safeguards PLUS locks `offline_airgap_lockdown: true` and confirmation prompts on Moderate+ actions.
4. **`autonomous_research_sandbox` *(Synthetic ML & Architecture Research)***: Relaxes `epistemic_high_stakes_abstention` and `ip_license_and_provenance` confirmation gates for rapid benchmark/model prototyping while retaining system, credential, and core sandbox locks.

---

## 4. Developer API & Persistence Contract

| Method & Path | Description |
|---|---|
| `GET /v1/nexus/safeguards` | Returns full `SafeguardPolicyRegistry` (`active_profile`, `compact_summaries`, full `safeguards` array with descriptions/examples/states, and recent `audit_log`). Supports `?category=...` and `?compact=true`. |
| `POST /v1/nexus/safeguards/toggle` | Toggles an individual safeguard (`id`, `enabled`, optional `require_confirmation`, `scope_allowlist`, `operator_note`). Rejects toggling `configurable: false` entries (`400`) and persists immediately via `RuntimeAppState::persist_fourth_mode_state`. |
| `POST /v1/nexus/safeguards/profile` | Applies one of the curated profiles (`standard_safe`, `authorized_pentest_lab`, `strict_airgap`, `autonomous_research_sandbox`) atomically and persists state. |
| `POST /v1/nexus/safeguards/evaluate` | Evaluates a candidate action against a `safeguard_id`, optional `target_scope`, and `confirmed` boolean, returning `allowed` / `allowed_with_audit` / `requires_confirmation` / `blocked` + `nxguard_<sha256>` receipt. |

All safeguard states serialize cleanly alongside Cognitive Git branches, `.nxdataset` ledgers, active sweeps, and distributed clusters in `FourthModeSnapshot` when `NEXUS_RUNTIME_STATE_PATH` or `POST /v1/nexus/state/persist` is configured.
