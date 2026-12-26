# Runtime safeguards: what each switch does

**Code:** [`crates/nexus-runtime/src/fourth_mode_safeguards.rs`](../../crates/nexus-runtime/src/fourth_mode_safeguards.rs)
(the table of switches, the profiles and the answers),
[`crates/nexus-runtime/src/remote_records.rs`](../../crates/nexus-runtime/src/remote_records.rs) (Strict Offline Mode) and
[`crates/nexus-runtime/src/server.rs`](../../crates/nexus-runtime/src/server.rs) (the routes under `/v1/nexus/safeguards`).
**In the desktop app:** Runtime › Safeguards.

---

## 1. Overview

The runtime keeps a list of 24 safeguards. Each one has a title, a short summary, a description, an example for "on"
and "off", a risk level and a field `enforcement`. That field says what the runtime itself does with the switch:

| `enforcement` | How many | What it means | In the desktop app |
|---|---|---|---|
| `enforced` | 12 | The runtime reads this switch and acts on it. | No badge |
| `recorded_only` | 11 | The runtime stores the rule and answers questions about it. It blocks, scrubs and filters nothing by itself. | Badge **Recorded only** |
| `built_in` | 1 | Part of the program. There is no switch. | Badge **Always on** |

A recorded rule is useful for a program that asks the runtime before it acts: it calls
`POST /v1/nexus/safeguards/evaluate`, gets an answer and a receipt, and must follow the answer itself. No chat, tool or
network path of the runtime asks this question. **Do not rely on a recorded rule as a protection.**

Until 2026-12-26 the texts of the recorded rules, and of the strict offline switch, described effects that no code
carried out. The texts now say what happens. Choices that were saved before are kept.

---

## 2. The switches

### 2.1 Switches the runtime acts on

| ID | Risk | Default | What it does |
|---|---|---|---|
| `offline_airgap_lockdown` | moderate | off | **Strict Offline Mode.** Keeps the runtime's Offline Mode on, see section 3. |
| `storage_slowdown_cooldown` | low | on | Pauses sliced model reads when the drive slows down. |
| `storage_read_rate_cap` | low | off | Caps sliced model reads at 1 GiB/s, or at the rate a run asks for. |
| `storage_read_volume_budget` | low | on | Warns once a sliced run has read 2 TiB. |
| `storage_hdd_single_reader` | low | on | Uses one reader in file order on a spinning disk. |
| `storage_auto_throttle` | low | off | Throttles long reads and fuse writes to a share of the drive's top speed. |
| `storage_drive_health` | low | off | Reads the drive's temperature during long loads and pauses while it is too hot. |
| `storage_integrity_watch` | low | off | Hashes model files again before a sliced load when the last check is older than 7 days. |
| `storage_write_free_floor` | moderate | on | Stops a fuse before the output drive has less than 16 GiB free. |
| `storage_write_slowdown_pause` | low | on | Pauses fuse writes when the write speed falls. |
| `resource_guard` | low | off | Pauses long runs while free RAM or CPU is short. |
| `diagnostics_local_log` | low | off | Keeps a bounded local log of run facts, see [local-diagnostics.md](../features/local-diagnostics.md). |

The storage and resource switches are explained in [drive-safeguards.md](../features/drive-safeguards.md).

### 2.2 Recorded rules

| ID | Risk | Default | What the stored rule is about | What the runtime does not do because of it |
|---|---|---|---|---|
| `pentesting_offensive_security` | high | on | Exploit code and active attacks | Change chats, tools or connections |
| `destructive_fs_and_infra` | critical | on, asks for a yes | Deletions, SQL `DROP`, disk formatting, cluster removal | Stop a command |
| `credential_and_pii_egress` | critical | on | Keys, passwords and personal data | Turn scrubbing on or off; chat answers are not scrubbed |
| `network_ssrf_exfiltration` | critical | on; when off, `127.0.0.1/8` and `::1/128` are allowed | Hosts allowed for outbound calls | Open or refuse a connection |
| `supply_chain_and_trojan_unicode` | high | on | Hidden Unicode controls (CVE-2021-42574), unknown packages | Filter an answer or stop an install |
| `privilege_escalation_and_kernel` | critical | on, asks for a yes | `sudo`, SUID, kernel modules, system services | Stop a command |
| `self_growth_weight_quarantine` | high | on | Learned data needs a passed check first | Change the check: the learned dataset always refuses rows that are not marked as verified |
| `epistemic_high_stakes_abstention` | moderate | on | Medical, legal and financial answers need sources | Change what a model answers |
| `hardware_thermal_and_oom_guard` | moderate | on | Heat and memory limits | Slow or pause anything; use `resource_guard` and `storage_drive_health` |
| `ip_license_and_provenance` | low | on | License and origin notes | Add or check a license text |
| `runaway_loop_and_budget_breaker` | moderate | on | Repeated failing steps | End a tool loop or cap tokens |

Some of these topics have real protections elsewhere in NEXUS, for example the checks of the tool gateway and the
confirmation dialogs of the desktop app. Those work without these switches and are not changed by them.

### 2.3 Built in

`core_runtime_memory_and_sandbox_integrity` (critical) names protections that are part of the program: database queries
use bound values (CWE-89), file routes refuse paths outside their folder (CWE-22), and the desktop app shows its pages
under a content security policy (CWE-79). The entry cannot be switched off, and `evaluate` always answers
`blocked_locked_core` for it.

---

## 3. Strict Offline Mode

Offline Mode (`/v1/nexus/offline`) is on every time the runtime starts, and one request switches it off. Strict Offline
Mode takes that away:

- **At once:** switching it on puts Offline Mode on. Every place in the runtime that asks about Offline Mode also counts
  the strict switch.
- **It stays:** while it is on, `POST /v1/nexus/offline` with `{"offline_mode": false}` answers `409` with the sentence
  "Strict Offline Mode is on, so Offline Mode stays on. Switch Strict Offline Mode off under Safeguards first." The
  refusal is written to the security event log.
- **After a restart:** the switch is saved in the runtime's state file and counts again from the first request. If that
  file cannot be written, the switch works until the runtime stops. Offline Mode itself is on after every start.
- **Switching it off** leaves Offline Mode on. Going online is a choice of its own.

While Offline Mode is on, the runtime makes no online model lookups, reads no records that a provider offers online, and
transfers nothing for the community hub, IPFS, lesson and skill sharing or site learning. The desktop app then asks for a
one-time exception before a model download or a browser agent run on public sites, and contacts no outside agents (A2A).

**It is not an air gap.** It does not stop:

- peers that you connect for shared training or a swarm;
- catalog search, update checks and connections of the desktop app, which have their own switches, and a download that
  you allow in its question;
- the gateway, which has its own offline switch;
- other programs on the computer.

For a real air gap, disconnect the computer from the network.

---

## 4. Profiles

A profile sets every switch in one step (`POST /v1/nexus/safeguards/profile`). Settings you made before are replaced.

| ID | Name | What it does |
|---|---|---|
| `standard_safe` | Standard (Default) | The defaults from section 2. |
| `authorized_pentest_lab` | Authorized Pentest / CTF / AppSec Lab | The defaults, with the recorded pentesting rule off for `127.0.0.1/8`, `::1/128` and `./lab`. Only the answers of `evaluate` change. |
| `strict_airgap` | Strict Offline (Everything On) | Every switch on, so Strict Offline Mode too. Rules of moderate risk and above answer `requires_confirmation`. The drive and RAM safeguards may slow or pause long runs. |
| `autonomous_research_sandbox` | Autonomous Research Sandbox | The defaults, with the recorded rules for high-stakes answers and for licenses off. Only the answers of `evaluate` change. |

---

## 5. API

The three `POST` routes are management routes: when `NEXUS_MANAGEMENT_TOKEN` is set they need that token.

| Method and path | What it does |
|---|---|
| `GET /v1/nexus/safeguards` | The active profile, all safeguards, short summaries, the profiles and the recent log. `?category=...` filters, `?compact=true` leaves the long entries out. |
| `POST /v1/nexus/safeguards/toggle` | Changes one switch: `id`, `enabled`, and optionally `require_confirmation`, `scope_allowlist` (at most 32 entries), `operator_note`. A built-in entry cannot be changed (`400`). |
| `POST /v1/nexus/safeguards/profile` | Applies one of the four profiles (`profile_id`). |
| `POST /v1/nexus/safeguards/evaluate` | Asks what the stored rule says about an action: `safeguard_id`, `action_summary`, and optionally `target_scope` and `confirmed`. |

`evaluate` decides from the stored switch, the confirmation setting, the scope list and the risk level. It does not read
or judge the words of the action. It answers `allowed`, `allowed_with_audit`, `requires_confirmation`, `blocked` or
`blocked_locked_core`. The answer carries `enforcement`, and for a recorded rule the explanation ends with "Recorded only:
the program that asked must follow this answer, the runtime does not enforce it."

```bash
# What does the stored rule say about this action?
curl -s http://127.0.0.1:11436/v1/nexus/safeguards/evaluate \
  -H 'content-type: application/json' \
  -d '{"safeguard_id": "destructive_fs_and_infra", "action_summary": "Delete the old build folder"}'

# Keep the runtime offline, also after a restart.
curl -s http://127.0.0.1:11436/v1/nexus/safeguards/toggle \
  -H 'content-type: application/json' \
  -d '{"id": "offline_airgap_lockdown", "enabled": true}'
```

**Storage.** The switches are saved with the runtime's state file (`NEXUS_RUNTIME_STATE_PATH`, or
`.nexus-fourth-mode-state.json` in the models folder). On every load the program takes the titles, texts, risk levels and
`enforcement` from its own code and keeps your choices: on or off, confirmation, scope list and note.

---

## 6. How it is secure

| Threat | Control |
|---|---|
| A person trusts a switch that does nothing | Every entry says what the runtime does with it. A test fails when the first words of a text and the `enforcement` field disagree (CWE-1059, NIST SA-5). |
| A program goes online although the owner chose offline | The strict switch counts at every check of Offline Mode, and the request to go online is refused (CWE-693, NIST SC-7). |
| A changed state file weakens a built-in entry or claims an effect | Built-in entries, texts and `enforcement` come from the program on every load (CWE-345, NIST SI-7). |
| A scope entry matches more than it should | Networks are compared as addresses and folders by whole path parts; `..` never matches (CWE-20, CWE-183). |
| Someone edits the log | Each record has an HMAC receipt that includes the record before it (NIST AU-10). The log holds the last 256 records. The key is in a file next to the state file, so the owner of the computer can still forge records. |

## 7. Limitations

- Recorded rules protect only when the program that asks follows the answer.
- Strict Offline Mode covers the runtime, not the computer (section 3).
- Anyone who can call the management routes can change the switches. Set `NEXUS_MANAGEMENT_TOKEN` on a runtime that you
  start by hand on a shared computer.

## 8. Tests

- `cargo test -p nexus-runtime --lib fourth_mode_safeguards`: the table, the profiles, the scope rules, old state files.
- `cargo test -p nexus-runtime --test strict_offline_switch`: Strict Offline Mode over HTTP, with a restart.
- `claude-ui/tests/safeguard-switches.test.ts`: what the desktop page says about each kind of switch.
