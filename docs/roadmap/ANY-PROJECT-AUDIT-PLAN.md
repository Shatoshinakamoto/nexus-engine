# Audits for any project, and router ideas from LiteLLM (AUDIT-SEC-05.., ECO-REF-06..)

Requested by Pheonix on 2026-12-26 (sections A-1 and A-6). Rows AUDIT-SEC-01 to 04 and ECO-REF-01 to 05 are in the mono
repository's project plans. Covers nexus-engine and nexus-p2p-network.

## Goal

A person who owns a project, whatever it is, gets a real security audit: the right checks, run isolated, with the parts only a
person can judge written as questions. From a web page to a Linux kernel patch.

## What stays out, by the owner's decision of 2026-12-08

- No attack on systems the person does not own. A statement of authorization is needed for every audit, and the scope is one
  folder. Steps that run the project's code need a person's approval.
- No phishing, credential theft, command-and-control, evasion or threat-actor emulation. Decepticon has skills for these; they
  were read and left out.
- Findings are leads. A finding counts as proven only when a person records how it was shown, with a control.

## Upstream projects, licences read at the source on 2026-12-26

| Project | Licence | What we did |
|---|---|---|
| [Decepticon](https://github.com/BitterSecurity/Decepticon) | Apache-2.0 | studied. Taken as ideas: engagement scope first, a finding needs proof and a control, repair and check again. No code copied. |
| [ARTEX](https://github.com/BaaRai/ARTEX) | AGPL-3.0 | not opened for copying. Stays a separate program in nexus-engine and stays out of the peer network. |
| [LiteLLM](https://github.com/BerriAI/litellm) | MIT, `enterprise/` proprietary | studied without `enterprise/`. Own Rust code; its public price file can be read from the person's disk (7,917 models parsed from the file of 2026-12-26). |
| Scanners in the catalogue | see [the list](../files/audit-playbooks-catalog.md) | started as separate programs; nothing bundled |

## Rows: audits

| Id | Task | Where | Status | Done when |
|---|---|---|---|---|
| AUDIT-SEC-05 | Catalogue of kinds of project: 51 kinds, 30 checks, 63 line rules, review questions | nexus-engine, nexus-p2p-network | done 2026-12-26 | both repositories hold the same bytes, pinned by SHA-256 |
| AUDIT-SEC-06 | `nexus-audit`: plan, approve, run, compare, verify, brief; SARIF 2.1.0; chained record | nexus-engine | done 2026-12-26 | a run cannot start a step that runs code without a typed approval bound to the plan |
| AUDIT-SEC-07 | Linux kernel patch laboratory: apply, checkpatch, warnings, build with KASAN and friends, boot in QEMU with the person's test, and a control run without the patches | nexus-engine | done 2026-12-26 | a patch with a heap overflow is reported by KASAN and the repaired patch is not |
| AUDIT-SEC-08 | The Decepticon route runs its scanners isolated and stops reporting steps that did nothing | nexus-engine | done 2026-12-26 | tests `steps_that_would_do_nothing_are_not_reported_as_performed`, `active_probes_reach_only_this_computer` |
| AUDIT-SEC-09 | Desktop: full project audit in Develop > Quality, program shipped with the app | nexus-engine | done 2026-12-26 | the plan offers it, its findings show in the list |
| AUDIT-SEC-10 | One recogniser and planner for the network's programs | nexus-p2p-network | done 2026-12-26 | gateway and lab use package `auditplan` |
| AUDIT-SEC-11 | `POST /v1/audits/plan` | nexus-p2p-network | done 2026-12-26 | no step that runs code is ever placed in the network |
| AUDIT-SEC-12 | Offline lab: first result for every kind of project, and the open questions in the report | nexus-p2p-network | done 2026-12-26 | contracts, drivers and infrastructure files give findings |
| AUDIT-SEC-13 | Desktop audit page: choose a folder, see the kinds found with the files that show them, tick checks, approve each code-running step in the native dialog, watch progress | nexus-engine | open | a person audits a kernel patch without a terminal |
| AUDIT-SEC-14 | Finding page: code beside the finding, buttons for "proven", "not a problem", "make a repair task", and a before-and-after comparison | nexus-engine | open | a finding goes from lead to repaired inside the app |
| AUDIT-SEC-15 | Review questions answered by a model the person picks, each answer with file and line, marked as unproven | nexus-engine | open | no answer without a place in the code that exists |
| AUDIT-SEC-16 | Kernel laboratory for arm64 and riscv64, KUnit and kselftest suites, KVM where the computer has it | nexus-engine | open | the same bad and good patch give the same answers on arm64 |
| AUDIT-SEC-17 | Fuzz runs with a time limit: cargo-fuzz, libFuzzer, Go fuzzing, Jazzer, and syzkaller inside the laboratory | nexus-engine | open | a planted parser fault is found and its input kept |
| AUDIT-SEC-18 | Pinned scanner images built from our own files, so that nothing has to be installed | nexus-engine, nexus-p2p-network | open | every catalogue tool runs with the network off from a digest |
| AUDIT-SEC-19 | Whole system images and packages: unpack read-only in a virtual machine, list set-uid files, services, keys and known-vulnerable packages | nexus-engine | open | a small image with three planted faults shows all three |
| AUDIT-SEC-20 | Running web app: start the person's own app inside an isolated network and probe it there | nexus-engine | open | nothing outside the isolated network is reachable in the test |
| AUDIT-SEC-21 | IDE: findings in the editor's margin, with "check again" on save | nexus-p2p-ide | open | a repaired line loses its mark after a new check |
| AUDIT-SEC-22 | Web app of the network: audit plan of a project as a checklist, with a button that fills in the lab request | nexus-p2p-network | open | a person starts a lab from the plan |

## Rows: router (ideas from LiteLLM)

| Id | Task | Where | Status | Done when |
|---|---|---|---|---|
| ECO-REF-06 | Prices per model, from the person or from LiteLLM's price file on disk | nexus-engine | done 2026-12-26 | cost per app, model and day is shown |
| ECO-REF-07 | Spending limits per day or month for everything, a provider or an app | nexus-engine | done 2026-12-26 | a paid call over the limit is refused, a free local model goes on |
| ECO-REF-08 | A key per app with its own models and speed | nexus-engine | done 2026-12-26 | only the SHA-256 is stored |
| ECO-REF-09 | A model rests after failures in a row; new orders: lowest cost, least busy, quickest to answer | nexus-engine | done 2026-12-26 | tests `eco_ref_spending` |
| ECO-REF-10 | Members whose window is too small for the prompt go last | nexus-engine | done 2026-12-26 | same |
| ECO-REF-11 | Desktop: spending, limits, prices and app keys in the 9router tab | nexus-engine | done 2026-12-26 | the save question names every limit and app |
| ECO-REF-12 | The same limits and prices in the network's gateway, joined with its credits | nexus-p2p-network | open | one key cannot spend more than its limit over two gateways |
| ECO-REF-13 | A small share of requests goes to a second model for comparison, without changing the answer | nexus-engine | open | the comparison is off by default and its cost counts against the limits |
| ECO-REF-14 | Spending chart per week and a warning at 80 percent of a limit | nexus-engine | open | the warning appears once per limit and period |
| ECO-REF-15 | Requests with embeddings, pictures and audio counted by their own units | nexus-engine | open | the price file's units are used |

## Order of the next steps

1. AUDIT-SEC-13 and 14, because approvals still need a terminal.
2. AUDIT-SEC-18, because most scanners have to be installed by hand today.
3. AUDIT-SEC-17 and 16, then 19 and 20.
4. AUDIT-SEC-21 and 22, ECO-REF-12 and 14.
