# Audit any project (`nexus-audit`)

Experimental, 2026-12-26. Rows AUDIT-SEC-05 to 09 of the [plan](../roadmap/ANY-PROJECT-AUDIT-PLAN.md).

## 1. Overview

`nexus-audit` checks the security of a project you own or may audit. It finds out what the project is, runs the checks that
fit, each isolated and without a network, and writes a report. What no tool can judge becomes a list of questions.

| Group | Kinds of project | Strongest isolation asked for |
|---|---|---|
| language | C and C++; Rust; Go; Python; JavaScript and TypeScript; Java and Kotlin; .NET; PHP; Ruby; Shell scripts; Swift and Objective-C; Elixir and Erlang; Haskell and OCaml; Lua and Perl | process |
| web | Web front end; Web back end; HTTP, GraphQL and RPC interfaces; Browser extension | process |
| ai | AI agents and MCP servers; Machine learning and model files | process |
| application | Command-line program; Desktop application; Game | process |
| mobile | Android application; iOS application; Flutter and React Native | process |
| blockchain | Smart contract | container |
| data | Database schema and migrations | process |
| security | Cryptography | process |
| native | Compilers, parsers and file formats; WebAssembly; GPU and high-performance computing | process |
| infrastructure | Container image; Kubernetes and Helm; Terraform, Ansible and cloud templates; Build and release pipeline | process |
| system | Operating system and packages | process |
| network | Network service or protocol; Firewall, router and VPN configuration | process |
| kernel | Linux kernel source tree; Linux kernel patch or patch series; Kernel module or driver; eBPF program; Windows driver; Boot loader and UEFI; Hypervisor and emulator | vm |
| embedded | Embedded firmware source; Firmware image and binaries; FPGA and chip design; Industrial control; Robotics | container |

You can use it from a terminal ([command page](../commands/nexus-audit.md)), in NEXUS Desktop under Develop > Quality > "Full
project audit (NEXUS)", and through the Decepticon routes of `nexus-proxy`.

## 2. How it works

```mermaid
flowchart LR
  F[Project folder] --> P[Recognise the kinds of project]
  C[(Catalogue)] --> P
  P --> L[Plan with a digest]
  L --> B[Built-in checks]
  L --> S[Scanners: bubblewrap or a pinned container, no network]
  L --> A{Typed approval}
  A --> X[Steps that run the project's code]
  X --> V[Kernel laboratory: QEMU virtual machine]
  B & S & V --> R[Report, SARIF, chained record]
```

1. **Recognise.** File names and a few patterns in the text show the kinds of project. Links are never followed.
2. **Plan.** Every fitting check is listed, also those that cannot run, with the reason. The digest of the plan covers the file
   list, the checks and the limits.
3. **Run.** Built-in checks need nothing installed. Scanners run in bubblewrap, or in Podman or Docker from an image you pin by
   digest. Each gets a read-only copy of the view of your project and limits for time, memory and processors.
4. **Report.** `report.md`, `report.json`, `report.sarif`, and `record.jsonl`, in which every line holds the hash of the line
   before it.

### Linux kernel patches

The laboratory applies the patches in order, runs the tree's own `checkpatch.pl`, compiles the touched files with extra
warnings, builds a small kernel with KASAN, UBSAN and lock checking, and boots it in QEMU without a network. Your own test
program can run inside. When something is reported, the kernel is built and booted again without the patches. A report that also
appears there is marked "Also without the patches", so you see what your patch caused.

Shown on Linux 6.18.71 on 2026-12-26: a patch that writes past a heap object gave "BUG: KASAN: slab-out-of-bounds in write_null";
the repaired patch gave no error.

## 3. How it is secure

| Threat | Control |
|---|---|
| The project attacks the auditor (hostile build script, crafted file) | bubblewrap with all namespaces new and no network, or a container with no capabilities, a read-only root and no network; kernels run only in a virtual machine (CWE-250, CWE-693, NIST SC-39, SC-7) |
| Code of the project runs by surprise | such steps wait for `approve`: a real terminal, a typed code, one use, bound to the plan's digest and one step, valid for a limited time (CWE-862, CWE-367, NIST AC-3) |
| An agent or script approves by itself | approval refuses input that is not a terminal |
| Auditing a stranger's system | a statement is required and recorded; the scope is one folder; active probes reach only this computer (CWE-918, NIST CA-8) |
| A command taken from the project | commands come only from the compiled-in catalogue, as argument lists, never through a shell (CWE-78, NIST CM-7) |
| Reading outside the project | links are not followed; paths from tools are cut to the project (CWE-22, CWE-59) |
| Filling memory or disk | limits on files, bytes, lines, output, time and memory (CWE-400, CWE-770) |
| Secrets in the report | found keys are described, not quoted (CWE-532) |
| A changed record | each line is chained by SHA-256; `nexus-audit record` checks it (NIST AU-10). It shows accidents and careless edits; someone who can write the file can also write a new chain |

Standards used: OWASP ASVS V5 and V12, NIST SP 800-53 as above, SP 800-218 PW.7 and PW.8. This is not a certification.

## 4. How to use it

```bash
cargo build --release -p nexus-audit

# See what it recognises, then audit.
nexus-audit profile .
nexus-audit check . --own "This is my own project" --out ../audit

# A kernel patch. The steps that build and boot wait for you.
nexus-audit plan ~/linux --own "My patch for the net tree" --out ../audit-kernel --kernel --patch ~/patches
nexus-audit approve --out ../audit-kernel
nexus-audit run --out ../audit-kernel
```

In the app: Develop, attach the folder, Quality, Security, "Full project audit (NEXUS)", approve the command, run it. Findings
appear in the list. Steps that run your code still need `nexus-audit approve` in a terminal.

## 5. Dependencies

Rust crates, all already in the workspace: `regex`, `serde`, `serde_json`, `sha2`, `hex`. OSV status: see the
[security log](../SECURITY-LOG.md) of 2026-12-26. Optional programs: bubblewrap, Podman or Docker, the scanners of the
[catalogue](../files/audit-playbooks-catalog.md), and for kernels a compiler, `make`, `bc`, `flex`, `bison`, `cpio`, QEMU.

## 6. Limitations and known risks

- Findings are leads. No finding does not mean no weakness.
- Isolation needs Linux with bubblewrap, or Podman or Docker. Elsewhere the built-in checks run and the rest is listed as left out.
- bubblewrap shares the computer's kernel. Use a pinned container image or a virtual machine for code you do not trust.
- Rules for Semgrep and YARA and the advisory database must be supplied, because runs have no network.
- The kernel laboratory builds for x86-64 and uses software emulation, so a boot takes minutes. A tiny configuration does not
  contain every driver: add options with `--kconfig-line`.
- An approval in the app covers the command; approving a single step inside the audit needs a terminal (AUDIT-SEC-13).

## 7. Troubleshooting

| You see | Reason | What to do |
|---|---|---|
| "is not installed, and no image was given for it" | the scanner is missing | install it, or `--image TOOL=NAME@sha256:...` |
| "no working isolation" | no bubblewrap, or the system forbids user namespaces | install bubblewrap, or use Podman or Docker with a pinned image |
| "waits for your approval" | the step runs your project's code | `nexus-audit approve --out DIR STEP`, then `run` |
| "the approval belongs to another plan" | files changed after the plan | plan again |
| "no-memory-checker" | the configuration has no KASAN | use the default configuration, or add `CONFIG_KASAN=y` and what it needs |

## 8. Test evidence

[kernel laboratory](../../HistoryTest/runs/2026-12-26_141423Z_audit-kernel_d6c051d/RUN.md), [all tests of the three crates](../../HistoryTest/runs/2026-12-26_141423Z_proxy_d6c051d/RUN.md), [desktop](../../HistoryTest/runs/2026-12-26_141424Z_claude-ui_d6c051d/RUN.md), [end-to-end](../../HistoryTest/runs/2026-12-26_141424Z_e2e_d6c051d/RUN.md).
