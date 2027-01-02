# Security audit: patch-good

0 errors, 0 warnings and 0 notes. They are leads: each one stays unverified until somebody checks it.

- Why this audit is allowed: test project written for this test
- Plan: `15e3970de2fda73f8ba5bf637f7fdbbb63be2c5e4f11b5716ec3446c9890c62b`
- Record: `5e701e763faf268bc1bde8b213d233a5b2be38b75b54ee5176c3825dac4f5bba`

## What the project contains

- **Linux kernel patch or patch series**: 1 files, for example 0001-char-mem-keep-a-note.patch

## What was not checked

No finding from these steps does not mean there is nothing to find.

- Secret scan (Gitleaks) (skipped): gitleaks is not installed, and no image was given for it
- Static analysis (Semgrep) (skipped): needs a folder of rules (--rules): runs have no network
- Dependency advisories (OSV-Scanner) (skipped): needs a downloaded advisory database (--advisory-db): runs have no network

## Steps

| Step | Result | Isolation | Findings | Seconds | Notes |
|---|---|---|---|---|---|
| Risky-API rules | done | built-in | 0 | 0.1 | 1 files read |
| Pipeline checks | done | built-in | 0 | 0.0 | 0 files read |
| Container checks | done | built-in | 0 | 0.0 | 0 files read |
| Binary hardening | done | built-in | 0 | 0.0 | 0 files read |
| Kernel configuration | done | built-in | 0 | 0.0 | 0 files read |
| Patch review | done | built-in | 0 | 0.0 | 1 files read |
| Secret scan (Gitleaks) | skipped | built-in | 0 | 0.0 |  |
| Static analysis (Semgrep) | skipped | built-in | 0 | 0.0 |  |
| Dependency advisories (OSV-Scanner) | skipped | built-in | 0 | 0.0 |  |
| Apply the patches | done | process | 0 | 3.9 | 1 patches, 1 files changed |
| checkpatch | done | process | 0 | 0.4 |  |
| Compiler and sparse warnings | done | process | 0 | 18.7 | 1 of 1 changed files compiled |
| Kernel build | done | process | 0 | 316.2 | built in 316 s |
| Boot in a virtual machine | done | vm | 0 | 9.5 | ran 9 s with an emulated processor |

## Findings

None.

## Questions for the reviewer

**Linux kernel patch or patch series**

- [ ] Does the change remove or move a permission, bounds or lock check?
- [ ] What happens on each new error path: are locks, references and memory released?
- [ ] Does the change alter what user space sees?

Note: docker is installed but does not answer
