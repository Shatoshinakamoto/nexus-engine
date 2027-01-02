# Security audit: patch-bad

1 errors, 0 warnings and 0 notes. They are leads: each one stays unverified until somebody checks it.

- Why this audit is allowed: test project written for this test
- Plan: `9f7f1e88d733b5ceb6b55d843d4f6a3ce026aa394b61e3dca0034efaec62aa9d`
- Record: `35bf61f468de815778496281529ec7cea5acda474920f9205108dadebd2281d9`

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
| Compiler and sparse warnings | done | process | 0 | 19.3 | 1 of 1 changed files compiled |
| Kernel build | done | process | 0 | 306.9 | built in 306 s |
| Boot in a virtual machine | done | vm | 1 | 33.0 | ran 8 s with an emulated processor; control run without the patches: 0 of 1 reports are older than the patches |

## Findings

- **error** whole project (kernel-boot, kasan-out-of-bounds, CWE-119): BUG: KASAN: slab-out-of-bounds in write\_null+0x8a/0x9f (line 151 of kernel/logs/boot.txt) `6b99b29166d80d67f4fe2c93748bf140`

## Questions for the reviewer

**Linux kernel patch or patch series**

- [ ] Does the change remove or move a permission, bounds or lock check?
- [ ] What happens on each new error path: are locks, references and memory released?
- [ ] Does the change alter what user space sees?

Note: docker is installed but does not answer
