# 2026-12-22_134540Z_share_8b4645a — Hub PC fixes 1 and 2 on a real runtime: key folder and Windows line endings (CSH-PC-3b)

- **Date (UTC) / duration:** 2026-12-22T13:45:40Z / 3.8 s
- **Requested by / task or thread:** Thread: Plan decentralized community sharing hub
- **Commit / branch / PR:** 8b4645aa3872388ff28a42c1a15f806e21c3de1c / main
- **Area / components under test:** share (e2e test)
- **Machine:** cloud container

## What was tested and why

The two faults that the PC check of the community hub found, on the real runtime and the real nexus-share tool. (1) Which publisher key signs: the usual folder when nothing is set (existing users keep their key), the named folder and nothing else when NEXUS_SHARE_KEY_DIR is set (what NEXUS Desktop now passes for a --nexus-data-dir copy), the usual folder again when the variable is empty. (2) Skills with Windows line endings, with and without a byte order mark: reviewed, signed, verified and installed with their bytes unchanged; skills with a broken header are still refused.

## How it was run

artifacts/keys-gate.sh builds nexus-runtime and nexus-share from the commit, then runs scripts/real/csh_keys_check.sh: a private home folder, a loopback runtime on port 18438 started three times, and the nexus-share tool. No GPU, no network beyond loopback, nothing outside the temporary folder.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Every line that starts with ok is one check; the last line of the check script is PASS.

passed 34, failed 0, skipped 0 (packages); exit code 0; duration 3.8 s.

## Failures and analysis

None. For comparison, the same script with a nexus-share built before the fix (commit a9c3d75e) stops at the install step with bad_skill: an older build also refuses such a package when it installs one.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/real/csh_keys_check.sh target/debug/nexus-runtime target/debug/nexus-share (Linux, Python 3, about 20 seconds after the build).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/keys-gate.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_134540Z_share_8b4645a`
