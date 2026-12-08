# 2026-12-08_101356Z_unx-run09-lora-reference_2d35387 — RUN-09 LoRA reference re-run on patched diffusers 0.38.0

- **Date (UTC) / duration:** 2026-12-08T10:13:56Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** 2d35387349d4382539f87506cf460b3fca4b085d / not recorded
- **Area / components under test:** unx-run09-lora-reference (eval test)
- **Machine:** cloud container

## What was tested and why

diffusers 0.35.2 (the reference venv) has two HIGH advisories (GHSA-7wx4-6vff-v64p / CVE-2026-45804, GHSA-98h9-4798-4q5v / CVE-2026-44513, trust_remote_code bypass; fixed in 0.38.0). The venv was upgraded; this re-runs the LoRA comparison against the live-test LoRA picture to confirm the reference result is unchanged.

## How it was run

sd_reference_compare.py with --lora test-peft=0.5 against the picture from run 095052Z (live route), 256 px, 20 DDIM steps, seed 5.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

max_abs 1/255, SSIM 0.99996, PSNR 70.0 dB - identical numbers to 0.35.2.

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

pip install diffusers==0.38.0 in the reference venv; rerun the command in command.txt of run 092835Z with --nexus-png <live lora.png>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/log_clean.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/cmp.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_101356Z_unx-run09-lora-reference_2d35387`
