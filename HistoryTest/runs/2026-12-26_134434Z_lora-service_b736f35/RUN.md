# 2026-12-26_134434Z_lora-service_b736f35 — LTS-3/LTS-4 gate: a LoRA job from request to accepted adapter with a real model

- **Date (UTC) / duration:** 2026-12-26T13:44:34Z / 868.2 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** b736f35a44df5ff0ea80fd525128732be0705891 / not recorded
- **Area / components under test:** lora-service (e2e test)
- **Machine:** cloud container

## What was tested and why

One requester and two provider machines with the built programs: switch, claim, choice, sealed data, a kill during the training, training, the requester's own check on unseen rows, refusals, choice by accepted work, records on a third machine.

## How it was run

Qwen2.5-0.5B-Instruct Q4_K_M (SHA-256 74a4da8c...d7a9db); rows from scripts/real/dst_rows_gsm8k.py --heldout 1100 --train 3000: the first 160 training rows (24 of them held out for the provider), the first 24 held-out rows for the requester, all 24 answered; 40 steps, learning rate 0.0002, rank 8.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 868.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b736f35a44df` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/gate_out/bafkreiacqoaeqbxnmcyizjvvnyjry6wojgm2epptzjke5w3jk6dvyhw4rq.json`: other evidence
- `artifacts/gate_out/bafkreibz7wrwh45esfo32nwyhik7oldwnapfif7fkxnye6i5vhlrw2mbcu.json`: other evidence
- `artifacts/gate_out/bafkreicjqzgkpzixmvpcwycknbovp5dvph2end6ab2npouhwn2sne4nv5i.json`: other evidence
- `artifacts/gate_out/bafkreid4jxcvb4wioiy4ngoj7hs2sotaiwtzrlmhbc6qrouop4bm5tkmkq.json`: other evidence
- `artifacts/gate_out/bafkreie2bmpis2dp3nzuzugew4peqgatboawldht4stz3wxxag2zyqun2y.json`: other evidence
- `artifacts/gate_out/bafkreiebkrccez4bzgcr624qagnb2upjcf4cgge3z7gs5rwzyxep4r5lb4.json`: other evidence
- `artifacts/gate_out/bafkreiffosphth45ockdmx7pqh2k4cyydmrlozawtazsacug2outxyu2ye.json`: other evidence
- `artifacts/gate_out/bafkreih7stltit6lg4dztyadejyhmveand3f3un27q7vnf2bv5tthcwfou.json`: other evidence
- `artifacts/gate_out/verdict.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_134434Z_lora-service_b736f35`
