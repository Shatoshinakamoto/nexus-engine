# Notes for 2026-12-22_112026Z_distil_13f62b8

## 2026-12-26 14:59 UTC

RUN.md says 'Not described'. What was tested: scripts/real/dst_distil_real.sh with two real models. From signed benchmark results (0.51 and 0.72) nexus-runtime distil-auto had to choose Qwen2.5-1.5B-Instruct Q4_K_M as teacher for Qwen2.5-0.5B-Instruct Q4_K_M, train 60 steps, decide on held-out rows and sign plan and result; then the records were audited, copied to a second ledger and changed on purpose. Result from logs/output.log: kept, held-out loss 0.8418 to 0.7159, 20 answers checked (12 right before, 11 after, no clear difference), 20.3 minutes, a changed record refused, PASS.
