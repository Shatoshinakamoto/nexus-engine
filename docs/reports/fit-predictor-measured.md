<!-- page: ../reports/fit-predictor-measured.md -->
# Speed predictor: predicted against measured

This page is made by a program from [the sheet](../sheets/fit-predictor.nxs) and
[its template](../sheets/fit-predictor.md.in). Change those, then run
`nexus-sheet render docs/sheets/fit-predictor.md.in --out docs/reports/fit-predictor-measured.md`; a test fails when
the page and the sheet differ. How the predictor works: [fit-predictor.md](../features/fit-predictor.md).

A model that runs on the processor has to read its active weights from memory once for every token. So its speed can't
pass the memory bandwidth divided by those bytes (the roofline), and a computer reaches a fairly steady share of it.

- Memory bandwidth of the computer that was measured: **35.73 GB/s**
- Share of the roofline it reaches, over 9 models: **17.6 ± 2%**
- Stated uncertainty: the measured speed lies within **3 times** the prediction, either way
- Predictions inside that range: **9 of 9**

| Model                        | Active           | Run1        | Run2        | Roofline     | Measured     | Efficiency | Predicted   | Within |
| ---------------------------- | ---------------- | ----------- | ----------- | ------------ | ------------ | ---------- | ----------- | ------ |
| granite-4.0-h-1b-Q8_0        | 1555351392 B/tok | 4.61 tok/s  | 4.48 tok/s  | 22.97 tok/s  | 4.545 tok/s  | 19.8%      | 3.99 tok/s  | true   |
| granite-4.0-h-tiny-Q4_K_M    | 1571080032 B/tok | 3.7 tok/s   | 3.87 tok/s  | 22.74 tok/s  | 3.785 tok/s  | 16.6%      | 4.04 tok/s  | true   |
| Phi-4-mini-instruct-Q4_K_M   | 4076363328 B/tok | 2.24 tok/s  | 2.3 tok/s   | 8.77 tok/s   | 2.27 tok/s   | 25.9%      | 1.46 tok/s  | true   |
| qwen2.5-0.5b-instruct-q4_k_m | 525120952 B/tok  | 14.01 tok/s | 15.09 tok/s | 68.04 tok/s  | 14.55 tok/s  | 21.4%      | 11.69 tok/s | true   |
| qwen2.5-0.5b-instruct-q8_0   | 525120952 B/tok  | 14.9 tok/s  | 14.07 tok/s | 68.04 tok/s  | 14.485 tok/s | 21.3%      | 11.69 tok/s | true   |
| Qwen3.5-0.8B-Q8_0            | 822630720 B/tok  | 9.24 tok/s  | 9.62 tok/s  | 43.43 tok/s  | 9.43 tok/s   | 21.7%      | 7.44 tok/s  | true   |
| SmolLM2-135M-Instruct-Q4_K_M | 143026020 B/tok  | 28.88 tok/s | 31.53 tok/s | 249.81 tok/s | 30.205 tok/s | 12.1%      | 45.81 tok/s | true   |
| SmolLM2-135M-Instruct-Q8_0   | 143026020 B/tok  | 33.81 tok/s | 33.5 tok/s  | 249.81 tok/s | 33.655 tok/s | 13.5%      | 45.37 tok/s | true   |
| SmolLM2-135M-Instruct-f16    | 269101440 B/tok  | 8.73 tok/s  | 8.45 tok/s  | 132.78 tok/s | 8.59 tok/s   | 6.5%       | 25.28 tok/s | true   |

Each prediction uses the share of the *other* models, so no model helps to predict itself. The uncertainty was set from
the widest miss of these same runs (the F16 file). It is a range to screen models with, not a measurement: run the
model before you rely on a speed.

## Check your own computer

1. `nexus-fit --hardware` prints your memory bandwidth. Copy the sheet and put it in `Bandwidth`.
2. Put the speeds of two runs per model in `Run1` and `Run2` (`nexus-runtime bench MODEL --tokens 64`).
3. `nexus-sheet print YOUR-COPY.nxs` shows your own share and which models fall outside the range.

## Security

The sheet is data: its formulas are read by our own small parser and nothing in it is run as code (CWE-94). Reading and
rendering have size limits (CWE-400), and values are escaped before they enter the page (CWE-79, CWE-116; NIST SI-10,
OWASP ASVS V5).

## Test evidence

Raw numbers: [`2026-12-05_142513Z_runtime-fit_66f341b`](../../HistoryTest/runs/2026-12-05_142513Z_runtime-fit_66f341b/RUN.md),
two runs of 64 tokens per model on a cloud machine with 4 virtual processors.
