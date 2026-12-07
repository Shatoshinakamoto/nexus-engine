# Notes for 2026-12-07_221519Z_fourth-mode-caps_e26b244

## 2026-12-07 22:16 UTC

Failed run kept on purpose: cap545_sla_contract_envelope's receipt check failed because the test re-parsed the report header and serde_json's float parse is not always exact, so the recomputed receipt differed. Fixed in the next commit: the receipt now hashes the exact x-nexus-sla-report header text. Superseded by the following fourth-mode-caps run.
