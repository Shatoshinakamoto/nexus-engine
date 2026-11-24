# Notes for 2026-11-24_084529Z_security-scan_dc1dcc7

## 2026-11-24 08:46 UTC

2026-11-24: test-tool fault, not a product finding. The scratch checker compared findings only with commit-less entries, so it called the one-commit entry for 1406573 (gitleaks' own commit:file:rule:line form, which gitleaks honoured: 0 findings with the list) NOT REVIEWED. The checker now accepts both forms; rerun at the same commit.
