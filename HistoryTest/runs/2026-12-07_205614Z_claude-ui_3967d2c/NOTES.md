# Notes for 2026-12-07_205614Z_claude-ui_3967d2c

## 2026-12-07 20:56 UTC

command.txt names a temporary wrapper script. Its exact contents (run from the repository root, bash with set -euo pipefail): cd claude-ui; npm run typecheck; npm run check:i18n; npm test; cd ..; claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts --check; python3 -I scripts/verify-qa01-corpus.py. npm ci --ignore-scripts was run in claude-ui first.
