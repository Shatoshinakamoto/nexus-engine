#!/usr/bin/env bash
# Checks each catalog URL answers (HEAD, then GET) through the configured proxy; TLS verification stays on.
set -euo pipefail
ok=0; bad=0
while IFS= read -r u; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -L --max-time 20 -A 'nexus-link-check' "$u" || echo 000)
  echo "$code $u"
  if [[ "$code" =~ ^(2|3) ]]; then ok=$((ok+1)); else bad=$((bad+1)); fi
done < "$1"
echo "reachable=$ok failed=$bad"
