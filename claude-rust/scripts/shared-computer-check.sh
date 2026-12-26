#!/usr/bin/env bash
# File: claude-rust/scripts/shared-computer-check.sh
#
# Purpose: tries the roles of a shared computer (UIX-21) with the real file /etc/nexus/policy.json and two real
#          accounts: root as the manager, and `nobody` as the member. For a throwaway Linux container only.
# Usage:   shared-computer-check.sh <test program of claude-rust-core>   (cargo test --no-run prints its path)
# Exit:    0 when every role is the expected one, 1 when one is not, 2 when it must not run here.
# SECURITY: refuses to run when a policy file exists, so it never replaces the roles of a real computer (NIST CM-5).
set -euo pipefail

test_program="${1:?the test program of claude-rust-core}"
file=/etc/nexus/policy.json
if [[ "$(id -u)" -ne 0 || -e /etc/nexus ]]; then
  echo "This check needs root in a container without /etc/nexus." >&2
  exit 2
fi
work="$(mktemp -d)"
trap 'rm -rf -- /etc/nexus "$work"' EXIT
# The member must be able to start the test program, wherever it was built.
chmod 755 "$work"
install -m 755 "$test_program" "$work/check"
cd "$work"

# expect <account> <role> <what>: runs the ignored test as that account.
expect() {
  if setpriv --reuid "$1" --clear-groups env -i NEXUS_TEST_ROLE="$2" "$work/check" --ignored --exact \
    computer_policy::tests::uix21_role_on_this_computer > "$work/out" 2>&1 && grep -q "1 passed" "$work/out"; then
    echo "ok    $3: $1 is $2"
  else
    echo "WRONG $3: $1 is not $2"; cat "$work/out"; exit 1
  fi
}

expect root single "no file"
expect nobody single "no file"
install -d -o 0 -g 0 -m 755 /etc/nexus
printf '%s\n' '{"version":1,"managers":["root"],"membersMay":[]}' > "$file"
chmod 644 "$file"
expect root manager "a good file"
expect nobody member "a good file"
printf '%s\n' '{"version":1,"managers":["nobody"]}' > "$file"
expect nobody manager "another manager"
chmod 666 "$file"
expect nobody member "a file that everybody can change"
chmod 644 "$file"; chmod 777 /etc/nexus
expect nobody member "a folder that everybody can change"
chmod 755 /etc/nexus; chown nobody "$file"
expect nobody member "a file of the member"
chown root "$file"; chmod 600 "$file"
expect nobody member "a file that cannot be read"
chmod 644 "$file"; printf 'broken' > "$file"
expect root member "a damaged file"
