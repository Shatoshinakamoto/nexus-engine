# Overnight goal envelope for the `nexus` agent (CAP-438)

## Overview
`nexus --envelope FILE` runs the terminal agent on a goal inside limits that you signed beforehand: hours, watt-hours,
steps, kinds of action, `staging/` branches only, and "stop when the tests pass".

**The envelope only adds limits. It never grants an approval.** With nobody at the keyboard every command the model
asks for stays refused, even when the envelope allows `shell`. An unattended run can read files, edit files (with
`--mode auto-edit`) and run the test you gave with `--check`. With `--mode ask` and nobody there, edits are refused
too. At the keyboard, the usual questions are still asked.

## How it works
1. `nexus envelope keygen owner.key` writes a new Ed25519 private key (owner-only file) and prints the public key.
2. You write the limits as JSON and sign them: `nexus envelope sign owner.key policy.json signed.json`.
3. `nexus --envelope signed.json --envelope-key PUBLIC_KEY --watts N ...` verifies the signature, takes the signed
   `goal` as the task, and checks the limits before each model call and again before anything is changed or run.
   A refusal or a used-up budget ends the run.

The signed format and the checks live in `crates/nexus-envelope`, which `nexus-runtime`'s `goal_runner` also uses.

| Field | Meaning | Allowed |
|---|---|---|
| `goal` | the task of the run | 1 to 4,096 bytes |
| `max_wall_hours` | time limit | above 0, at most 24 |
| `max_watt_hours` | energy limit (`--watts` times hours run) | above 0, at most 10,000 |
| `max_steps` | model steps (also limited by `--max-steps`, at most 60) | 1 to 100,000 |
| `allowed_tools` | `readonly` (read, list, search), `edit_staging` (change files), `sandbox_test` (the `--check` and `--challenge` commands), `shell` (other commands, still asked), `network_fetch` (`--allow-net`) | from this list |
| `staging_branch_only` | files are changed only when the checked-out branch starts with `staging/` | true or false |
| `stop_on_all_tests_green` | stop as soon as `--check` passes after a change (needs `--check`) | true or false |

Options: `--envelope FILE`, `--envelope-key HEX` (the public key you trust), `--watts N` (1 to 5,000, your computer's
power draw). Not usable with an envelope: a typed task, `--resume`, `--tools`, `--project`, `--sandbox off`.

```sh
nexus envelope keygen owner.key
printf '%s' '{"goal":"fix the failing parser tests","max_wall_hours":8,"max_watt_hours":900,"max_steps":40,
"allowed_tools":["readonly","edit_staging","sandbox_test"],"staging_branch_only":true,
"stop_on_all_tests_green":true}' > policy.json
nexus envelope sign owner.key policy.json signed.json
git switch -c staging/fix-parser
nexus --envelope signed.json --envelope-key PUBLIC_KEY --watts 120 --endpoint http://127.0.0.1:11434 \
  --model MODEL --mode auto-edit --check '["cargo","test"]'
```

## How it is secure
- No run without a valid signature by the key you name (CWE-347, CWE-862; NIST AC-3). A changed field breaks it.
- Deny by default (NIST AC-6; OWASP LLM06): unlisted kinds of action and connected tools end the run.
- Budgets are checked before anything is changed or run; a command's time limit is cut to the time left (CWE-400).
- No change inside `.git`, in any letter case. An unknown branch counts as not `staging/` (fail closed).
- Keep the private key outside the project folder. The agent does not read `*.key` files.

## Limits
- Energy is an estimate from the watts you state. No meter is read.
- A model answer that is already being generated is not cut off; nothing from it is carried out after the limit.
- The envelope has no expiry date: the same signed file can start another run.
- A command you approve at the keyboard can switch branches; the branch is read again before every change.

## Dependencies
`ring` 0.17.14, `serde`, `serde_json`: versions already in both lockfiles, so no new third-party code. No new CVE
lookup was made for this change.

## Troubleshooting
- `untrusted signer`: `--envelope-key` is not the public key of the key that signed the file.
- `only staging/ branches may be edited`: switch to a `staging/...` branch.
- `the envelope must allow sandbox_test`: add it, or drop `--check`.

## Tests
`claude-rust/core/tests/cap438_nexus_envelope.rs` runs the shipped `nexus` program against a stand-in model server.
