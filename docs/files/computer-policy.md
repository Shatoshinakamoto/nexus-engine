# `policy.json`: who decides on a shared computer

*Added 2026-12-26 (`UIX-21`). Read by `claude-rust/core/src/computer_policy.rs`; feature page:
[several people on one computer](../features/shared-computer.md). Controls: NIST SP 800-53 AC-2, AC-3, AC-6, CM-5; CWE-15, CWE-636,
CWE-732, CWE-862.*

## What it is and where

A file for the whole computer. NEXUS Desktop only reads it, before each sensitive action, so a change holds at once. NEXUS does not
create it: without the file everybody decides for themselves.

| System | Place |
|---|---|
| Linux | `/etc/nexus/policy.json` |
| Windows | `ProgramData\NEXUS\policy.json` on the drive of Windows |
| macOS | `/Library/Application Support/NEXUS/policy.json` |

No setting and no environment variable changes the place.

## Format

JSON of at most 64 KiB.

| Key | Type | Required | Meaning |
|---|---|---|---|
| `version` | number, `1` | yes | Any other value makes the file unusable |
| `managers` | 1 to 256 names | yes | Accounts that decide. Linux and macOS: the name in `/etc/passwd`, or the number of the account when it is not listed there. Windows: `COMPUTER\name` or `DOMAIN\name` |
| `membersMay` | list of words | no, empty | What members decide too: `models`, `safeguards`, `features`, `tools`, `sharing` |

```json
{
  "version": 1,
  "managers": ["alice"],
  "membersMay": ["models"]
}
```

Example entry `alice`: the person who looks after the computer. NEXUS ships no file and no entries; the administrator who adds a name
decides about it.

## Changing it

Only an administrator can. Settings › Privacy › Manager and members writes the text and the commands. Rights: the file **and** its
folder belong to root, or to Administrators or SYSTEM, and nobody else may write there.

## Risks

| Mistake | What happens |
|---|---|
| Others can write the file or its folder, a typing error, an unknown key or word | Everybody is a member, managers too, and Settings says why |
| A wrong name under `managers` | That person is a member. The name to use is filled in when they open the form themselves |
| `safeguards` in `membersMay` | Every member can change the safety rules of their own runtime |
