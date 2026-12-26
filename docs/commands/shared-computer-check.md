# `claude-rust/scripts/shared-computer-check.sh`

*Added 2026-12-26 (`UIX-21`). Feature: [several people on one computer](../features/shared-computer.md).*

**Purpose.** Tries the roles with the real [`/etc/nexus/policy.json`](../files/computer-policy.md) and two real accounts, root as the manager
and `nobody` as the member: no file, a good file, a file or folder that others can change, a file of the member, an unreadable and a
damaged one.

**Synopsis.** `shared-computer-check.sh <test program>`

**Rights.** Root, because only root can write the file and change accounts. Use a throwaway Linux container.
SECURITY: it stops when `/etc/nexus` exists, so it never replaces real roles (NIST CM-5), and deletes at the end only what it made.

| Argument | Meaning |
|---|---|
| `<test program>` | Required. The library test program of `claude-rust-core`; Cargo prints its path |

There are no options and no environment variables to set. Inside, `setpriv --reuid <account> --clear-groups` changes the account without a
sign-in, and `env -i` empties the environment ([setpriv](https://man7.org/linux/man-pages/man1/setpriv.1.html)).

| Exit code | Meaning |
|---|---|
| 0 | Every role was the expected one |
| 1 | One was not; the output says which |
| 2 | Not root, or `/etc/nexus` exists: nothing was done |

```bash
cd claude-rust
cargo test --locked -p claude-rust-core --lib --no-run     # prints the path
sudo scripts/shared-computer-check.sh <the printed path>
```
