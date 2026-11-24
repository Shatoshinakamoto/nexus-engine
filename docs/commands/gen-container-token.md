# `scripts/gen-container-token.sh` — generate the container bearer token secret

**Purpose.** Creates a random 256-bit (64 hex character) bearer token at `secrets/nexus_p2p_token` for running the NEXUS Engine container image (`Dockerfile` and `docker-compose.yml`). Because `nexus-proxy` refuses non-loopback `--host 0.0.0.0` binds unless `--profile p2p-ai` is enabled with a token file of at least 32 bytes, the container fails closed at startup until this secret file is mounted at `/run/secrets/nexus_p2p_token`.

**Synopsis.**

```bash
./scripts/gen-container-token.sh
```

**Privileges.** Ordinary non-root user. Requires read access to `/dev/urandom` and write access to the repository root directory.

## Arguments, options, and environment variables

This script accepts no flags, positional arguments, or environment variables. That keeps token generation deterministic in behavior and avoids exposing secrets in shell history or process arguments.

## Output and exit codes

- Prints `Created secrets/nexus_p2p_token (keep it out of version control).` when creating a new token file.
- Prints `secrets/nexus_p2p_token already exists; leaving it unchanged.` when the file is already present.

| Exit code | Meaning |
|---|---|
| `0` | `secrets/nexus_p2p_token` was created or already existed as a regular file. |
| `1` | `secrets` or `secrets/nexus_p2p_token` is a symbolic link, or `/dev/urandom` / filesystem writes failed. |

## How it is secure

- **CSPRNG entropy (`CWE-330`, `NIST SP 800-53 SC-13`).** Reads 32 raw bytes from `/dev/urandom` and encodes them as 64 lowercase hexadecimal characters (exceeding `nexus-p2p-profile`'s 32-byte minimum without whitespace or control characters).
- **No command-line or git secret exposure (`CWE-798`, `NIST SP 800-53 IA-5`).** Writes directly to `secrets/nexus_p2p_token`, which is excluded by both `.gitignore` and `.dockerignore`.
- **Symlink refusal & directory confinement (`CWE-59`, `CWE-732`, `NIST SP 800-53 AC-6`).** Refuses symbolic links on `secrets` and `secrets/nexus_p2p_token`. Sets `0700` on `secrets/` so other host users cannot traverse the directory, and `0444` on the file inside it so the unprivileged `nexus` user (`uid 10001`) inside the container can read the read-only bind mount.
- **No-clobber idempotency.** Re-running the script leaves an existing token untouched so running containers and client configurations are not unexpectedly invalidated.

## Examples

```bash
# Basic usage with Docker Compose
./scripts/gen-container-token.sh
docker compose up --build -d
curl --fail http://127.0.0.1:11435/health
curl --fail -H "Authorization: Bearer $(cat secrets/nexus_p2p_token)" \
  http://127.0.0.1:11435/api/tags

# Standalone docker run with read-only secret mount
./scripts/gen-container-token.sh
docker run --rm -p 127.0.0.1:11435:11435 \
  -e NEXUS_MOCK_OLLAMA=1 \
  -v "$PWD/secrets/nexus_p2p_token:/run/secrets/nexus_p2p_token:ro" \
  nexus-engine:local

# Rotate the token deliberately
rm -f secrets/nexus_p2p_token
./scripts/gen-container-token.sh
docker compose up -d --force-recreate
```

## Related

- [`nexus-proxy.md`](./nexus-proxy.md) — `--profile p2p-ai` and `--p2p-token-file` flags.
- [`../features/p2p-ai-profile.md`](../features/p2p-ai-profile.md) — P2P-AI profile route allowlist, bearer authentication, and non-loopback bind guard.
- [`../configuration/ci-workflow.md`](../configuration/ci-workflow.md) — `container-smoke` job using `scripts/gen-container-token.sh`.
