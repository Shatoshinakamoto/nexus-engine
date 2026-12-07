# P2PG stage worker test PKI (TEST ONLY)

Since 2026-12-07 no certificates or private keys are committed here. `crates/nexus-runtime/tests/p2pg_stage.rs`
generates a fresh throw-away PKI with `rcgen` each test run, in a new owner-only folder under the build's
`CARGO_TARGET_TMPDIR` (`target/tmp/p2pg-pki-<pid>-<time>/`). The committed keys tripped the docs secret scan
`T2-F20-03` and are deleted.

| File (generated) | What it is |
|---|---|
| `ca.pem` | Test root CA (EC P-256) for trust domain `p2p.test` |
| `otherca.pem` | A second, unrelated CA, used to prove that a foreign CA is refused |
| `node-a.*`, `node-b.*` | Stage peers named in the test plans (`spiffe://p2p.test/peer/node-a`, `.../node-b`) |
| `node-c.*` | A valid peer of the same CA that is **not** in the plan (must get `NotAssigned`) |
| `node-x.*` | Peer certificate issued by `otherca` (must fail the handshake) |

- Every leaf has one URI SAN (`spiffe://p2p.test/peer/<id>`) and the IP SAN `127.0.0.1` only.
- For a manual run outside the tests, `scripts/gen-p2pg-test-pki.sh <OUT_DIR>` makes the same shape with `openssl`
  into a folder you choose. Never commit its output (`*.key` / `*.pem` are ignored with no exception).
- SECURITY: never copy these files into a deployment, image or installer, and never add a test CA to a real trust
  store. Real deployments use the P2P-AI split helper PKI or an operator CA (see `docs/features/p2pg-stage-worker.md`).
