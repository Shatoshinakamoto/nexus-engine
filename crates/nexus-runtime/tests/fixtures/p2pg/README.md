# P2PG stage worker test PKI (TEST ONLY)

These certificates and private keys exist only so `crates/nexus-runtime/tests/p2pg_stage.rs` can run mutual TLS
on loopback without generating keys at test time. They are **not secrets** and protect nothing.

| File | What it is |
|---|---|
| `ca.pem` / `ca.key` | Test root CA (EC P-256) for trust domain `p2p.test` |
| `otherca.pem` / `otherca.key` | A second, unrelated CA, used to prove that a foreign CA is refused |
| `node-a.*`, `node-b.*` | Stage peers named in the test plans (`spiffe://p2p.test/peer/node-a`, `.../node-b`) |
| `node-c.*` | A valid peer of the same CA that is **not** in the plan (must get `NotAssigned`) |
| `node-x.*` | Peer certificate issued by `otherca` (must fail the handshake) |

- Every leaf has one URI SAN (`spiffe://p2p.test/peer/<id>`) and the IP SAN `127.0.0.1` only.
- Regenerate with `scripts/gen-p2pg-test-pki.sh crates/nexus-runtime/tests/fixtures/p2pg` (needs `openssl`).
- SECURITY: never copy these files into a deployment, image or installer, and never add `ca.pem` to a real trust
  store. Real deployments use the P2P-AI split helper PKI or an operator CA (see `docs/features/p2pg-stage-worker.md`).
- Added 2026-12-07 for ADR-038 phase E4 (P2P-AI project); `.gitignore` carries the matching exception.
