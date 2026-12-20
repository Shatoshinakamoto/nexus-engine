# Zero-knowledge audit disclosure (fourth mode CAP-396)

Added 2026-12-08 by the thread "Build fourth-mode typed output and provenance". Crate:
[`crates/nexus-zk-audit`](../../crates/nexus-zk-audit/src/lib.rs). Opt-in: no other crate depends on it.

## 1. Overview

A code owner often has to show an outside party (a vendor, a customer's auditor) that a security check passed on
their code, without handing over the code. This crate makes a small **proof package** that says:

> "The file whose SHA-256 is `H` and whose length is `n` bytes **passes** (or **fails**) rule `CWE-120: no
> strcpy( / strcat( / sprintf(`."

The reader verifies the package with a Groth16 zero-knowledge proof. The package holds the rule, the length, the
digest, the verdict and a 192-byte proof: no line, word or position of the file. When the file fails, the package
does not say where the forbidden call is.

## 2. How it works

```mermaid
sequenceDiagram
  participant V as Verifier (auditor)
  participant P as Prover (code owner)
  V->>V: setup(rule, n) -> Groth16 parameters (trapdoor dropped)
  V->>P: proving parameters (rule, n, keys)
  P->>P: prove(params, file) -> package {rule, n, sha256, verdict, proof, vk digest}
  P->>V: package (no source)
  V->>V: verify(own setup, package) -> pass / fail, or refused
```

- **Circuit** (R1CS over BLS12-381, bellman gadgets): the file bytes are private bits. Constraints:
  `SHA-256(file) == H` (bellman's SHA-256 gadget, FIPS 180-4 padding included) and
  `verdict == OR over every position and pattern of (file[i..i+len] == pattern)`. `H` (packed bits) and `verdict`
  are the public inputs, so a prover cannot claim "pass" for a file that contains a pattern: the proof does not
  verify (tested).
- **Setup by the verifier**: Groth16 needs a per-circuit setup whose trapdoor would let its holder forge proofs.
  The verifier runs `setup` and keeps the verifying key; `verify` checks the package against the verifier's own key
  and refuses packages made under any other key (tested with a prover-run setup).
- **Size**: one circuit per (rule, length). For CWE-120 and 512 bytes: 321,308 constraints; in the cloud (release
  build, shared CPU) setup 116 s, proof 9.8 s, verification 7 ms.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Home-made or weak cryptography | zkcrypto `bellman` / `groth16` / `bls12_381` (the libraries behind Zcash Sapling), exact pins; BLS12-381 ~128-bit security | CWE-327, NIST SC-13, CLAUDE.md section 3 |
| Source disclosure | Groth16 is zero-knowledge; proofs are re-randomized with the CSPRNG each time (two proofs of one file differ, tested); the package holds no source bytes (tested) | CWE-200, NIST AC-21 |
| Forged verdict / proof moved to another file / damaged proof | public inputs bind digest and verdict; `Proof::read` checks curve and subgroup membership; all refused (tested) | CWE-345 |
| Prover knows the setup trapdoor | the verifier generates the parameters and checks the verifying-key digest | NIST SC-12 |
| Oversized work | files 1..=4096 bytes, patterns 1..=32 bytes, at most 16 patterns; fixed-size fields checked before decoding | CWE-400, CWE-20 |
| Weak randomness | `rand::rng()` (ChaCha-based CSPRNG seeded from the OS) for setup and proving | CWE-330 |

Post-quantum note: BLS12-381 pairings are not quantum-safe. A future quantum attacker could forge proofs but could
not recover the file from a proof (Groth16 zero knowledge is statistical/perfect given honest parameters).

## 4. How to use it

```rust
use nexus_zk_audit::*;
let rule = CweRule::cwe_120();
// Verifier:
let setup = setup(&rule, file.len())?;           // send setup.params to the prover out of band
// Prover:
let package = prove(&setup, &file)?;             // serde_json::to_string(&package) to send it
// Verifier:
let failed: bool = verify(&setup, &package)?;    // Err(...) = refused
```

Run the evidence test. In release it is fastest. Debug/test builds also work because the workspace `Cargo.toml` builds
this crate and its Groth16 dependencies at opt-level 3 even in dev profiles: about 2 minutes, instead of 17-24 minutes on the GitHub
runner at opt-level 0 (`cargo test --workspace` in CI runs it this way).

```
cargo test --release -p nexus-zk-audit --test fourth_mode_zk_disclosure
```

## 5. Dependencies

| Crate | Version | Purpose | CVE check |
|---|---|---|---|
| bellman | =0.15.0 (multicore) | R1CS, SHA-256 and boolean gadgets | OSV 2026-12-08: no advisories |
| groth16 | =0.2.2 | Groth16 prove / verify | OSV 2026-12-08: no advisories |
| bls12_381 | =0.9.2 | pairing curve | OSV 2026-12-08: no advisories |
| pairing / ff / group | =0.24.2 / =0.14.0 / =0.14.0 | traits | OSV 2026-12-08: no advisories (ff_derive 0.14.0, addchain 0.3.1, blake2s_simd 1.0.5, constant_time_eq 0.4.2 also clean) |
| rand | =0.10.4 (already in the lock) | CSPRNG | workspace scans |

## 6. Limitations and known risks

- The rule is a byte-substring check. It proves exactly that, not "the file is secure": `strcpy` reached through a
  macro or written with a space before `(` is not matched. The rule text travels in the package so the reader sees
  what ran.
- The file length is disclosed (the circuit is sized by it). Pad files to a size class if length matters.
- One setup per (rule, length); setup takes minutes for large files. Files above 4 KiB are refused, not truncated.
- The digest proves which file was checked only to someone who already has, or later receives, the file or its
  digest from another source.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Mismatch` | the package was made for another rule, length or verifying key: run `setup` yourself and send the parameters |
| `FileSize` | file empty, over 4096 bytes, or not the length the setup was made for |
| `Malformed(...)` | a field has the wrong length or format (proof must be 384 hex characters) |
| test takes many minutes | run it with `--release` |

## 8. Test evidence

`crates/nexus-zk-audit/tests/fourth_mode_zk_disclosure.rs` (CAP-396), in the fourth mode evidence list; see the run
named in [CHANGELOG](../CHANGELOG.md) under "Fourth mode IX-X: CAP-358 and CAP-396".
