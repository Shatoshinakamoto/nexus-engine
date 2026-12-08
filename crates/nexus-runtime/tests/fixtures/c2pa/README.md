# C2PA test fixtures (CAP-478)

Real C2PA sample files used by `cap478_c2pa_verification_real_fixtures_and_signer` in
`crates/nexus-runtime/tests/fourth_mode_xii_xiii_more.rs`. They are **test data only**: no NEXUS
binary, package or installer reads them.

| File | Expected result | SHA-256 |
|---|---|---|
| `C.jpg` | signature, chain and hashes verify (`valid_untrusted`; `trusted` with its root pinned) | `a2d14755db55de67a47c04090340d8266e892367be4104a45626d7a6fa6e9ffd` |
| `CA.jpg` | same, with an ingredient and two actions | `e71bff58fc57640803e6e65f7534e2fb0c2f99018c85276cc14b30f04427cc76` |
| `XCA.jpg` | pixels changed after signing (`tampered`) | `81f20702a2e81611b29aa773f811b59ade6095acd3d089d6ffdae6b591d6d5a5` |
| `E-sig-CA.jpg` | claim signature broken (`invalid_signature`) | `20dc072a4c843d3b7d7cb4f4002fbb4d8f20d7ee859ca726f2458c1e0358a98c` |

- **Source:** `sdk/tests/fixtures/` of the C2PA reference SDK, github.com/contentauth/c2pa-rs (main branch),
  downloaded 2026-12-08 by the fourth-mode thread "Build fourth-mode world state and software agents".
- **Licence:** MIT (copy in `LICENSE-MIT`, © 2020 Adobe); the project is dual MIT / Apache-2.0.
- **Security:** the files hold only test certificates (no private keys). They are parsed by the
  bounded verifier in `crates/nexus-runtime/src/fourth_mode_world_docs.rs`.
- **Changing them:** replace only with files from the same upstream folder and update the table.
