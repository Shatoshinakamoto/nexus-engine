# `.nxn` file format (v1)

Read by `crates/nexus-runtime/src/nxn.rs` (`parse_and_verify`), written by `build`. Feature:
[`features/neuro-synaptic-nxn.md`](../features/neuro-synaptic-nxn.md). Added 2026-12-01 (plan task `NNS-6`, layout from
[`roadmap/NEURO-SYNAPTIC-PLAN.md`](../roadmap/NEURO-SYNAPTIC-PLAN.md) section 5), requested by the owner as the
Neuro-Synaptic container. A change to the layout needs a new `version_major` and owner review.

## Layout

All integers and floats are little endian. Floats are IEEE 754 `f32`.

```text
offset  size  field
0x00    8     magic            "NXN\x01\0\0\0\0"
0x08    2     version_major    1 (anything else is refused)
0x0A    2     version_minor    0
0x0C    4     flags            bit 0 = thresholds present (must be set); all other bits must be 0
0x10    32    base_sha256      raw payload SHA-256 of the model the profile was measured on
0x30    16    profile_uuid     random lineage id (OS CSPRNG)
0x40    4     section_count    2..=16, includes the signature
0x44    4     header_crc32     IEEE CRC-32 of these 128 bytes with this field zero (corruption check only)
0x48    56    reserved         zero
0x80    56*n  section table    { kind u32, reserved u32 = 0, offset u64, length u64, sha256 [32] }
...           sections         each on a 64-byte boundary, in table order, zero padding between, nothing after
```

The file is at most 4 MiB. The last section is the signature.

## Section kinds

| Kind | Name | Status in v1 | Why it is there | Requested by | Date |
|---|---|---|---|---|---|
| 1 | Modality map | reserved, refused | Spec section 1; needs the `ThalamusMux` (`NNS-5`) | NNS plan | 2026-12-01 |
| 2 | Thresholds | implemented, required | Calibrated gate keeps and a suggested level (`NNS-1c`) | NNS plan | 2026-12-01 |
| 3 | Predictors | reserved, refused | Deja Vu style neuron predictors (`NNS-5`) | NNS plan | 2026-12-01 |
| 4 | Fast-path tables | reserved, refused | Speculative / fused paths (`NNS-10`) | NNS plan | 2026-12-01 |
| 5 | Expert hot/cold statistics | reserved, refused | MoE gating and elastic precision (`NNS-3`, `NNS-9`) | NNS plan | 2026-12-01 |
| 6 | Signature | implemented, required, last | Integrity and origin | NNS plan | 2026-12-01 |

Any other kind is refused as unknown. Each kind appears at most once. A small numbers-only "efferent profile" record
for the generative cortex plan (`OGEC`) may be added as a new kind later, by agreement with that thread.

## Thresholds section (kind 2)

```text
0   u32  version          1
4   f32  eps              0..=1, energy fraction calibration may drop
8   f32  percentile       0..=1
12  u32  tokens           calibration tokens
16  u8   suggested_mode   0 none, 1 sdown, 2 sffn, 3 profile
17  3    reserved         zero
20  f32  suggested_keep   0.05..=1 for sdown / sffn; exactly 0 for none / profile
24  u32  ppl_off_milli    perplexity with the gate off x 1000 (0 = not measured)
28  u32  ppl_sugg_milli   perplexity at the suggested level x 1000 (0 = not measured)
32  u32  layer_count      at most 4096
36  12*n rows             { index u32, in_keep f32, down_keep f32 }, keeps 0.05..=1, no repeated index
```

The section length must be exactly `36 + 12 * layer_count`.

## Signature section (kind 6)

96 bytes: the Ed25519 public key (32) followed by the signature (64). The signed message is

```text
"NEXUS-NXN-V1\n" || the 128-byte header || every section-table entry except the signature's own
```

Every entry carries its section's SHA-256, so the signature covers every byte of every section. The key id is the
first 16 hex characters of the SHA-256 of the public key; the reader accepts only key ids the caller trusts.

## Reason codes

`nxn-too-large`, `nxn-malformed`, `nxn-bad-magic`, `nxn-version-unsupported`, `nxn-flags-invalid`,
`nxn-reserved-not-zero`, `nxn-header-corrupt`, `nxn-section-count`, `nxn-section-bounds`, `nxn-section-digest`,
`nxn-kind-unknown`, `nxn-kind-unsupported`, `nxn-kind-repeated`, `nxn-signature-missing`, `nxn-signature-invalid`,
`nxn-key-not-trusted`, `nxn-base-mismatch`, `nxn-thresholds-invalid`, `nxn-suggestion-invalid`; and from the engine,
`nxn-base-digest-not-recorded`.

## Changing the format safely

- Add a section kind only with a reader that validates every field, a writer that refuses what the reader refuses,
  and a unit test that flips every byte of a sample file.
- Never accept unknown kinds or flags by skipping them; old readers must refuse new files.
- Approval: the owner, via the Neuro-Synaptic plan.

## Risks of misuse

- Trusting a key id (`--trust`) lets that key's holder suggest gate levels for your models. A suggestion can only
  lower quality within the gate's range, and never turns the gate on by itself, but trust only keys you know.
