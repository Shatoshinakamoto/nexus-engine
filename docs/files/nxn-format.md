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
0x0C    4     flags            bit 0 = thresholds present, bit 1 = efferent present; other bits must be 0
0x10    32    base_sha256      raw payload SHA-256 of the model (gate file) or component (efferent file) measured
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
| 7 | Efferent profile | implemented (efferent files) | Measured output-side defaults of one generator component (`OGEC-13`, decision `OGEC-D1`); numbers only | OGEC plan, reserved by the NNS plan | 2026-12-05 |

Any other kind is refused as unknown. Each kind appears at most once. A gate profile file carries kind 2 and sets
flag bit 0 (`parse_and_verify`); an efferent file carries kind 7 and sets flag bit 1 (`parse_efferent`); each reader
refuses the other's file. A flag bit without its section, or kind 7 without bit 1, is refused. Readers older than
2026-12-05 refuse kind 7 as unknown, as the rules below require.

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

## Efferent profile section (kind 7)

Exactly 32 bytes, read by `ogec_profile::EfferentProfile::decode` (written by `encode`, which refuses the same values):

```text
0   u32  version             1
4   u8   steps_default       0..=8 (0 = not a step sampler)
5   u8   freeze_from_step    0..=8 (0 = never)
6   u8   decode_mode         0 none, 1 full, 2 banded, 3 tiled
7   u8   reserved            zero
8   f32  tau_vis             0..=10, patch-freeze threshold (0 = off)
12  u16  decode_tile         0, or 8..=256 latent cells (tiled needs a tile)
14  u16  decode_overlap      below tile / 2 (0 without a tile)
16  f32  tau_vid             0..=255, video loop warped-patch error (0 = not video)
20  u16  video_min_box       0, or a multiple of 64 in 64..=2048
22  u16  audio_chunk_frames  0..=250 (0 = not audio)
24  8    reserved            zero
```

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
`nxn-key-not-trusted`, `nxn-base-mismatch`, `nxn-thresholds-invalid`, `nxn-suggestion-invalid`,
`nxn-efferent-invalid`; and from the engine,
`nxn-base-digest-not-recorded`.

## Changing the format safely

- Add a section kind only with a reader that validates every field, a writer that refuses what the reader refuses,
  and a unit test that flips every byte of a sample file.
- Never accept unknown kinds or flags by skipping them; old readers must refuse new files.
- Approval: the owner, via the Neuro-Synaptic plan.

## Risks of misuse

- Trusting a key id (`--trust`) lets that key's holder suggest gate levels for your models. A suggestion can only
  lower quality within the gate's range, and never turns the gate on by itself, but trust only keys you know.
