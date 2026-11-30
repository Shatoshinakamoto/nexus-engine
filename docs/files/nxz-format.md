# `.nxz` compressed update format (v1, magic `NXZ1`)

Read by `crates/nexus-runtime/src/nxu_wire.rs` (`read_header`, `unpack`), written by `pack`. Feature:
[`features/compressed-updates.md`](../features/compressed-updates.md). Added 2026-11-30 (roadmap NT-13), requested by
the owner for live training of 600B-class models over the public network ("robust lightweight lossless compression").
Changes need a new magic and owner review, because peers will depend on the exact bytes.

A `.nxz` is only a wrapper. The signature stays inside the `.nxu` it carries, over the uncompressed canonical bytes.

## Layout

```text
offset size  field
0      4     magic "NXZ1"
4      1     codec: 1 = byte-shuffle + DEFLATE, 2 = XOR with previous update + byte-shuffle + DEFLATE
5      1     shuffle stride in bytes: 1, 2 (BF16/F16) or 4 (F32)
6      2     reserved, must be 0
8      8     uncompressed length of the .nxu (u64, little-endian), 1 .. receiver's cap
16     32    SHA-256 of the .nxu (its update id)
48     32    codec 2 only: SHA-256 of the previous update the XOR was taken against
48/80  ...   zlib stream (RFC 1950 / RFC 1951), nothing after it
```

**Byte-shuffle:** with stride `s`, all first bytes of each `s`-byte group, then all second bytes, and so on; a
trailing part shorter than `s` is kept at the end. It puts the slowly changing exponent bytes of floats together, which
DEFLATE then finds.

**Round delta (codec 2):** the `.nxu` is XORed byte by byte with the previous update (over their common length; the
rest is kept as is). Consecutive rounds from the same peer share most bytes, so the XOR is mostly zeros.

## Reason codes

| Code | Meaning |
|---|---|
| `wire_malformed` | Too short, wrong magic, reserved bits set, zero length, or input left after the stream. |
| `wire_unknown_codec` | Codec or stride not in the table above. |
| `wire_too_large` | Declared length above the receiver's cap (checked before decoding). |
| `wire_missing_previous` | A round delta whose previous update the receiver does not hold (or holds different bytes). |
| `wire_corrupt` | The zlib stream is invalid (bad block, bad Adler-32, truncated). |
| `wire_size_mismatch` | The stream decodes to more or fewer bytes than declared (a size lie or a bomb). |
| `wire_hash_mismatch` | The decoded bytes do not have the declared SHA-256. |

After a successful decode the bytes are still untrusted: the receiver runs the normal `.nxu` checks (reason codes in
[`nxu-format.md`](nxu-format.md)).

## Example (placeholder hashes)

```text
4e 58 5a 31  01  02  00 00  38 07 00 00 00 00 00 00  <32 bytes SHA-256>  78 da ...
"NXZ1"     codec stride rsv  length 1848              update id           zlib stream
```

## Misconfiguration risks

- Raising the decode cap (`--max-mib`) raises how much memory one received file can claim. Keep it at the size of the
  largest update you expect.
- A wrong stride only costs ratio, never correctness (the SHA-256 is checked).
- Never treat a decoded `.nxu` as checked: `update unpack` checks the signature, `update verify` checks it against
  your base.
