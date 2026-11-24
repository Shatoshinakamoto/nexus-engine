# UNX Composite `.nxm` v2.1 Container Specification (`UNX-CON-01`, `UNX-CON-16`, `UNX-SEC-01`)

**Status:** Approved `UNX-P0` specification (2026-11-24).  
**Owner decisions applied:** `UNX-D1` (Option A additive `.nxm` v2.1 + Option C linked store), `UNX-D2` (linked by default), `UNX-D4` (ECDSA P-256 + SHA-256).  
**Schema:** [`../../registry/schemas/unx-container-directory.schema.json`](../../registry/schemas/unx-container-directory.schema.json).

---

## 1. Wire Layout & Page 0 Binary Map (`UNX-CON-01`)

An `.nxm` v2.1 composite preserves the exact 176-byte `.nxm` v2 legacy superblock header at bytes `0..176` of Page 0 (`4096` bytes) so existing v2 readers continue opening all eight legacy segments unchanged (`UNX-INV-02`, `UNX-INV-03`). Two redundant **Extension Locator Slots** occupy separate 512-byte physical sectors of Page 0:

| Byte Range (Page 0) | Sector | Content | Rules |
|---|---|---|---|
| `0..176` | Sector 0 (`0..512`) | Legacy `.nxm` v2 header: `NXM\x00\x02\x00\x00\x00` (`0..8`), `encrypted_segments_mask` (`8`, must be `0x00` in v2.1), zero pad (`9..16`), `global_merkle_root` (`16..48`), 8 $\times$ `(offset u64 LE, length u64 LE)` (`48..176`) | Written once at file creation; never rewritten during append commits. |
| `176..512` | Sector 0 | Zero fill (`0x00`) | Must be all zeros in v2.1 (`UNX-SR-02`). |
| `512..640` | Sector 1 (`512..1024`) | **Extension Locator Slot A** (`128` bytes, LE) | Written on odd generations (`1, 3, 5, ...`). |
| `640..1024` | Sector 1 | Zero fill (`0x00`) | Must be all zeros. |
| `1024..1152` | Sector 2 (`1024..1536`) | **Extension Locator Slot B** (`128` bytes, LE) | Written on even generations (`2, 4, 6, ...`). |
| `1152..4096` | Sectors 2..7 | Zero fill (`0x00`) | Verified all-zero by v2.1 readers. |

### 1.1 128-Byte Extension Locator Slot Layout (Little-Endian)

| Offset in Slot | Size | Field | Description |
|---|---|---|---|
| `0..8` | `8 B` | `slot_magic` | Exact ASCII `NXM21LOC` (`4e 58 4d 32 31 4c 4f 43`). |
| `8..12` | `4 B` | `locator_version` | `u32` = `1`. |
| `12..16` | `4 B` | `flags` | `u32` = `0` (reserved; non-zero refused). |
| `16..24` | `8 B` | `generation` | Monotonic `u64` ($\ge 1$); higher valid verified slot wins. |
| `24..32` | `8 B` | `directory_offset` | `u64`, multiple of `4096`, $\ge$ end of `SEG 7`. |
| `32..40` | `8 B` | `directory_len` | `u64`, `1 <= directory_len <= 16,777,216` (`16 MiB` hard cap). |
| `40..72` | `32 B` | `directory_sha256` | FIPS 180-4 SHA-256 over the stored directory bytes. |
| `72..80` | `8 B` | `sig_block_offset` | `u64`, multiple of `4096` (`0` when unsigned). |
| `80..88` | `8 B` | `sig_block_len` | `u64`, `<= 262,144` (`0` when unsigned). |
| `88..96` | `8 B` | `reserved_zero` | `0`. |
| `96..128` | `32 B` | `slot_sha256` | SHA-256(`"nxm-locator-v1:"` $\parallel$ `slot[0..96]`). Invalid slot digest = slot treated as absent. |

### 1.2 Anti-Polyglot & Extent Rules
1. **ZIP EOCD tail guard (`05-composite-nxm-container.md` §4.1).** Every commit ensures the final `65,557` bytes of the `.nxm` file contain zero blob payload bytes (achieved by placing the canonical JSON directory + zero-padded tail pages at the end of the file and scanning the final `65,557` bytes to reject `PK\x05\x06` or `PK\x06\x07`).
2. **HDF5 power-of-two offset guard.** Any packed blob whose first 8 bytes equal `\x89HDF\r\n\x1a\n` is shifted by one `4096`-byte zero page whenever its candidate offset equals $512 \times 2^k$.
3. **Old-writer downgrade detection.** `SEG 0` JSON carries `"nxm_profile": {"version": "2.1", "file_uuid": "<uuid>"}` written once at creation. If `SEG 0` has `nxm_profile` while neither Slot A nor Slot B validates, the v2.1 reader fails closed with `"extension lost"` rather than silently dropping components.

---

## 2. Canonical Directory Encoding & Hard Limits (`UNX-CON-01`)

The Extension Directory is stored as RFC 8785 JSON Canonicalization Scheme (JCS): UTF-8 without BOM, lexicographically sorted object keys, no duplicate keys, no insignificant whitespace, no floating-point numbers, nesting depth $\le 8$, and 64-bit byte offsets/lengths encoded as base-10 ASCII strings (`"^[0-9]{1,20}$"`). Readers hash the exact stored directory bytes **before** parsing and verify RFC 8785 canonical order during parsing.

| Resource | Hard Limit (`CWE-400`) |
|---|---|
| `directory_len` | `16 MiB` (`16,777,216` bytes) |
| `blobs` | `4,096` entries (unique `sha256`; chunk sizes power-of-two in `[64 KiB, 16 MiB]`) |
| `components` / `bindings` / `pipelines` | `1,024` / `2,048` / `256` (`<= 32` steps/pipeline, `<= 16` roles/component, `<= 32` prefixes/view) |
| `ledger` walk depth / `productions` / `signatures` | `4,096` generations / `512` records / `32` signatures |

### 2.1 RFC 6962 Per-Blob Merkle Tree
For every blob of chunk size $C \in \{64\text{ KiB}, \dots, 16\text{ MiB}\}$:
- Empty blob (`byte_len = 0`): `chunk_tree_root_sha256 = SHA256(b"")`.
- Leaf $i$: `SHA256(0x00 || chunk_i)`.
- Interior node: `SHA256(0x01 || left || right)`; an odd trailing node at any level is **promoted** without duplication (RFC 6962 §2.1).

---

## 3. Identity Root vs. Location Split & Run Defaults (`UNX-CON-16`)

Relinking an external model file or compacting unreferenced pages changes physical offsets and relative path hints without changing a single weight, role, binding, licence, or tag. To preserve cryptographic signatures across relink and compaction:

1. **Two-part directory (`unx-container-directory.schema.json`).**
   - `identity`: holds `legacy_digests` (mask + 8 segment SHA-256s), `blobs` (SHA-256, `byte_len`, `chunk_size_bytes`, `chunk_tree_root_sha256`, `kind`, file-set `members`), `components`, `bindings`, `pipelines`, `tag_record`, `defaults`, `licenses`, and `productions`.
   - `location`: holds `legacy_extents` (8 `(offset, byte_len)` pairs) and `blob_locations` (`sha256`, `storage_mode` $\in$ `{"linked","packed","native-legacy-seg2"}`, `offset`/`byte_len` when packed, or `root_alias` + relative `rel_path_hint` when linked).
2. **Dual digests.**
   - `identity_root_sha256` = `SHA256("nxm-identity-v2.1:" || JCS(directory.identity))`.
   - `directory_sha256` (in the Page 0 Locator Slot) = `SHA256(stored_directory_bytes)`, covering `profile`, `identity`, `location`, `identity_root_sha256`, and `ledger`.
3. **ECDSA P-256 Signature Coverage (`UNX-D4`).**
   - Signatures in `sig_block` sign the canonical tuple:
     `SHA256("nxm-composite-signature-v1\x00" || alg_id || "\x00" || key_id || "\x002.1\x00" || file_uuid || "\x00" || identity_root_sha256)`.
   - Because `location` is outside `identity_root_sha256`, `pack`, `unpack --relink`, and `compact` preserve `identity_root_sha256` and every existing signature verbatim while updating `directory_sha256` in the new Locator Slot!
   - Anti-rollback for signed generations is enforced by the local component store recording `(file_uuid -> max_generation_seen, last_identity_root, signer_key_id)` (`05-composite-nxm-container.md` §6.3, §6.5).
4. **Run Defaults Record (`identity.defaults`).**
   - Optional `composite` and `per_component[<component_id>]` objects holding allow-listed scalar generation hints (`temperature_milli`, `top_p_milli`, `top_k`, `max_tokens`, `seed`, `steps`, `cfg_scale_milli`, `system_prompt`, `chat_template_component`, and `source` $\in$ `{"gguf-header","ollama-params","model-card","user"}`).
   - Runtime precedence: **caller request > local user setting > `defaults.composite` > `defaults.per_component` > backend default**. Any `system_prompt` carried in `defaults` is surfaced to the user on import as untrusted data (`UNX-SR-10`).

---

## 4. Linked-Component Content-Addressed Store (`UNX-D1`, `UNX-D2`)

Located under `<nexus_data_dir>/store/blobs/sha256/<2-hex>/<64-hex>`:
- Imported blobs are hashed once on an open regular-file handle, moved atomically into the store, and `chmod 0444` (read-only DACL on Windows).
- External linked files outside the store are resolved strictly via `(root_alias, rel_path_hint)` where `root_alias` maps to a local operator-approved root directory and `rel_path_hint` contains plain relative segments only (`UNX-SR-04`).

---

## 5. Threat-Model Review (`UNX-SEC-01`)

| STRIDE Threat | Attack Vector | Mitigating Control in Spec | Standard / Rule |
|---|---|---|---|
| **Spoofing (Polyglot)** | Attacker packs a malicious `.pkl` ZIP at the end of `.nxm` hoping Python/ZIP tools execute it | `S2` blobs forbidden; final `65,557` bytes guaranteed free of blob data and scanned to reject `PK\x05\x06` / `PK\x06\x07`; HDF5 power-of-two offsets skipped | `UNX-SR-01`, `UNX-SR-02`, `CWE-436` |
| **Tampering (Torn Write / Bit Flip)** | Power loss mid-append or silent corruption of weight pages | Alternating 512-byte sector locators with `slot_sha256`, `SEG 0..7` + `176`-byte backup header, `directory_sha256`, and RFC 6962 per-chunk SHA-256 verification before passing ranges to parsers/backends | `UNX-SR-06`, `UNX-SR-14`, `CWE-345`, `CWE-367`, `NIST SP 800-53 SI-7` |
| **Tampering (Signature Strip / Rollback)** | Attacker strips `sig_block` or replays an older generation of a composite | Store tracks `(file_uuid, max_generation, signer)` locally and flags `"was signed, now unsigned"` or `"older than last seen"`; `require_signature` policy fails closed | `UNX-SR-06`, `CWE-347`, `FIPS 186-5` (ECDSA P-256) |
| **Information Disclosure (Path Leak)** | Sharing a linked `.nxm` exposes local directory trees | `location.blob_locations` stores only abstract `root_alias` + plain relative `rel_path_hint`, never absolute paths or hostnames | `UNX-SR-04`, `UNX-SR-11`, `CWE-22`, `CWE-200` |
| **Denial of Service** | 100 GB `.nxm` or crafted overlapping segment offsets exhaust RAM | Reader reads only `4096 B` Page 0 + `<= 16 MiB` directory into heap; checks pairwise non-overlap of all extents; maps/reads weight chunks on demand | `UNX-SR-03`, `UNX-SR-19`, `CWE-190`, `CWE-400` |
