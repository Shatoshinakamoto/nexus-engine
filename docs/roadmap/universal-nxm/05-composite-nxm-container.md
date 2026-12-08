# 05. The composite `.nxm`: many models in one container

**Status:** plan (docs only), 2026-11-23. Nothing here is implemented. Byte layouts on this page are sketches to show that the idea fits; the binding layout is the job of the specification task `UNX-CON-01`.

Back to the [plan overview](README.md). Evidence labels **[R]**, **[L]**, **[K]**, **[P]** are explained there.

This page answers: how can one `.nxm` hold a language model, an image generator, a speech recogniser and a voice at the same time, grow over time, keep working with today's readers, and still tell the truth about what it can do.

---

## 1. Requirements

| Id | Requirement |
|---|---|
| R1 | One `.nxm` can describe many components of any modality. |
| R2 | A component can be added, replaced or removed later without rewriting the others. |
| R3 | After every change, tags and capabilities are worked out again and the change is recorded. |
| R4 | A component can be used without copying its bytes (linked), or carried inside the file unchanged (packed), or re-encoded natively. |
| R5 | Only the components needed for a request are opened and loaded. |
| R6 | Every byte that can influence execution is covered by a digest that is actually verified. |
| R7 | The file can be signed, and the signature can be checked before anything is loaded. |
| R8 | Files of 100 GB and more are handled without reading them into memory. |
| R9 | Existing `.nexus` v1 and `.nxm` v2 files and readers keep working (`UNX-INV-01` to `UNX-INV-03`). |
| R10 | Identical bytes are stored once, however many pipelines use them. |
| R11 | Anything packed can be taken out again, bit for bit. No lock-in. |
| R12 | The file never claims a capability its parts cannot support. |

---

## 2. The model behind the file

```mermaid
flowchart LR
  B1[Blob: bytes by digest] --> C1[Component: role and encoding]
  C1 --> BI[Binding: checked connection]
  BI --> PL[Pipeline: ordered bindings]
  PL --> CA[Capability with status]
  C1 --> TR[Tag Record]
  CA --> TR
  LG[Growth ledger] --> TR
  PR[Production record] --> LG
```

| Concept | Definition | Stored as |
|---|---|---|
| **Blob** | A run of bytes identified by its SHA-256 digest | An extent inside the file, or a reference to an outside file |
| **Component** | A blob, or a named part of a blob, with one or more roles | A row in the component table |
| **View** | A component that is a subset of a blob's tensors, chosen by name prefix | A row that points at a blob plus a filter. Lets an all-in-one checkpoint appear as denoiser, autoencoder and text encoder without copying a byte. |
| **Encoding** | `passthrough/<format>` or `nexus-native/<type>` | A field of the component |
| **Binding** | A connection between two components with the checks it passed | A row in the binding table |
| **Pipeline** | An ordered set of bindings that yields one capability | A row in the pipeline table |
| **Capability** | A task the whole can perform, with a status (page 03, section 9) | Derived, kept in the Tag Record |
| **Growth ledger** | The append-only history of changes, one generation per change | A table |
| **Production record** **[P]** | How a produced component was made: job kind, recipe, tool and version, base and dataset digests with licences, calibration data, consent ids, evaluation report | A row in the `productions` section, linked to the ledger entry that added the output (section 6.1) |

---

## 3. How tightly things are combined

Five levels. The plan delivers C0 to C3. C4 is named so the format does not block it, and so nobody confuses C3 with it.

| Level | Name | What it is | Needs |
|---|---|---|---|
| **C0** | Library | Separate files. A shared index holds their Tag Records. | The tagger only (phase `UNX-P1`). No container change. |
| **C1** | Linked composite | A small `.nxm` that lists components kept in outside files, by digest. | The composite profile (phase `UNX-P2`). |
| **C2** | Packed composite | The same, with the bytes inside the file. | As C1. |
| **C3** | Orchestrated composite | C1 or C2 plus declared pipelines the runtime executes, including cascades such as speech to text to language model to speech, and a router that picks the component for a request. | Backends (phases `UNX-P3` to `UNX-P6`). |
| **C4** | Fused model | One set of weights trained to handle several modalities jointly, or components joined by trained adapters. | Training. Not something conversion or packing can produce. The container can carry such a model as ordinary components. **[P]** Since 2026-11-24 the plan produces the second kind locally (trained adapters that join existing components, phase `UNX-P9`); joint pre-training from scratch stays a non-goal (page 09). |

A C3 composite that chats, sees, hears, speaks and draws is, for the person using it, one model that does everything. Its record still says "orchestrated", because that affects latency, memory and quality, and because the honest label costs nothing.

---

## 4. Where the bytes live

| Mode | What the file holds | Strengths | Weaknesses |
|---|---|---|---|
| **Linked** | Digest, size, relative path hints | No copy. Instant. The original file stays usable by other tools. A helper backend receives a verified open handle, never the path (section 6.5). | Not self-contained. If the outside file moves or changes, the component is reported as missing or changed. |
| **Packed** | The original bytes, unchanged, at a page-aligned offset | One file to move, archive or sign. Digest of the original still verifies. | Uses disk space. Most third-party engines open models by file path, not by offset inside another file, so running a packed component means either a backend that accepts a file handle with an offset and a length, a copy-on-write clone on file systems that have one, or a plain cached copy. |
| **Native** | Tensors re-encoded into Nexus types | Native execution, low-bit encodings, cell-level growth and repair | Conversion changes numbers. A fidelity report is mandatory, and for most non-text models this is research (section 11). |

Path hints are untrusted **[P]**. A hint is a relative path of bounded length made of plain name segments (no `..`, no drive, no leading separator, no device or share syntax) under a named, user-approved root. Linked blobs are looked up first in the component store by digest; a hint is tried only if that fails. The target must open as a regular local file inside the root and its size must equal the recorded size before any byte is hashed; otherwise the component is `missing`. Hashing a hinted file is a background job with progress and a cancel button, and a composite that is merely listed or inspected never triggers it.

Recommendation (`UNX-D2`): **linked by default** for third-party models, packed for hand-over and archiving, native only where measured. This is also why the first working composite needs no new execution engine at all.

### 4.1 A composite must not be a second file format

**[P]** A packed composite carries other formats byte for byte, so without rules it could also be read as another format by another tool. ZIP readers locate an archive from the end of a file and tolerate data in front of it, and HDF5 readers search for their signature at offset 0 and then at 512, 1024, 2048 and further doublings **[L]** (HDF5 file format specification, 2026-11-24).

1. Start-located formats (GGUF, safetensors): the fixed `.nxm` magic at offset 0 already prevents a composite from being read as one of them.
2. End-located formats (ZIP-based checkpoints, Keras v3, NumPy archives): a commit is complete only when the last 65,557 bytes of the file (the largest ZIP end-record search window **[L]**, CPython `zipfile`, 2026-11-24) contain no blob bytes. The writer pads with zeros after the directory when needed, truncates leftovers, and refuses to commit if the end-record signatures `PK\x05\x06` or `PK\x06\x07` occur in that window.
3. Offset-located formats: page 0 outside the legacy header and the locator slots is zero (section 6.5), and a blob that starts with the HDF5 signature is not placed at an offset that is 512 times a power of two.
4. Formats of safety class S2 (page 02) are never packed or linked into a composite.
5. `verify` runs the sniffer of page 04 over the whole composite and fails if any format other than `.nxm` matches.

**Deduplication.** Because blobs are addressed by digest, a text encoder shared by an image pipeline and a video pipeline is stored once. This matters in practice: shared text encoders and autoencoders are among the largest files in image and video setups.

---

## 5. Three ways to change the container

### 5.1 What today's reader allows

Established on page 01 **[R]**: the `.nxm` v2 reader checks the magic, reads the mask byte, copies the root, and validates eight (offset, length) pairs. It does not read page 0 beyond byte 175, does not verify the root, allows gaps between segments, and allows bytes after the last segment. A v2 reader therefore opens any file that has a valid v2 header and eight valid segments, whatever else the file contains.

### 5.2 The options

| | **A. Additive profile `.nxm` v2.1** | **B. New major `.nxm` v3** | **C. Component store with pack and unpack** |
|---|---|---|---|
| Idea | Keep magic and the eight segments. Put a locator in the unused part of page 0 that points at an extension directory placed after the legacy segments. | New magic, new header designed for components from the start. | Leave `.nxm` alone. Keep components in a content-addressed folder; a composite is a manifest file; `.nxm` is produced only as an export. |
| Old files in new readers | Work unchanged | Work through a second code path kept forever | Work unchanged |
| New files in old readers | Open as plain v2: eight segments visible, extension invisible | Rejected with "invalid magic". Fails closed. | Not applicable for the folder; exports behave as A or B |
| Risk | An old **writer** that rewrites a new file drops the extension. Detectable, see 6.5. | Two formats to maintain, test and secure | "One file to run it all" becomes "one folder", which is not what was asked |
| Design freedom | Limited by the legacy header | Full | Full for the store |
| Effort | Smallest | Largest | Medium |
| Fits `UNX-INV-03` | Yes | No, by choice | Yes |

### 5.3 Recommendation

**Option A for the file, with option C's content-addressed store as the on-disk form of linked components.** The composite is always one `.nxm`. In linked mode its blobs live in the store or in the user's existing model folders. In packed mode they live in the file. Nothing in today's format has to be given up, and no deployed model depends on the header bytes the extension would use.

Option B stays on the table as the clean break if a future need cannot be met additively. Owner decision `UNX-D1` (2026-11-24) chose option A, with option C's store for linked components.

---

## 6. Option A in detail

### 6.1 File layout sketch

```
page 0        legacy header, bytes 0 to 175, unchanged
              extension locator, slot A      (in the region old readers ignore)
              extension locator, slot B
pages 1..n    legacy segments SEG0 to SEG7, same rules as today
then          blob area: page-aligned extents, append-only
then          extension directory, generation 1
then          more blobs, extension directory generation 2, and so on
```

**Extension locator** (two copies, written alternately):

| Field | Purpose |
|---|---|
| Marker and locator version | Tells a new reader that the profile is present |
| Generation number | Higher wins |
| Directory offset and length | Where the current directory is |
| Directory SHA-256 | The directory is trusted only if this matches |
| Signature block offset and length | Where the signatures over this directory are (section 6.6) |
| Flags | Reserved |
| Slot SHA-256 | A digest over the slot's own fields; a slot whose digest fails is treated as absent |

**Extension directory** (JSON, size-capped, strictly parsed) **[P]**. The digest and the root are always taken over the directory bytes exactly as stored; a reader never re-serialises before hashing. Signatures are not inside those bytes: they are a separate signature block after the directory, found through the locator. The stored bytes must also be in one fixed form, and a reader rejects any other: UTF-8 without a byte-order mark; the JSON Canonicalization Scheme for key order and string escapes **[L]** (RFC 8785, 2026-11-24); no duplicate keys at any depth; no insignificant whitespace; nesting depth at most 8; offsets, lengths and counts written as decimal strings of at most 20 digits and parsed with overflow checks, never as JSON numbers (JSON numbers above 2^53 are not portable); no floating-point values; ids restricted to `[a-z0-9._-]`, at most 64 bytes; free-text strings stored as given, never normalised and never compared for identity.

| Section | Content |
|---|---|
| `profile` | Profile version, minimum reader version, feature list, and the generation number (it must equal the locator's) |
| `legacy` | For each of the eight legacy segments its offset, length and SHA-256, and the mask byte |
| `blobs` | Digest, storage mode, offset and length or path hints, chunk size, chunk-tree root. A blob may be a **file set** **[P]** (review F-G01): an ordered list of members, each with a relative name, length and SHA-256, and a set digest over the canonical member list. Sharded safetensors, ONNX with external data, a Diffusers component folder and a tokenizer folder are each one file-set blob. A backend receives a file set as a read-only folder view of verified handles in linked mode, or as a list of offsets in packed mode. |
| `components` | Id, display name, roles, encoding, format, safety class, blob or view, lineage, licence id, generation added |
| `bindings` | From component and port, to component and port, checks passed |
| `pipelines` | Capability id and ordered steps |
| `tag_record` | The composite's intrinsic Tag Record (page 04, section 9), as computed by whoever wrote this generation. For a reader it is declared metadata (`UNX-SR-09`) **[P]**: on import and on first use the tagger re-derives format, safety class, roles, bindings and capabilities from the blobs themselves and uses its own result; any difference from the stored record is shown as a finding. A stored trust level above `declared` is never taken over from a file, and a stored safety class can only be made stricter by re-derivation, never weaker. |
| `ledger` | The entries of this generation only (generation, time as claimed by the writer, action, component, capability diff) plus the root and offset of the previous directory. Older entries are read by walking that chain; a reader bounds the walk by the ledger entry limit and verifies each directory's digest before following it. Compaction folds the chain into one ledger blob listed by digest. Licence texts are blobs listed by digest, never inline. **[P]** |
| `licenses` | Licence ids and texts or references |
| `productions` **[P]** | One record per produced component: job kind (train, fine-tune, merge, quantise, convert), tool name and version, the recipe as a blob by digest, in which every local path is replaced by the digest of the component or dataset it names (the tool's verbatim file, such as `mergekit_config.yml` and its card, `recipe.yaml`, `quantize_config.json` or a training configuration, stays only in the local private store, never in a composite or an export: `UNX-SR-11`, `UNX-SR-25`), parent component digests with their relations (page 03, section 7), each dataset and calibration set by digest with its licence, consent record ids where a person's voice or likeness was used, the evaluation report by digest, and the ledger generation that added the output. Producer metadata that names folders, people or machines is removed first (`UNX-SR-25`). A produced component never inherits a parent's signature or trust (`UNX-SR-23`). |
| `signature block` (outside the directory) | Algorithm id, key id, signature over the root and the generation |

### 6.2 The legacy segments inside a composite

- The eight slots keep their meaning. A native text component keeps using them exactly as today.
- SEG0 gains additive keys, for example the profile version and a one-line summary, so a tool that only prints SEG0 shows something sensible. Existing keys such as `family` keep their meaning **[R]**.
- A composite with no native component still writes eight valid segments. Empty ones cost one page each **[R]**.
  *As built (note 2026-12-08): the v2.1 writer (`composite_v21.rs`) writes SEG0 and leaves unused segments 1-7 as offset 0 / length 0 instead of spending a page each. Readers treat exactly (0, 0) as an absent segment; any other extent that overlaps page 0, is unaligned or runs past the end is still refused. Before this note the unified loader refused such files ("Invalid or unaligned .nxm v2 segment #1 bounds", found on the 671B linked composite in the PC pass); no file migration is needed (run `HistoryTest/runs/2026-12-08_110000Z_nxm-v21-reader_fa2ceb9`).*
- **One native component per file in v2.1 [P]** (review F-G02). The eight segments describe one model. A composite therefore holds at most one native component, the one the segments belong to; every other component is linked or packed passthrough. A per-component segment table in the extension directory is a later option, recorded in section 12, not part of v2.1.
- SEG6, the multimodal codec slot, stays reserved. Codecs such as image autoencoders and audio codecs are ordinary components in the new tables. Giving SEG6 a second meaning now would create two places for the same thing.

### 6.3 Growing

Adding a component never moves existing bytes.

1. Append the new blob at a page boundary. Flush to disk.
2. Append a new directory that includes the new component, the recomputed Tag Record and a ledger entry. Flush.
3. Write the locator slot that is not current, with generation plus one and the new directory's digest. Flush.

Rules for the slots **[P]**: (a) slot A and slot B lie in different 512-byte sectors of page 0, neither in the sector that holds bytes 0 to 175, and a commit writes exactly one slot's sector and nothing else in page 0. This limits damage only on devices that write 512 bytes atomically; on devices with 4096-byte physical sectors a torn write can damage all of page 0 **[K]**, so the directory also keeps a copy of the 176-byte legacy header and `repair` can rebuild page 0 from the newest directory found by scanning the blob area, and crash-injection tests include a torn write of the whole of page 0 (`UNX-CON-03`); (b) each slot ends with its own digest, and a slot whose digest fails is treated as absent; (c) the reader requires the locator's generation to equal the directory's; (d) the legacy root field is written once at creation and never rewritten in place, so a commit never touches the legacy header.

Reader decision table **[P]**: two valid slots, use the higher generation whose directory verifies, else the other; one valid slot, use it and report "recovered from an interrupted write"; no valid slot while SEG0 carries the profile marker, report "extension lost" and open nothing from the extension.

If the process dies at any step, the reader finds the highest-generation locator whose directory digest verifies and uses it. The next append starts after the highest byte referenced by either valid slot's directory, never merely after the current one; anything beyond that is a leftover. Only one writer may work on a file **[P]**: the writer takes an exclusive lock on the file for the whole of steps 1 to 3 and re-reads both locator slots after taking it; if the lock cannot be taken the operation fails with "file is in use". Readers take a shared lock while they hold extents open. Network file systems where locks are unreliable are documented as unsupported for in-place growth; compose there writes a new file. **Known limit [P]:** an older generation that is still in the file, or an older copy of the whole file, verifies exactly like the current one, including its signature. A file cannot prove by itself that it is the newest version. Rollback and freeze are therefore detected outside the file: the component store records the highest generation and root it has seen for each file identifier (the static key in SEG0) and reports "older than last seen" when a known file comes back with a lower generation. A reader that falls back to the lower slot always says so. Signed updates state the generation they replace. The `.nexus` writer never changes a live file: it writes a temporary file, syncs it and renames it **[R]**. Appending cannot do that, so this protocol is new and has its own risk: step 3 rewrites part of page 0 in place. Its safety rests on the slot rules above and on crash-injection tests at every step, including a torn write inside a slot (`UNX-CON-03`). "Flush" in every step means a flush to the storage device (`sync_all` or the platform's full-flush call), not a buffer flush. Whole-file writes also flush the parent directory after the rename, which the current writer does not do **[R]**. **[P]**

Creating a file and compacting one are whole-file operations and keep the existing rule: write a sibling temporary file, flush, rename atomically.

### 6.4 Removing, replacing, compacting

- Removing a component writes a new directory without it and a ledger entry. The bytes stay in the file until compaction.
- Replacing is a removal plus an addition in one generation.
- Compaction rewrites the file without unreferenced bytes. It needs free space equal to the compacted size.
- Rolling back is itself a change and gets a new generation **[P]**: the writer appends a new directory whose component, binding and pipeline tables equal those of the target generation, whose ledger keeps every earlier entry and adds "rolled back to generation N", and commits it with generation plus one. No locator ever points backwards and no ledger entry is dropped. **[R]** The existing `rollback_to_generation` of the cell allocation table works differently: it deletes cells and growth events newer than the target, does not bring back cells removed by unlearning, and is exercised only by unit tests. **[P]** The component-level rollback is therefore a new, non-destructive operation, and `UNX-INV-06` keeps the cell-level function's current results for native ternary components and promises no more.

**Honesty note on removal.** Until compaction, removed bytes are still on disk and recoverable. The interface must say "removed from use" and not "deleted" or "unlearned". For native cell-major components, `surgical_unlearn_by_lineage` **[R]** removes cells from the active table; the same caveat applies to the bytes, and removing cells is not proof that a model no longer reproduces what it learned from them.

### 6.5 Integrity

Today the root field is written and never checked **[R]** (`UNX-GAP-03`). For profile 2.1:

- Each blob has a SHA-256 digest of its whole content and a hash tree over fixed-size chunks, so a range can be verified without hashing the whole blob. This also makes downloads resumable and verifiable piece by piece. **[P]** The tree follows RFC 6962, section 2.1 **[L]** (2026-11-24): leaf = SHA-256(0x00 ‖ chunk), node = SHA-256(0x01 ‖ left ‖ right), an unpaired node is promoted, never duplicated, and the empty blob has the root SHA-256 of the empty string. The existing `compute_cells_merkle_root` **[R]** is not reused, because it duplicates an unpaired node and returns zeros for an empty list. The directory records blob length, chunk size (a power of two between 64 KiB and 16 MiB) and tree root together, and a reader checks that the chunk count matches. The leaf hashes are stored as a blob of their own, so one range is verified by reading its leaves and recomputing the path.
- The directory lists the digests of all blobs, and the offset, length and digest of each legacy segment plus the mask byte. A 2.1 reader compares these with page 0 and refuses the file on any difference. It also requires every byte of page 0 outside the 176-byte legacy header and the two locator slots to be zero, and every padding byte up to the next page boundary after a segment or blob to be zero; a 2.1 writer zero-fills them. Not covered by the root, by design: the two locator slots (they select the directory), the legacy root field, and bytes after the current directory. **[P]**
- The **root** is the SHA-256 of the directory bytes as stored. Verifying it shows that the file is self-consistent: it detects accidental damage to anything the directory lists. It does not show who made the file, because whoever alters a blob can recompute every digest. Deliberate change is detected only by a signature from a key the user trusts (section 6.6) or by a root recorded outside the file in the component store. The interface therefore shows three integrity states, never one: "not covered" (plain v2), "self-consistent, unsigned" and "signed by" a named key. **[P]**
- The reader verifies the directory before trusting any offset in it, and verifies a blob range before handing it to a parser or backend. A mismatch stops the load with a clear error.
- If an old tool rewrites a 2.1 file, page 0 beyond byte 47 is rebuilt: the seven padding bytes and everything after byte 175 are zeroed, offsets are recomputed, and all bytes outside the eight legacy segments are dropped **[R]**. SEG0 to SEG7, the mask and the root field are carried over unchanged **[R]**. **[P]** Detection therefore rests on a static key in SEG0, written once at creation: `nxm_profile` with the profile version and a random file identifier. It never carries a directory digest, because the directory records SEG0's own digest and SEG0 is never rewritten. A new reader that finds the key but no valid locator reports "extension lost". The root value alone cannot signal this, because the current reader never checks it and legacy files hold arbitrary roots **[R]**. A hint in the padding bytes would not survive an old writer either. This detects accidents, not attacks: someone who also removes the SEG0 key leaves a valid plain v2 file, and nothing inside it can show that it was once a signed composite. Downgrade is detected outside the file: the component store records, per file identifier, the highest generation, the root and the signer it has seen, and reports "was signed, now unsigned" or "extension removed" when a known file comes back weaker. A "require signature" policy refuses unsigned files outright.
- For plain v2 files the root keeps today's meaning: an unverified value. Their integrity state is reported as "not covered".
- Linked blobs **[P]**: the runtime opens the linked file once, without following a final link out of the approved root, checks on the open handle that it is a regular file of the recorded size, and verifies it through that handle (the whole digest on import, each chunk against the hash tree as it is read afterwards). A backend receives that handle, or a read-only copy-on-write clone made from it, never the path. Size, modification time and file identity are only a hint for skipping a full re-hash in the store's cache, never proof. Files inside the component store are made read-only on import. A missing or changed linked file sets the component to `missing` or `changed`, and nothing is loaded from it.

Parity for repair (`compute_neural_raid_xor_parity` **[R]**) can be offered per blob as an optional section. Parity repairs accidental damage. It is not a security control.

### 6.6 Signatures

- A signature is computed over a fixed structure, not over the bare root **[P]**: the ASCII label `nxm-composite-signature-v1`, the algorithm identifier, the key identifier, the profile version, the generation number and the root. A verifier rebuilds this structure itself and accepts only algorithm identifiers on its own allow-list. Signatures live in a signature block outside the directory (section 6.1). Removing the signature block leaves a self-consistent unsigned file; that downgrade is caught by policy and by the store's record of what it saw before (section 6.5), not by the file. Verification happens before any component is opened.
- An algorithm identifier is stored with every signature, so algorithms can be added and retired.
- Default, decided by the owner on 2026-11-24 (`UNX-D4`): ECDSA with P-256 and SHA-256, which is on the project's approved list. An earlier brainstorm names Ed25519 for SEG0 **[R]**; it is not used unless the owner later says yes explicitly. A post-quantum signature can be added later through the same identifier, which matters for model files expected to be trusted for many years.
- - Each growth step by a different party adds a signature over the new root. That signature vouches for the whole directory of that generation, including every earlier component. An earlier party's signature covers only its own generation's root, so each ledger entry stores that generation's root, signer key id and signature, and a reader can check each of them only while that generation's directory bytes are still present. Compaction keeps the directory bytes of every signed generation (they are small) unless the user asks to drop history, and after such a drop the interface shows earlier signers as "claimed, not verifiable". **[P]**
- Private keys are never stored in a model file, in the repository or in logs. Key handling is on page 08.
- Unsigned files remain usable. They are labelled unsigned, and policy can restrict what unsigned content may do.

### 6.9 Relation to external signing and packaging (`UNX-SEC-16`, 2026-11-26)

The composite signature form is decided here once, against the four external
packaging and signing conventions a model folder may carry today. The
comparison below is the record the security plan points to.

**OpenSSF Model Signing (OMS, sigstore/model-transparency).** Signs a model
directory as one detached Sigstore bundle: a DSSE envelope holding an
in-toto statement (predicate `https://model_signing/signature/v1.0`) over a
manifest of per-file (or file-shard) SHA-256 digests. The same bundle format
covers four trust models: Sigstore keyless (an OIDC identity certified by
Fulcio and logged in Rekor), a bare public key, an X.509 certificate chain,
and PKCS#11 hardware keys. Verification only means something when the
expected identity and issuer (keyless) or public key (key-based) is pinned
by the verifier, not taken from the bundle. **Decisions:** (1) an upstream
OMS signature found beside a source folder is verified when its manifest can
be checked against the files present and is then **kept as provenance
evidence** on the components it covered (`UNX-SR-06` already says this for
model folders; it is restated here as the composite-level rule); it never
makes NEXUS trust the signer unless that key or identity is in the user's
local trust list. (2) The **composite signature does not use the OMS/DSSE
manifest form**: the in-file signature block (section 6.6) must verify
offline against a local key, cover the directory root *and the generation*
(rollback detection, section 6.5), and live inside the file; DSSE bundles
are detached, identity-oriented and, in their default flow, depend on
online transparency infrastructure this format cannot assume. (3) A
composite **export may carry an additional OMS bundle** as provenance for
consumers whose pipelines expect one; that bundle is additive, optional and
never the integrity anchor of the composite.

**DDUF (Diffusers' Diffusion Unified Format).** A single-file diffusion
package: ZIP64, entries stored uncompressed for mmap loading, a mandatory
`model_index.json` at the root, one directory per component with exactly one
config JSON each, no nested directories, only `.json`/`.safetensors`/`.model`/
`.txt` entries, immutable by design and readable over HTTP range requests.
It has **no signature or digest-of-itself story**. **Comparison:** DDUF is
the closest single-file analogue to a packed composite, and its
component-directory layout maps naturally onto Option A's components and
bindings. It lacks everything section 6 adds: no in-file digests or root, no
ledger or generations, no rollback, no signatures, no linked-store mode.
**Decision:** DDUF is an **import-only packing kind** (a page 02, section
3.9 kind): import maps its component directories onto composite components
with digests taken from the unpacked bytes, its ZIP shape is subject to the
same end-record window rules as every ZIP-based checkpoint (section 5), and
NEXUS never writes DDUF. Absent a signature it lands in the ordinary
integrity states ("not covered", per section 6.5).

**Kitfile / ModelKit (KitOps) and OCI model artifacts.** A ModelKit is an
OCI 1.1 artifact whose manifest separates model weights, datasets, code and
docs into content-addressed gzip layers described by a Kitfile (YAML);
signing is Cosign (key or keyless OIDC) with optional Rekor logging, and the
registry's digest addressing gives tamper evidence on pull. ORAS-built OCI
artifacts are the same idea at a lower level. **Comparison:** this is
*distribution* packaging: strong on transport (registry infrastructure,
layer deduplication, existing signing) and weak as a *runtime* container -
it has no in-file growth protocol or ledger, requires a registry (and, for
keyless signing, online OIDC) to be useful, and gzip layers defeat the
mmap discipline of section 6.8. **Decision:** OCI artifacts are a
**transport source**: a ModelKit pull unpacks into the linked store with
every blob keeping its digest (the store's digest checks then apply as to
any source, `UNX-DET-10` order), any Cosign or OMS signature on the artifact
is recorded as provenance evidence, and the composite itself remains one
`.nxm`. NEXUS neither requires a registry nor produces OCI artifacts; a
user who wants both may push an exported composite as a blob with a
signature block that survives the round trip byte for byte.

**Summary of what carries over.** From OMS: the per-file manifest idea and
the rule that a signature is only provenance until its signer is trusted
locally. From DDUF: the one-config-JSON-per-component discipline (already
section 6.1's bindings) and immutability as the default. From OCI: digest
addressing everywhere (already the store's rule) and layer-style dedup,
which the linked store provides without a registry. What NEXUS keeps for
itself: the in-file signature block over root and generation, because none
of the four covers rollback detection and offline local trust in one file.

### 6.7 Confidentiality

The `encrypted_segments_mask` byte exists and no encryption is implemented **[R]**. This plan does not add encryption in its first phases. When it is added, it should be authenticated encryption per chunk, not per blob (one AES-GCM message is limited to 2^39 - 256 bits, about 64 GiB, below the blob sizes this plan targets **[L]**, NIST SP 800-38D, 2026-11-24), with the chunk index, a final-chunk flag and the blob digest as associated data, and keys kept outside the file, designed as its own task with its own review. The mask is stored and returned by the inspect route, no code acts on it, and an existing unit test round-trips a non-zero mask (`0b1001_0000`) over plaintext segments **[R]**. **[P]** Until encryption exists, NEXUS writers always write zero. A plain v2 file with a non-zero mask is still parsed with the same eight segments (`UNX-INV-02`); the response gains a warning that the mask is set, encryption is not supported and the segments were read as plaintext. No capability is derived from a flagged segment without that warning. Only a file that declares the 2.1 profile is refused when its mask is non-zero, and a difference between the mask in page 0 and the mask recorded in the directory is an integrity failure.

### 6.8 Large files

Inspection today reads the whole file and refuses anything above 64 MiB **[R]** (`UNX-GAP-04`). A composite reader must:

- read page 0, then the directory, each with a size cap, and nothing else until a component is requested;
- map or range-read blob extents instead of copying them to the heap, under these rules **[P]**: metadata (page 0, the directory, any third-party header or tensor table) is always copied into owned memory with a size cap before it is parsed, never parsed from a mapping; only weight payloads are mapped, read-only; the file is opened so that other processes cannot write it where the platform allows (deny-write sharing on Windows, an advisory lock plus read-only store files elsewhere); a length or offset read from a mapping is never reused without re-checking; the trusted runtime does not map files outside the store, a helper backend does that; and a fault on a truncated mapping ends the backend, not the runtime (`UNX-SR-19`);
- never hold more than one bounded metadata structure per file in memory during a library scan.

An old reader meeting a large 2.1 file fails with its size-cap error. That is acceptable: it fails closed, and old readers could not execute `.nxm` content anyway **[R]**.

---

## 7. Worked examples

Illustrative directory fragments. Digests shortened.

### 7.1 Vision chat, linked

```json
{
  "components": [
    { "id": "c-llm", "roles": ["llm", "tokenizer", "chat-template"],
      "encoding": "passthrough/gguf", "blob": "sha256:aaaa", "storage": "linked" },
    { "id": "c-proj", "roles": ["mm-projector", "vision-encoder"],
      "encoding": "passthrough/gguf", "blob": "sha256:bbbb", "storage": "linked" }
  ],
  "bindings": [
    { "from": "c-proj.embeddings", "to": "c-llm.input-embeddings",
      "checks": ["width-equal", "family-match"] }
  ],
  "pipelines": [
    { "capability": "image-text-to-text", "steps": ["c-proj", "c-llm"] }
  ]
}
```

Capabilities: `text-generation`, `image-text-to-text`; feature `vision`.

### 7.2 Image kit from an all-in-one checkpoint, with views

```json
{
  "components": [
    { "id": "c-unet", "roles": ["denoiser-unet"], "view": { "blob": "sha256:cccc", "prefix": "model.diffusion_model." } },
    { "id": "c-vae",  "roles": ["vae"],           "view": { "blob": "sha256:cccc", "prefix": "first_stage_model." } },
    { "id": "c-te",   "roles": ["text-encoder"],  "view": { "blob": "sha256:cccc", "prefix": "cond_stage_model." } },
    { "id": "c-style", "roles": ["lora"], "blob": "sha256:dddd" },
    { "id": "c-depth", "roles": ["controlnet"], "blob": "sha256:eeee" },
    { "id": "c-up",    "roles": ["upscaler"], "blob": "sha256:ffff" }
  ]
}
```

Capabilities: `text-to-image`, `image-to-image`, inpainting through the sampler, `control:depth`, `image-to-image/super-resolution`. One checkpoint blob, three views, no bytes copied.

### 7.3 Growing into a voice assistant

| Generation | Change | Capability diff recorded in the ledger |
|---|---|---|
| 1 | Add a language model | plus `text-generation` |
| 2 | Add a speech recogniser | plus `automatic-speech-recognition` |
| 3 | Add a speech synthesiser with a voice pack | plus `text-to-speech`, plus `nx:voice-chat` (cascade) |
| 4 | Add the image kit of 7.2 | plus `text-to-image`, `image-to-image` |
| 5 | Remove the voice pack | `text-to-speech` becomes incomplete: missing `voice-pack`; `nx:voice-chat` becomes incomplete |
| 6 | Roll back to generation 4 (written as a new generation) | Capabilities of generation 4 restored; the ledger keeps generation 5 |

At generation 4 the record lists text, speech and image capabilities. It does not list `any-to-any`: the parts are a cascade of separate models, not one jointly trained component (page 03, section 9.2).

---

## 8. Loading only what is needed

- A request names a capability. The runtime resolves the pipeline, then opens only those components.
- Components compete for memory. The placement policy is the existing three-tier idea **[R]**: accelerator memory, main memory, disk. Components are loaded on demand and the least recently used one is evicted first, with the option to pin.
- Switching between a language model and an image model on one GPU is the common case. Other tools handle it with automatic offloading and memory budgets **[L]** (page 06: ComfyUI, LocalAI). NEXUS needs the same, under the existing resource governor.
- The "fits on this machine" verdict is computed per component and per pipeline from header sizes, using the device tuner's approach **[R]**. It is an estimate and is labelled as one.

---

## 9. Backward compatibility matrix

| Reader | `.nexus` v1 file | `.nxm` v2 file (today's) | `.nxm` 2.1 composite |
|---|---|---|---|
| **Today's runtime (`nexus-runtime 0.1.0`, milestone label v2.9.0, commit `9143454`)** | Runs **[R]** | Inspects up to 64 MiB, refuses text generation by file extension **[R]** | **[R]** Up to 64 MiB: sees eight valid segments and nothing else; `/v1/nexus/format/verify` reports the constant capability strings. Above 64 MiB (any packed composite with real weights): the file is silently left out of `/nexus/models/list`, appears in `/api/tags` with family `unknown` and an empty digest, and inspect and verify return an error. No component is executed. |
| **Future runtime** | Runs exactly as before (`UNX-INV-01`) | Same eight segments byte for byte (`UNX-INV-02`); a Tag Record is derived from what the segments prove; integrity reported as "not covered" | Full support |

| Writer | Effect on a 2.1 file |
|---|---|
| Today's v2 writer re-serialising a parsed container | **[R]** Extension, gaps and trailing bytes dropped; SEG0 to SEG7, the mask and the root carried over. No shipped code path rewrites an `.nxm` on disk today; the verify route re-serialises in memory only and would report a 2.1 file as `ok` with `roundtrip_bytes` smaller than `file_size_bytes`. **[P]** New readers detect the loss through the SEG0 profile key (section 6.5). Documented as not extension-preserving. |
| Future writer | Preserves every section it does not understand, or refuses to write |

**Relationship to `.nexus` v1.** A v1 file can be a component as it is, linked or packed, with encoding `passthrough/nexus-v1`, and is executed by the existing text runtime without any change. The first useful composite can therefore be "an existing `.nexus` model plus a projector plus a speech model", with the v1 file untouched. The v1 specification is not modified by this plan.

**No lock-in.** `unpack` writes any packed passthrough component back out with its original digest. A linked component was never taken in.

---

## 10. Interop summary

| Question | Answer |
|---|---|
| Can a GGUF, safetensors or ONNX file be used without conversion? | Yes, as a linked or packed passthrough component, run by a backend that understands it. |
| Does NEXUS change those bytes? | No. Passthrough is bit for bit. |
| Can a composite be turned back into separate files? | Yes, see above. |
| Can other tools read a composite? | They can read the linked originals directly. A packed composite needs NEXUS, or `unpack`. |
| Can a Hub repository or an Ollama model become a composite? | Yes: each recognised file becomes a component, and the folder layout or manifest supplies the bindings (page 04, section 4.1). |

---

## 11. Which existing `.nxm` mechanisms apply to which components

This is the heart of "keep everything the current `.nxm` does". Legend: **A** applies as it is, because it works on bytes or components, whatever the numbers mean. **M** plausible, must be measured before it is offered. **R** research, expect quality loss without training. **N** not applicable.

| Mechanism (evidence label per row) | Language models | Text, vision and audio encoders | Projectors and adapters | Diffusion transformers | Convolutional denoisers | Autoencoders, vocoders, upscalers | Speech recognisers |
|---|---|---|---|---|---|---|---|
| Page alignment, memory mapping | A | A | A | A | A | A | A |
| Per-cell digests and a Merkle helper **[R]**; hash tree over all blobs and a verified root **[P]** (section 6.5: today the root is written and never checked) | A once built | A once built | A once built | A once built | A once built | A once built | A once built |
| XOR parity repair | A | A | A | A | A | A | A |
| Cell-level growth log **[R]**, unit tests only; component-level ledger and rollback **[P]** | A | A | A | A | A | A | A |
| Three-tier placement **[R]**: the struct exists and the runtime does not use it | A | A | A | A | A | A | A |
| Copy-on-write adapter ring | A | M | N | M | M | N | M |
| Cell-major tiling of feed-forward blocks | A for native ternary models | M | N | M | N | N | M |
| Cell mitosis, unlearning by lineage | A for native cell-major models | R | N | R | N | N | R |
| Ternary encoding | R without training-aware quantisation. **[R]** The repository states two different typical per-matrix cosine figures and records no measurement on a real model: about 0.78 to 0.85 (`docs/specs/nexus-format.md`) and above 0.90 for well-conditioned layers (`docs/track2/weight-compiler.md`). Both are unverified until `UNX-P7` | R | N | R | R | N for now | R |
| Sparse ternary blocks, fast Walsh-Hadamard transform | As ternary | R | N | R | R | N | R |
| Sliced execution | A for native components | R | N | R | N | N | R |
| Matryoshka fractional cells | R | M for embedders trained for truncation | N | R | N | N | R |
| State templates | State-space models only | N | N | N | N | N | N |
| Engram index | A | N | N | N | N | N | N |
| Verifier and grammar contracts | A for text output | N | N | Needs an equivalent "output contract": size, duration, required safety checker | same | N | A for transcripts |
| Four execution modes | A | N | N | N | N | N | N |

Reading the table:

1. Everything that is about **bytes and components** carries over at once. That is most of what makes `.nxm` a trustworthy container.
2. Everything that is about **low-bit numbers** is unproven outside text decoders, and already costly inside them without training **[R]**. Image, audio and video decoders are known to show visible or audible damage from aggressive quantisation **[K]**. They start as passthrough components at their original precision.
3. The honest route to native non-text components is a measured study per component kind, with a go or no-go gate (phase `UNX-P7`).
4. The four execution modes stay what they are. A passthrough component is not a fifth mode; it is a component run by a backend, tagged `exec:passthrough`.
5. An **A** means the mechanism can apply to such components in principle; the label in the first column says what exists today. In the language-model column it means the mechanism is defined for such models in this repository. How far each one has been proven on real models is a separate matter, set out on page 01, section 2.
6. **With production in scope [P].** The **R** cells for ternary encoding are the ones a training-aware route could change: quantisation-aware training or distillation into the ternary layout is study `UNX-RSH-09` in `UNX-P7`. The mitosis row is unchanged (A only for native cell-major models, R or N elsewhere): mitosis creates a child with zero output scale that no code trains **[R]** (`crates/nexus-ollama/src/safetensors_nx.rs:659-668`). Adapters produced in `UNX-P9` are passthrough components; they do not change the copy-on-write adapter ring row, which is an opaque byte slot today **[R]** (`safetensors_nx.rs:893, 909`).

---

## 12. Open questions for the specification task

1. Canonical encoding of the directory: the fixed JSON form of section 6.1 as proposed, or a binary form. JSON matches the rest of the project and is inspectable; hashing the stored bytes means the canonical form is checked, never recomputed.
2. Exact offsets of the two locator slots in page 0. **[R]** The seven padding bytes are written as zero by today's writer and are not read by today's reader, so a profile hint there does not survive an old-tool rewrite; the durable profile marker belongs in SEG0 (section 6.5).
3. Chunk size for the hash tree: a trade-off between tree size and verification granularity.
4. Whether views may span more than one prefix, and how a view's identity is defined when the underlying blob is re-quantised.
5. How path hints for linked blobs are stored so that they help on the same machine but leak nothing when a file is shared: relative to a named root, never absolute (page 08).
6. Whether the ledger stores full capability diffs or only the generation's root and recomputes diffs on demand.
7. Limits. The specification fixes at least these, and a reader refuses a file that breaks any **[P]**: directory size (proposal: 16 MiB); counts of blobs, components, bindings, pipelines, steps per pipeline, roles per component, prefixes per view, ledger entries, licences and signatures; the length of every string; nesting depth. For every in-file extent, including the directory's own: offset and length parsed as unsigned 64-bit with checked addition; offset a multiple of 4096 and at least the end of the last legacy segment; end not beyond the file length read from the open handle; no overlap with page 0, any legacy segment, the directory, the signature block or any other extent; no two blob rows with the same digest. The locator's directory offset and length obey the same rules before the directory is read, and the length is checked against the cap before allocation.
8. How a native text component in the legacy segments and the same model as a row in the component table refer to each other.
9. **Identity and location [P]** (review F-G05). Path hints and offsets change when a linked file moves or the file is compacted, although no model byte changed. Proposal: the directory has an identity part (digests, sizes, roles, bindings, tags, defaults) and a location part (path hints, storage mode, offsets). The signature covers a separate identity root over the identity part only; the directory digest still covers both. Relinking and compaction then keep the identity root and every signature. The specification must decide whether this replaces or adds to the single root of section 6.5.
10. **Run defaults [P]** (review F-G29). A `defaults` record per component and per composite: system prompt, sampling or generation parameters, template choice and recommended settings, each with its source (GGUF `general.sampling.*` keys, an Ollama `params` layer, a model card, the user). Precedence: the user's choice, then the composite, then the component, then the backend. A system prompt from a file is untrusted text and is shown to the user on import (`UNX-SR-10`).
11. A per-component segment table, so that a later profile can hold more than one native component (see section 6.2).
12. **Production records [P].** The limits for the `productions` section; whether a large training configuration or evaluation report is always a blob; and how a record refers to a dataset that stays outside the file (by digest and licence only, never by path) (`UNX-CON-17`).

---

## 13. Sources

- Repository, commit `9143454`: `crates/nexus-ollama/src/safetensors_nx.rs`, `crates/nexus-ollama/src/nexus_format.rs`, `crates/nexus-runtime/src/server.rs`.
- [`../../specs/nexus-format.md`](../../specs/nexus-format.md), [`../../track2/unified-nxm-format-consolidation-plan.md`](../../track2/unified-nxm-format-consolidation-plan.md), [`../../track2/universal-model-design.md`](../../track2/universal-model-design.md), [`../../track2/fourth-mode-and-nextgen-format-brainstorm.md`](../../track2/fourth-mode-and-nextgen-format-brainstorm.md).
- Pages 01 to 04 of this folder.
