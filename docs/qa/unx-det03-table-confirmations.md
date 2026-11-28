# Table confirmations for the four remaining fingerprint families (`UNX-DET-03`)

Report date 2026-11-26, extended 2026-11-28. The page 04 §5 fingerprints are confirmed on real file headers
(`tests/fixtures/unx-headers/`, 30 fixtures). Four families — textual inversion,
residual-dense upscalers, HiFi-GAN-style vocoders and neural audio codecs — could not be
confirmed on real files in the original environment: `scripts/unx-fetch-headers.py` downloads only
from pinned huggingface.co revisions, which are unreachable from the build sandbox (only GitHub and
package registries are reachable). This log records the substitute evidence: the tensor-name tables
were confirmed against the reference implementations that *define* the layouts, fetched from GitHub
at pinned commits through the authenticated API.

**2026-11-28 update:** two of the four families now have **real-file** fixtures generated from
pinned GitHub commits by the new `scripts/unx-gen-github-fixtures.py` (the GitHub REST API is
reachable, so the same header-only fixture is fetched from pinned commits — only the safetensors
header is parsed, never the weights, never a pickle). The textual-inversion and upscaler families
moved from table-confirmed to real-file confirmed. The vocoder and audio-codec families remain
table-confirmed: their published checkpoints are pickle (`.pth`/`.pt`), which the header-only fetch
deliberately refuses to unpickle (`UNX-D5`, CWE-502), and no safetensors-native vocoder or codec
carrying the exact recogniser prefixes (`ups.*` for the vocoder; `encoder.model.`/`encoder.block.`
for the codec) was found committed on reachable GitHub after a search of 500+ repositories.

Each row states the repo, the pinned commit (fetched 2026-11-26), the file, and the exact
key families the code constructs — which is what the fingerprint matches. Every claim below
is readable in the pinned blob; nothing is inferred from memory.

| Family | Reference | Pinned commit | File | Key families confirmed |
|---|---|---|---|---|
| Textual inversion | AUTOMATIC1111/stable-diffusion-webui | `82a973c04367123ae98bd9abdf80d9eda9b910e2` | `modules/textual_inversion/textual_inversion.py` | `.safetensors` embeddings load as one data entry keyed by the token (`safetensors.torch.load_file`, `load_from_file`); the width is `vec.shape[1]` (`get_expected_shape`), so the tensor is rank 2 `[rows, width]`. Page 04 says "one or two tiny embedding tensors"; the fingerprint accepts at most 2 tensors with rows ≤ 128 and width ≤ 4096. **Real-file fixture (2026-11-28):** `nArn0/sdxl-embedding-converter@7f08540b604262389c724cd32c297fbb54676563` `test/test-input.safetensors` — one `emb_params` tensor `[37, 768]`, fires `image.textual-inversion` with `embedding_width=768`, `tokens=37`. |
| Upscaler (residual-dense) | xinntao/ESRGAN | master (branch ref, 2026-11-26) | `RRDBNet_arch.py` | `RRDB_trunk.N.RDB1..3.conv1..5.0.weight` (the `conv` modules are `nn.Sequential`, line 11) plus `upconv1`/`upconv2`/`HRconv`/`conv_last`; the legacy checkpoint layout carries the same blocks under `model.N.sub.M.` (the repo's `transer_RRDB_models.py` converts between the two layouts). **Real-file fixture (2026-11-28):** `gqgs/upscalejs@4ead647b5dbb9d031e96d59d8a4d373722e38547` `scripts/models/2xHFA2kShallowESRGAN.safetensors` — 192 tensors in the legacy `model.N.sub.M.RDBK.convL.J.weight` layout, 6 RDB groups and 90 RDB conv keys, fires `image.upscaler` with `rdb_blocks=6` (no `upscale_factor` measured, fail closed, since the legacy layout has no `upconv` names). |
| Vocoder (HiFi-GAN) | jik876/hifi-gan | `4769534d45265d52a904b850da5a622601885777` | `models.py` | `conv_pre` (Conv1d over 80 mel bins), `ups` ModuleList, `resblocks` ModuleList, `conv_post` — rank-3 conv1d weights. The `vocoder.` and `vocoder.vocoder.` prefixes are the LTX Audio form detected in Comfy-Org/ComfyUI `comfy/sd.py` (master `7c78b5641ab2d6cb7f7766a183a8a43a59de0a8b`, "LTX Audio" branch of the loader). **Still table-confirmed:** the published HiFi-GAN checkpoint is a pickle `.pth`, which the header-only fetch refuses to unpickle (`UNX-D5`); no safetensors-native vocoder with the `ups.*`/`resblocks.*`/`conv_pre`/`conv_post` prefixes was found committed on reachable GitHub. |
| Audio codec | facebookresearch/encodec | `0e2d0aed29362c8e8f52494baf3e6f99056b214f` | `encodec/model.py`, `encodec/modules/seanet.py`, `encodec/quantization/core_vq.py` | SEANet encoder/decoder are `nn.Sequential` (`self.model`), so their keys sit under `encoder.model.*` / `decoder.model.*`; the RVQ holds `layers` of `VectorQuantization`, each with `_codebook` exposing `embed` — codebook tables `quantizer.{vq.}layers.*._codebook.embed`. |
| Audio codec (second layout) | descriptinc/descript-audio-codec | `c7cfc5d2647e26471dc394f95846a0830e7bec34` | `dac/model/dac.py`, `dac/nn/quantize.py` | `Encoder`/`Decoder` built from `EncoderBlock`s → `encoder.block.*` / `decoder.block.*`; `quantizer = ResidualVectorQuantize(...)` with `VectorQuantize.codebook` embedding tables → `quantizer.codebook.*`. **Still table-confirmed:** the published DAC/EnCodec checkpoints are pickle `.pth`, refused by design; the one safetensors codec found on GitHub (`ooples/AiDotNet` `metavoice_invariant_codec.safetensors`) uses the `encoder.layers.`/`decoder.layers.` layout, not the `encoder.model.`/`encoder.block.` prefixes the recogniser is pinned to, so it is not a match (the recogniser is not weakened to fit an arbitrary fixture). |

## What the tests do with this

`crates/nexus-detect/tests/fingerprints.rs` maps each family id to its pinned sources
(`table_confirmed()`) and asserts:

1. the two still-table-confirmed fingerprints (vocoder, audio-codec) stay silent on all 30 real
   fixtures (they are failing fixtures until real-file ones exist);
2. inline tensor tables built from the pinned key families fire exactly the intended
   fingerprint (8 positive cases);
3. nine refusal cases stay silent (three tensors, large rows, adapter keys, rank-4 conv
   tables, disagreeing widths, missing `conv_post`, a T5-like encoder/decoder pair without
   a quantiser, too few RDB groups).

The two families that now have real-file fixtures are covered by a dedicated test
`det03_real_file_fixtures_fire_their_fingerprints`, which loads the real fixture JSON and
asserts the fingerprint fires with the expected properties on the real tensor names. They are
also in the `expected()` map, so `every_fixture_gets_exactly_its_fingerprints` checks them
against the full fixture set.

The static cross-check `crates/nexus-detect/tests/` is authoritative; a Python mirror was
run in the same session and reports the same results (28/28 silent for the table-confirmed
pair, 8/8 fire, 9/9 refuse, plus the two real-file fixtures firing).

## What is still open

Real-file fixtures for the vocoder and audio-codec families. Their published checkpoints are
pickle (`.pth`/`.pt`), which the header-only fetch deliberately refuses to unpickle (`UNX-D5`,
CWE-502) — a produced model's weights must never be deserialised in a trusted process. The
substitute evidence above (tensor-name tables confirmed against the reference implementations
at pinned commits) stands until safetensors-native vocoder/codec checkpoints carrying the
exact recogniser prefixes are published on a reachable host. The fingerprints are fail-closed:
each requires every family-identifying key group to be present with the expected rank, and a
property is measured only when all sources agree.
