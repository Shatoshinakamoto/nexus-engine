# Convert PyTorch checkpoints

## 1. Overview

A model that exists only as a PyTorch file can be converted like any other model. In NEXUS Desktop, open **Models**,
choose the file or folder and press **Convert**. Before 2026-12-26 the desktop offered these files, but the job refused them
with "unrecognized model file format".

Accepted sources:

- `pytorch_model.bin`, or a file that ends in `.bin`, `.pt`, `.pth` or `.ckpt`
- the index of a split checkpoint, `pytorch_model.bin.index.json`
- a model folder that holds one of them and no safetensors files

A GGUF file that ends in `.bin` is recognised by its first bytes and converted directly, as before.

## 2. How it works

```mermaid
flowchart LR
  A[PyTorch checkpoint] --> B[sandboxed converter]
  B --> C[private folder with safetensors<br/>and copies of config and tokenizer]
  C --> D[normal conversion]
  D --> E[.nexus / .nxm model]
  C -.removed when the job ends.-> F[ ]
```

`crates/nexus-runtime/src/torch_source.rs` does the first step, for the desktop job and for `POST /nexus/models/convert`.
The lineage record of the new model names the checkpoint and the input format `pytorch`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A PyTorch file is a pickle, and a pickle can carry code | Only the sandboxed converter opens it: no network, no other files, bounded memory and time. The runtime itself only hashes the file | CWE-502, NIST SC-39 |
| A replaced converter program | Its SHA-256 is pinned; another program is refused | CWE-494 |
| An index that names files elsewhere | Part names must be plain file names | CWE-22 |
| Full disk | The free space is checked first, and 2 GiB stay free | CWE-400 |
| Copies left behind | The private folder is removed on success and on every error | CWE-459 |
| Paths in messages | Messages hold file names, never folders | CWE-209 |

## 4. How to use it

```bash
curl -s localhost:11436/nexus/models/convert -H 'content-type: application/json' \
  -d '{"source": "/models/my-model", "output_name": "my-model", "policy": "q8_0"}'
```

The folder needs the usual Hugging Face files beside the weights, such as `config.json` and `tokenizer.json`.

## 5. Dependencies

No new package. The step needs the program `nexus-s2-converter`, which ships beside the runtime
([`NEXUS_SANDBOXED_CONVERTER_BIN`](../configuration/environment-variables.md)).

## 6. Limitations and known risks

- The copy needs about as much free disk space as the checkpoint, plus 2 GiB.
- A checkpoint that holds anything besides plain weights is refused by the converter.
- Where the operating system offers no sandbox that the converter supports, the conversion is refused.

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `... (nexus-s2-converter) is not installed beside the runtime` | Install the whole NEXUS package, or set `NEXUS_SANDBOXED_CONVERTER_BIN`. |
| `... MiB of free disk space are needed and ... MiB are free` | Free that space, or move the model folder to a larger drive. |
| `the file ... is missing` | Download that part of the checkpoint into the same folder. |

## 8. Test evidence

`cargo test -p nexus-runtime --test convert_pytorch_source` builds a small checkpoint, converts it over HTTP, checks the
model and its lineage, and checks that no copy is left.
