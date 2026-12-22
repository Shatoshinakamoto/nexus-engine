# `csh_use_check.sh`: community items in use, with real models and a real adapter (CSH-46, CSH-48, CSH-60)

`scripts/real/csh_use_check.sh` starts a real `nexus-runtime` and uses, stops and removes installed community items with
the real `nexus share` terminal commands (see [features/community-sharing-hub.md](../features/community-sharing-hub.md),
section 4g). Its main question: does a model with a shared adapter in use answer exactly like the same model with that
adapter merged into its weights by another program? Security references: CWE-22, CWE-59, CWE-306, CWE-345, CWE-352,
CWE-494, CWE-732, CWE-862, NIST CM-11, NIST SI-7.

## Synopsis

```
bash scripts/real/csh_use_check.sh NEXUS_RUNTIME_BIN NEXUS_SHARE_BIN NEXUS_BIN MODEL.gguf ADAPTER_DIR MERGED_DIR
```

Privileges: an ordinary user (never root). No GPU. No network beyond loopback port 18438. Everything is written to a
private temporary folder that is removed on exit; `HOME` and the community folder point into it for the run, so your own
settings, keys, items and models are not touched. The management token is random, made for the run and never printed.

## Arguments

| Name | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `NEXUS_RUNTIME_BIN` | path | required | a built `nexus-runtime`; an optimised one, because the models answer eleven rounds of four questions | the runtime under test | started with `serve` on loopback only |
| `NEXUS_SHARE_BIN` | path | required | a built `nexus-share` | packs, signs and installs the packages with a throwaway key | none |
| `NEXUS_BIN` | path | required | a built `nexus` (`cargo build -p claude-rust-core --bin nexus` inside `claude-rust/`) | the terminal commands under test | gets the token through the environment |
| `MODEL.gguf` | path | required | a small real chat model | the person's own model, and the content of a `model` package | linked or copied, only read; its SHA-256 is compared at the end |
| `ADAPTER_DIR` | path | required | a folder with a real LoRA adapter for that model: `adapter_model.safetensors` with `adapter_config.json`, or one `.gguf` adapter | the item that is used | only read; it is a stranger's file, so its layers and sizes are checked by the runtime |
| `MERGED_DIR` | path | required | the same model in Hugging Face form (`model.safetensors`, `config.json`, `tokenizer.json`, and `tokenizer_config.json` with the model's `chat_template`) with the adapter merged by another program | the yardstick for the answers | linked or copied, only read |

The script takes no flags and reads no settings from the environment. It needs `bash`, `curl`, `python3` (standard
library only) and the usual core utilities (`mktemp`, `sha256sum`, `find`, `diff`, `stat`, `seq`). Free disk space: a
few times the size of the model when the temporary folder is on another drive than the models, else little.

## What it checks

1. **Setup**: the adapter, the model itself (with a licence file), a quorum, a skill with a script and a prompt are
   packed, signed and installed. The runtime then lists five items that nothing uses, each with what it can be used as.
   The merged model must answer at least one of four questions differently from the plain one, else the run stops: it
   would prove nothing.
2. **The adapter**: `nexus share use` fits it to the model. The model's answers (temperature 0, 24 tokens each) are then
   word for word those of the merged model; the SHA-256 of the model file is unchanged; the same holds after a restart of
   the runtime. After `nexus share stop` the first answers are back.
3. **A model from the community**: not served before it is used, then served as `hub--small-model` with the same answers
   as the same file elsewhere. The adapter is used on it too, and the person's own model goes on without it. Stopped, the
   model is gone (404) and the adapter says that its model is gone.
4. **A quorum**: it appears as `hub-release-council-<8 characters>`, marked as a community quorum, with the publisher's
   key in the author line, and is gone when stopped. When the person changed it, it stays, and the answer says so.
5. **A skill**: its files in the skills folder equal those of the package, none is executable. A copy that the person
   changed is moved aside, with the change in it.
6. **Refusals**: no token, another origin, an adapter without a model, a path as a model, an unknown model, a kind without
   a use, an address that is none, an item that is not installed, nothing to stop, a second request while one runs
   (`busy`), and a file that was changed after the install (`files_changed`).
7. **Removal**: after `nexus share remove` for every item, the list, the installed files, the kept listings and the
   working folders are empty, the model answers as at the start, and its file never changed.

## Exit codes and output

- `0` and a last line `PASS`: every check passed. Each check prints `ok <name>`. In between it prints how long the
  adapter took, how many layers it changes, its rank and its strongest change, and the first answer of both models.
- `1`: the first failed check prints `FAIL <name>` with the expected and the actual answer and the end of the runtime's
  log, and the script stops.
- `FAIL the adapter changes none of the answers, ...` is not a product fault: choose an adapter with a clearer effect.

## Examples

```bash
# Basic: build the three programs (the arithmetic optimised), then run.
cargo build --release -p nexus-runtime --bin nexus-runtime -p nexus-share --bin nexus-share
(cd claude-rust && cargo build -p claude-rust-core --bin nexus)
bash scripts/real/csh_use_check.sh target/release/nexus-runtime target/release/nexus-share claude-rust/target/debug/nexus \
  ~/models/smollm2-135m-instruct-f16.gguf ~/adapters/my-lora ~/models/smollm2-with-my-lora

# Common: keep the output.
bash scripts/real/csh_use_check.sh ... | tee csh-use.log

# Advanced: the same with an adapter in llama.cpp's own format (a folder with one .gguf file).
bash scripts/real/csh_use_check.sh target/release/nexus-runtime target/release/nexus-share claude-rust/target/debug/nexus \
  ~/models/smollm2-135m-instruct-f16.gguf ~/adapters/my-gguf-lora ~/models/smollm2-with-my-lora
```

The merged copy has to come from another program than NEXUS, because a comparison of NEXUS with itself would not show a
common mistake. In the recorded run it was made with plain NumPy from the published files (`merge.py`, kept with the run).

## Troubleshooting

- `FAIL MERGED_DIR has no tokenizer_config.json with a chat_template`: copy that file from the model's own published
  folder into MERGED_DIR. A GGUF file carries the chat format inside; a Hugging Face folder without this file is asked in
  another format, so the answers could not be compared.
- `FAIL the model answers like the merged one` with a quantised `MODEL.gguf`: use an F16 or F32 file of exactly the
  weights that were merged. A quantised model rounds its weights, so its answers can differ from those of the merged
  full-precision model without any fault.
- Port 18438 is in use: stop the other program, or wait for an earlier run of this script to end.
- `FAIL the runtime did not start`: the last lines of its log are printed below it.
- `licence_pointer_only` or `licence_file_missing` while packing: the licence names in the script are placeholders for
  the run. Nothing is published.
