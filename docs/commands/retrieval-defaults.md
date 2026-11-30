# `nexus-runtime retrieval-defaults`

Show, set or clear a model's own retrieval defaults: the `retrieval` block of a `.nexus` manifest (a compiled `.nxm`
carries it in its embedded manifest). These are the model author's recommended sweep options; requests and runtime
settings override them, and the runtime can ignore them (`allow_model_defaults: false`). Feature page:
[`features/sweep-modes.md`](../features/sweep-modes.md).

```
nexus-runtime retrieval-defaults --model FILE [--set PROFILE.json | --clear] [--out NEW_FILE]
```

**Privileges.** An ordinary user; reads the model and writes one new file.

| Option | Type | What it does | Security note |
|---|---|---|---|
| `--model` | path, required | `.nexus` v1 model to read. | Manifest digest verified on open. |
| `--set` | path | JSON profile to store (keys as in [`configuration/retrieval-settings.md`](../configuration/retrieval-settings.md) `profile`). | Parsed strictly and range-checked before it is written (CWE-20); at most 16 KiB. |
| `--clear` | flag | Remove the block. | |
| `--out` | path, required with `--set`/`--clear` | New model file. | Must not exist (CWE-73); the payload is copied byte for byte, re-hashed against `payload_sha256`, and a new manifest digest is written. Tensors, layers and architecture cannot change. |

Without `--set` or `--clear` it prints `{"model": ..., "retrieval": ...}`. With them it prints the output path, the
stored block and the new manifest SHA-256. Exit code non-zero on any refusal.

```bash
nexus-runtime retrieval-defaults --model phi4mini.nexus
echo '{"mode":"until_answered","order":"ranked","confirm":true}' > p.json
nexus-runtime retrieval-defaults --model phi4mini.nexus --set p.json --out phi4mini-sweep.nexus
nexus-runtime retrieval-defaults --model phi4mini-sweep.nexus --clear --out phi4mini-plain.nexus
```

The copy needs as much free disk as the model. The original file is never changed.
