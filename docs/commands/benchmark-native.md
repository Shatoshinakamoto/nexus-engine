# Command reference: native CPU measurements

`scripts/benchmark-native.py` runs an existing `nexus-runtime bench` executable
against explicitly supplied `.nexus` files. It does not download or convert
models, configure GPU inference, tune runtime settings, or start a persistent
server. Build the runtime and prepare compatible models independently first.

```bash
python scripts/benchmark-native.py \
  --runtime ./target/release/nexus-runtime \
  --model ./models/first.nexus --model ./models/second.nexus \
  --prompt "Complete this sentence:" --tokens 64 --seed 42 \
  --warmups 2 --repetitions 3 --timeout 3600 \
  --hash-models --no-clobber --output ./local-reports/native.json
```

`--metrics-out FILE` (BENCH-4) also writes the standard benchmark metrics file
(`nexus-bench-metrics/1`, see [bench-archive.md](bench-archive.md#standard-metrics-file-bench-4)) with each model's
median, minimum and maximum tokens/s and median time to first token; the context names the model's file name only,
never its folder. The file must not exist.

Paths are examples. `--model` may be repeated. The runtime is hashed before and
after the trials. `--hash-models` also reads **each model in full twice**, before
and after the trials; this can be expensive and the initial read can warm OS
caches. Without it, model SHA-256 values are `null`. Before and after each trial,
the script checks the resolved input paths and file metadata (device, inode,
size, modification and change timestamps), and it rechecks metadata at the end.
If a model changes or becomes unavailable, its remaining trials stop and its
target/variant evidence is invalidated; other models can continue. If the runtime
changes or becomes unavailable, all remaining trials stop and all target/variant
evidence is invalidated. The report is `incomplete` and exits nonzero. A
completed set awaiting final verification has `target_status` set to
`pending_integrity_check`, not a successful target result.

These are observations, not immutable file handles: an input can change between
checks, metadata semantics vary by filesystem, and even matching hashes do not
prove what the subprocess opened or executed. Metadata-only checks do not prove
unchanged contents. There is also a window after final checks. Use an independently
controlled environment and preserve artifacts for reproducible experiments.

Each trial launches a fresh process. Warmups run first, followed by measured
trials; within each round model order rotates. Entries carry a one-based `round`
and global `sequence` so execution order can be reconstructed. Rotation reduces
systematic first/last ordering effects but does not eliminate cache, thermal,
resource contention or other carryover effects. A model with an error or timeout
stops receiving trials; other models continue. An interrupted run saves a partial
report. Only a complete set of full-length measured trials is eligible for the
target-rate summary. Failed or truncated runs do not become synthetic results.
`nexus-runtime bench` passes the prompt and the answer through the
[content check](../features/child-safety-broad-screen.md); a refused text is an
error of that model.

The reported runtime tokens/second includes prefill and generation but excludes
model loading; separate subprocess wall time includes loading. These values are
not necessarily user-visible chat throughput or a GPU measurement. A target-rate
status applies only to this fixed prompt, requested length and configuration.
With `--recommend-variant`, selection requires the same declared source digest,
architecture and prompt/generated token IDs across measured trials for this one
prompt. That is a narrow guard based on runtime-reported data, not proof of
identical weights, broader output quality or general model equivalence; no
configuration is applied automatically. Independent quality, resource, identity,
and real-hardware verification remain necessary.

Reports include the raw prompt, runtime measurements and possibly subprocess
error output, paths and other sensitive data. Prompt text also appears in process
arguments and may enter shell history. Store reports in a private directory and
avoid secrets. The report is atomically replaced using unique temporary files.
By default an existing output is replaced; `--no-clobber` atomically claims a
new path before running trials and fails if it exists or hard links are not
supported. It is not an ongoing lock: do not allow another process to replace or
write that path while the benchmark runs. Do not use a model or runtime path for
the report. The process timeout is per trial; output capture, hashing, report
writes and other setup work are not a total resource or wall-time limit.
