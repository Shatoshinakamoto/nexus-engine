# Native Ollama / GGUF / SafeTensors Ingestion and Compiler (F-21)

`crates/nexus-ollama` is the native Track 2 ingestion and compilation layer. Its code covers Ollama manifests/content-addressed blobs, GGUF v2/v3 tensors and supported quant encodings, SafeTensors (including sharded inputs), architecture metadata, synthetic fixtures, and writing the versioned `.nexus` container described in [`../specs/nexus-format.md`](../specs/nexus-format.md).

The compiler is intended to inspect and validate source data before conversion, preserve model identity/metadata, report conversion fidelity, and reject malformed or unsafe paths. The implementation and integration tests are present in the repository; do not infer broad checkpoint compatibility, production security, or quality preservation without running the Rust tests and comparing real model outputs. In particular, dense-to-MoE or dense-to-SSM transformations are not general file rewrites: they require model-specific training or distillation.

**Verification caveat:** the toolchain was unavailable during the branch's local validation. Run `cargo test -p nexus-ollama` and the full workspace suite before release claims. F-21 is M6 work in progress, not a claim that every Ollama tag or Hugging Face repository is supported.
