# Writing Alternative Engines & Kernel Plugins (`ALR-12`)

This guide covers building, testing, and verifying an alternative inference engine (`ALR-1..5`) or external kernel plugin (`ALR-6`) for NEXUS Engine.

## 1. Alternative HTTP Engine
1. Implement [Engine Protocol v1](../specs/engine-protocol-v1.md): `/health`, `/v1/nexus/engine/info`, `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`.
2. Bind strictly to `127.0.0.1` / `::1`, enforce constant-time `Authorization: Bearer <token>` checks (`ALR-SR-1`), and cap request bodies (`CWE-400`).
3. Validate against `tests/engines/conformance_suite.py` (reference implementation: `engines/python/server.py`).

## 2. External C ABI Kernel Plugin
1. Implement `nexus_kernel_plugin_init` from `include/nexus_kernels.h` (`NEXUS_KERNELS_ABI_VERSION == 1`).
2. Never open or parse model files inside the plugin (`ALR-SR-5`); operate only on caller-validated buffers and honor `deadline_ms` (`ALR-SR-8`).
3. Build with hardening flags and verify against `tests/engines/test_cpp_plugin.cpp` (reference: `engines/cpp/reference_plugin.cpp`).
