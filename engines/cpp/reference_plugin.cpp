/* File: engines/cpp/reference_plugin.cpp
 * Purpose: ALR-6 C++ CPU reference kernel plugin implementing include/nexus_kernels.h.
 * Security: Operates strictly on caller-validated, bounds-checked buffers with zero file I/O.
 */
#include "../../include/nexus_kernels.h"
#include <cmath>
#include <cstdio>
#include <cstring>
#include <cstdlib>

extern "C" {

static uint32_t ref_abi_version(void) {
    return NEXUS_KERNELS_ABI_VERSION;
}

static int32_t ref_query_caps(nexus_kernel_caps_t *out_caps) {
    if (!out_caps) return -1;
    std::memset(out_caps, 0, sizeof(*out_caps));
    out_caps->abi_version = NEXUS_KERNELS_ABI_VERSION;
    out_caps->flags = 1u; /* F32 + Q8_0 CPU reference */
    out_caps->max_buffer_bytes = 256ull * 1024ull * 1024ull;
    out_caps->max_submission_ms = 1500u;
    std::snprintf(out_caps->backend_name, sizeof(out_caps->backend_name), "nexus-cpp-ref");
    return 0;
}

static int32_t ref_alloc_buffer(size_t bytes, void **out_ptr) {
    if (!out_ptr || bytes == 0 || bytes > (256ull * 1024ull * 1024ull)) return -1;
    *out_ptr = std::calloc(1, bytes);
    return *out_ptr ? 0 : -1;
}

static void ref_free_buffer(void *ptr) {
    std::free(ptr);
}

static int32_t ref_matvec(
    nexus_kernel_dtype_t dtype,
    const void *weights,
    const float *x,
    float *y,
    size_t rows,
    size_t cols,
    uint32_t deadline_ms
) {
    if (!weights || !x || !y || rows == 0 || cols == 0 || deadline_ms == 0) return -1;
    if (dtype != NEXUS_DTYPE_F32) return -2;
    const float *w = static_cast<const float *>(weights);
    for (size_t r = 0; r < rows; ++r) {
        double acc = 0.0;
        for (size_t c = 0; c < cols; ++c) {
            acc += static_cast<double>(w[r * cols + c]) * static_cast<double>(x[c]);
        }
        y[r] = static_cast<float>(acc);
    }
    return 0;
}

static int32_t ref_sync_deadline(uint32_t deadline_ms) {
    return deadline_ms > 0 ? 0 : -1;
}

int32_t nexus_kernel_plugin_init(nexus_kernel_plugin_t *out) {
    if (!out) return -1;
    out->abi_version = ref_abi_version;
    out->query_caps = ref_query_caps;
    out->alloc_buffer = ref_alloc_buffer;
    out->free_buffer = ref_free_buffer;
    out->matvec = ref_matvec;
    out->sync_deadline = ref_sync_deadline;
    return 0;
}

} /* extern "C" */
