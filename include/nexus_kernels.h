/* File: include/nexus_kernels.h
 * Purpose: ALR-6 / MDC-4 C ABI for signed external NEXUS kernel plugins.
 * Security: Plugins never parse model files; they operate only on validated,
 *           bounds-checked device/host buffers with explicit submission deadlines.
 */
#ifndef NEXUS_KERNELS_H
#define NEXUS_KERNELS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NEXUS_KERNELS_ABI_VERSION 1u

typedef enum nexus_kernel_dtype {
    NEXUS_DTYPE_F32 = 0,
    NEXUS_DTYPE_F16 = 1,
    NEXUS_DTYPE_Q8_0 = 2,
    NEXUS_DTYPE_Q4_K = 3
} nexus_kernel_dtype_t;

typedef struct nexus_kernel_caps {
    uint32_t abi_version;
    uint32_t flags;
    uint64_t max_buffer_bytes;
    uint32_t max_submission_ms;
    char backend_name[64];
} nexus_kernel_caps_t;

typedef struct nexus_kernel_plugin {
    uint32_t (*abi_version)(void);
    int32_t (*query_caps)(nexus_kernel_caps_t *out_caps);
    int32_t (*alloc_buffer)(size_t bytes, void **out_ptr);
    void (*free_buffer)(void *ptr);
    int32_t (*matvec)(
        nexus_kernel_dtype_t dtype,
        const void *weights,
        const float *x,
        float *y,
        size_t rows,
        size_t cols,
        uint32_t deadline_ms
    );
    int32_t (*sync_deadline)(uint32_t deadline_ms);
} nexus_kernel_plugin_t;

#ifdef __cplusplus
}
#endif

#endif /* NEXUS_KERNELS_H */
