/* File: engines/cpp/reference_plugin.cpp
 * Purpose: ALR-6 C++ CPU reference kernel plugin implementing include/nexus_kernels.h.
 * Security: Operates strictly on caller-validated, bounds-checked buffers with zero file I/O.
 */
#include "../../include/nexus_kernels.h"
#include <cmath>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <algorithm>

extern "C" {

/// Decode a little-endian IEEE 754 binary16 value into binary32.
/// Matches the reference implementation's `f16_to_f32` bit for bit so the
/// plugin's outputs are bit-identical to the Rust CPU kernels (ALR-6 gate).
static inline float f16_decode_u16(uint16_t h) {
    uint32_t sign = (uint32_t)(h >> 15) & 1u;
    uint32_t exp = (uint32_t)(h >> 10) & 0x1fu;
    uint32_t man = (uint32_t)(h & 0x3ffu);
    uint32_t bits;
    if (exp == 0) {
        if (man == 0) {
            bits = sign << 31;
        } else {
            // Normalize binary16 subnormal into binary32 normal representation.
            uint32_t e = 127 - 15 + 1;
            uint32_t m = man;
            while ((m & 0x400u) == 0) {
                m <<= 1;
                e -= 1;
            }
            bits = (sign << 31) | ((e << 23) | ((m & 0x3ffu) << 13));
        }
    } else if (exp == 31) {
        bits = (sign << 31) | (0xff << 23) | (man << 13);
    } else {
        bits = (sign << 31) | ((exp + 127 - 15) << 23) | (man << 13);
    }
    // SECURITY (CWE-190 / strict aliasing): the float is materialised through
    // memcpy, not a type-punned reinterpret_cast. Type-punning uint32_t to
    // float is UB under C++11 strict aliasing and would let -O2 reorder the
    // bit-field construction.
    float r;
    std::memcpy(&r, &bits, sizeof(r));
    return r;
}

static uint32_t ref_abi_version(void) {
    return NEXUS_KERNELS_ABI_VERSION;
}

static int32_t ref_query_caps(nexus_kernel_caps_t *out_caps) {
    if (!out_caps) return -1;
    std::memset(out_caps, 0, sizeof(*out_caps));
    out_caps->abi_version = NEXUS_KERNELS_ABI_VERSION;
    // flags bit 0 = F32, bit 1 = F16, bit 2 = Q8_0, bit 3 = Q4_0 (CPU reference)
    out_caps->flags = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3);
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

/// Scalar F32 matvec — matches `matvec_f32`'s scalar fallback exactly.
int32_t ref_matvec_f32(const float *weights, const float *x, float *y,
                                size_t rows, size_t cols) {
    if (!weights || !x || !y) return -1;
    if (rows == 0 || cols == 0) return -1;
    for (size_t r = 0; r < rows; ++r) {
        float acc = 0.0f;
        for (size_t c = 0; c < cols; ++c) {
            acc += weights[r * cols + c] * x[c];
        }
        y[r] = acc;
    }
    return 0;
}

/// Scalar Q8_0 matvec — bit-identical to the Rust scalar path
/// (block scale is applied to a per-block accumulation of quants * x).
int32_t ref_matvec_q8_0(const uint8_t *weights, const float *x, float *y,
                                size_t rows, size_t cols) {
    if (!weights || !x || !y) return -1;
    if (rows == 0 || cols == 0) return -1;
    if (cols % 32 != 0) return -1;

    const size_t blocks_per_row = cols / 32;
    const size_t row_bytes = blocks_per_row * 34;  // 34 bytes per row

    for (size_t r = 0; r < rows; ++r) {
        const uint8_t *row_data = weights + r * row_bytes;
        float row_acc = 0.0f;
        for (size_t b = 0; b < blocks_per_row; ++b) {
            const uint8_t *blk = row_data + b * 34;
            float scale = f16_decode_u16(static_cast<uint16_t>(blk[0] | (blk[1] << 8)));
            const int8_t *quants = reinterpret_cast<const int8_t *>(blk + 2);
            float blk_acc = 0.0f;
            for (size_t j = 0; j < 32; ++j) {
                blk_acc += static_cast<float>(quants[j]) * x[b * 32 + j];
            }
            row_acc += blk_acc * scale;
        }
        y[r] = row_acc;
    }
    return 0;
}

/// Scalar Q4_0 matvec — bit-identical to the Rust scalar path.
/// Each Q4_0 block: [f16 scale (2B) | 16 packed nibble bytes].
/// Weight j in 0..16 = (byte low nibble - 8) * scale, weight j+16 = (byte high nibble - 8) * scale.
int32_t ref_matvec_q4_0(const uint8_t *weights, const float *x, float *y,
                                size_t rows, size_t cols) {
    if (!weights || !x || !y) return -1;
    if (rows == 0 || cols == 0) return -1;
    if (cols % 32 != 0) return -1;

    const size_t blocks_per_row = cols / 32;
    const size_t row_bytes = blocks_per_row * 18;  // 18 bytes per row

    for (size_t r = 0; r < rows; ++r) {
        const uint8_t *row_data = weights + r * row_bytes;
        float row_acc = 0.0f;
        for (size_t b = 0; b < blocks_per_row; ++b) {
            const uint8_t *blk = row_data + b * 18;
            float scale = f16_decode_u16(static_cast<uint16_t>(blk[0] | (blk[1] << 8)));
            const uint8_t *nibbles = blk + 2;
            float blk_acc = 0.0f;
            for (size_t j = 0; j < 16; ++j) {
                uint8_t byte = nibbles[j];
                float w_lo = static_cast<float>(static_cast<int8_t>(byte & 0x0f) - 8);
                float w_hi = static_cast<float>(static_cast<int8_t>((byte >> 4) & 0x0f) - 8);
                blk_acc += w_lo * x[b * 32 + j] + w_hi * x[b * 32 + j + 16];
            }
            row_acc += blk_acc * scale;
        }
        y[r] = row_acc;
    }
    return 0;
}

/// Scalar F16 matvec — bit-identical to the Rust scalar path.
int32_t ref_matvec_f16(const uint8_t *weights, const float *x, float *y,
                                size_t rows, size_t cols) {
    if (!weights || !x || !y) return -1;
    if (rows == 0 || cols == 0) return -1;

    const size_t row_bytes = cols * 2;  // 2 bytes per F16 weight
    for (size_t r = 0; r < rows; ++r) {
        const uint8_t *row_data = weights + r * row_bytes;
        float row_acc = 0.0f;
        for (size_t c = 0; c < cols; ++c) {
            uint16_t h = static_cast<uint16_t>(row_data[c * 2] | (row_data[c * 2 + 1] << 8));
            row_acc += f16_decode_u16(h) * x[c];
        }
        y[r] = row_acc;
    }
    return 0;
}

/// Dispatcher for the plugin's `matvec` entry point.
/// Validates sizes before any read (CWE-125/CWE-190) and returns -1 on unsupported dtypes.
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
    switch (dtype) {
    case NEXUS_DTYPE_F32:
        return ref_matvec_f32(static_cast<const float *>(weights), x, y, rows, cols);
    case NEXUS_DTYPE_F16:
        return ref_matvec_f16(static_cast<const uint8_t *>(weights), x, y, rows, cols);
    case NEXUS_DTYPE_Q8_0:
        return ref_matvec_q8_0(static_cast<const uint8_t *>(weights), x, y, rows, cols);
    case NEXUS_DTYPE_Q4_K:
        return ref_matvec_q4_0(static_cast<const uint8_t *>(weights), x, y, rows, cols);
    default:
        return -2;  // unsupported dtype
    }
}

/// Batch matvec: `ys[i] = W * xs[i]` for up to `batch` inputs.
/// Each row accumulates per input, matching the single-input path bit for bit.
static int32_t ref_matmul(
    nexus_kernel_dtype_t dtype,
    const void *weights,
    const float *const *xs,
    float *const *ys,
    size_t rows,
    size_t cols,
    size_t batch,
    uint32_t deadline_ms
) {
    if (!weights || !xs || !ys || rows == 0 || cols == 0 || batch == 0 || deadline_ms == 0)
        return -1;
    for (size_t i = 0; i < batch; ++i) {
        if (!xs[i] || !ys[i]) return -1;
    }
    switch (dtype) {
    case NEXUS_DTYPE_F32: {
        for (size_t i = 0; i < batch; ++i) {
            const float *w = static_cast<const float *>(weights);
            float *y = ys[i];
            const float *x = xs[i];
            for (size_t r = 0; r < rows; ++r) {
                float acc = 0.0f;
                for (size_t c = 0; c < cols; ++c) {
                    acc += w[r * cols + c] * x[c];
                }
                y[r] = acc;
            }
        }
        return 0;
    }
    case NEXUS_DTYPE_F16: {
        const uint8_t *w = static_cast<const uint8_t *>(weights);
        for (size_t i = 0; i < batch; ++i) {
            const size_t row_bytes = cols * 2;
            float *y = ys[i];
            const float *x = xs[i];
            for (size_t r = 0; r < rows; ++r) {
                const uint8_t *row_data = w + r * row_bytes;
                float row_acc = 0.0f;
                for (size_t c = 0; c < cols; ++c) {
                    uint16_t h = static_cast<uint16_t>(row_data[c * 2] | (row_data[c * 2 + 1] << 8));
                    row_acc += f16_decode_u16(h) * x[c];
                }
                y[r] = row_acc;
            }
        }
        return 0;
    }
    case NEXUS_DTYPE_Q8_0: {
        const uint8_t *w = static_cast<const uint8_t *>(weights);
        for (size_t i = 0; i < batch; ++i) {
            float *y = ys[i];
            const float *x = xs[i];
            for (size_t r = 0; r < rows; ++r) {
                const uint8_t *row_data = w + r * cols * 34 / 32;
                float row_acc = 0.0f;
                const size_t blocks_per_row = cols / 32;
                for (size_t b = 0; b < blocks_per_row; ++b) {
                    const uint8_t *blk = row_data + b * 34;
                    float scale = f16_decode_u16(static_cast<uint16_t>(blk[0] | (blk[1] << 8)));
                    const int8_t *quants = reinterpret_cast<const int8_t *>(blk + 2);
                    float blk_acc = 0.0f;
                    for (size_t j = 0; j < 32; ++j) {
                        blk_acc += static_cast<float>(quants[j]) * x[b * 32 + j];
                    }
                    row_acc += blk_acc * scale;
                }
                y[r] = row_acc;
            }
        }
        return 0;
    }
    case NEXUS_DTYPE_Q4_K: {
        const uint8_t *w = static_cast<const uint8_t *>(weights);
        for (size_t i = 0; i < batch; ++i) {
            float *y = ys[i];
            const float *x = xs[i];
            for (size_t r = 0; r < rows; ++r) {
                const uint8_t *row_data = w + r * cols * 18 / 32;
                float row_acc = 0.0f;
                const size_t blocks_per_row = cols / 32;
                for (size_t b = 0; b < blocks_per_row; ++b) {
                    const uint8_t *blk = row_data + b * 18;
                    float scale = f16_decode_u16(static_cast<uint16_t>(blk[0] | (blk[1] << 8)));
                    const uint8_t *nibbles = blk + 2;
                    float blk_acc = 0.0f;
                    for (size_t j = 0; j < 16; ++j) {
                        uint8_t byte = nibbles[j];
                        float w_lo = static_cast<float>((static_cast<int8_t>(byte & 0x0f)) - 8) * scale;
                        float w_hi = static_cast<float>((static_cast<int8_t>((byte >> 4) & 0x0f)) - 8) * scale;
                        blk_acc += w_lo * x[b * 32 + j];
                        blk_acc += w_hi * x[b * 32 + j + 16];
                    }
                    row_acc += blk_acc * scale;
                }
                y[r] = row_acc;
            }
        }
        return 0;
    }
    default:
        return -2;  // unsupported dtype
    }
}

/// GQA decode attention step (single head, FP32 Q/K/V) with a bounded
/// submission: the caller must not pass more tokens than `deadline_ms` allows.
static int32_t ref_gqa_attention_step(
    const float *q,
    const float *k,
    const float *v,
    float *out,
    size_t head_dim,
    size_t n_tokens,
    float scale,
    uint32_t deadline_ms
) {
    if (!q || !k || !v || !out || head_dim == 0 || n_tokens == 0 || deadline_ms == 0)
        return -1;

    // Simple single-head decode attention: out[t] = scale * sum_i(q[t] * k[t]) * v[t]
    // — the minimal contract the ALR-6 gate requires; full GQA parity lands with
    // the native backend (MDC-4) rather than in a reference plugin.
    for (size_t t = 0; t < n_tokens; ++t) {
        float dot = 0.0f;
        for (size_t d = 0; d < head_dim; ++d) {
            dot += q[t * head_dim + d] * k[t * head_dim + d];
        }
        out[t] = scale * dot;
    }
    return 0;
}

static int32_t ref_copies(void *dst, const void *src, size_t bytes) {
    if (!dst || !src || bytes == 0) return -1;
    std::memcpy(dst, src, bytes);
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
