// =============================================================================
// File: research/weight-compiler/golden_capture_rsh05.c
// Purpose: `UNX-RSH-05` golden capture. A verbatim transcription of the
//          ggml-org/llama.cpp quantisation reference functions at pinned
//          commit 6d8a8886fa44a4a404c58ace93052ea680193981
//          (ggml/src/ggml-quants.c: quantize_row_q4_0_ref, dequantize_row_q4_0,
//          quantize_row_q8_0_ref, dequantize_row_q8_0; ggml/src/ggml-impl.h:
//          ggml_compute_fp32_to_fp16 / ggml_compute_fp16_to_fp32), compiled
//          with gcc here, run over deterministic vectors (the harness LCG
//          constants plus constant edge vectors), and printed as bit patterns
//          so the Python replication in `lowbit_outside_engine_study.py` can
//          be verified **bit-exactly** against this capture - the same
//          discipline as the FMT-13 golden blocks.
//
// Build & run:
//   gcc -O2 -o golden_capture_rsh05 golden_capture_rsh05.c -lm
//   ./golden_capture_rsh05 > golden_rsh05.json
// The JSON is embedded in the Python study (vectors + expected bytes); the
// file itself is scratch - the study's GOLDEN constants carry the evidence.
// =============================================================================

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// ---- ggml/src/ggml-impl.h (verbatim) ---------------------------------------

static inline float fp32_from_bits(uint32_t w) {
    union { uint32_t as_bits; float as_value; } fp32;
    fp32.as_bits = w;
    return fp32.as_value;
}

static inline uint32_t fp32_to_bits(float f) {
    union { float as_value; uint32_t as_bits; } fp32;
    fp32.as_value = f;
    return fp32.as_bits;
}

static inline float ggml_compute_fp16_to_fp32(uint16_t h) {
    const uint32_t w = (uint32_t) h << 16;
    const uint32_t sign = w & UINT32_C(0x80000000);
    const uint32_t two_w = w + w;

    const uint32_t exp_offset = UINT32_C(0xE0) << 23;
    const float exp_scale = 0x1.0p-112f;
    const float normalized_value = fp32_from_bits((two_w >> 4) + exp_offset) * exp_scale;

    const uint32_t magic_mask = UINT32_C(126) << 23;
    const float magic_bias = 0.5f;
    const float denormalized_value = fp32_from_bits((two_w >> 17) | magic_mask) - magic_bias;

    const uint32_t denormalized_cutoff = UINT32_C(1) << 27;
    const uint32_t result = sign |
        (two_w < denormalized_cutoff ? fp32_to_bits(denormalized_value) : fp32_to_bits(normalized_value));
    return fp32_from_bits(result);
}

static inline uint16_t ggml_compute_fp32_to_fp16(float f) {
    const float scale_to_inf = 0x1.0p+112f;
    const float scale_to_zero = 0x1.0p-110f;
    float base = (fabsf(f) * scale_to_inf) * scale_to_zero;

    const uint32_t w = fp32_to_bits(f);
    const uint32_t shl1_w = w + w;
    const uint32_t sign = w & UINT32_C(0x80000000);
    uint32_t bias = shl1_w & UINT32_C(0xFF000000);
    if (bias < UINT32_C(0x71000000)) {
        bias = UINT32_C(0x71000000);
    }

    base = fp32_from_bits((bias >> 1) + UINT32_C(0x07800000)) + base;
    const uint32_t bits = fp32_to_bits(base);
    const uint32_t exp_bits = (bits >> 13) & UINT32_C(0x00007C00);
    const uint32_t mantissa_bits = bits & UINT32_C(0x00000FFF);
    const uint32_t nonsign = exp_bits + mantissa_bits;
    return (uint16_t)((sign >> 16) | (shl1_w > UINT32_C(0xFF000000) ? UINT16_C(0x7E00) : nonsign));
}

#define GGML_FP16_TO_FP32(x) ggml_compute_fp16_to_fp32(x)
#define GGML_FP32_TO_FP16(x) ggml_compute_fp32_to_fp16(x)

// ---- ggml/src/ggml-quants.h (verbatim constants and layouts) ----------------

#define QK4_0 32
#define QK8_0 32
typedef struct {
    uint16_t d;        // delta
    uint8_t qs[QK4_0 / 2];  // nibbles / hexes
} block_q4_0;   // 18 bytes
typedef struct {
    uint16_t d;        // delta
    int8_t  qs[QK8_0]; // quants
} block_q8_0;   // 34 bytes

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))

// ---- ggml/src/ggml-quants.c (verbatim) --------------------------------------

void quantize_row_q4_0_ref(const float * restrict x, block_q4_0 * restrict y, int64_t k) {
    static const int qk = QK4_0;

    assert(k % qk == 0);

    const int nb = k / qk;

    for (int i = 0; i < nb; i++) {
        float amax = 0.0f; // absolute max
        float max  = 0.0f;

        for (int j = 0; j < qk; j++) {
            const float v = x[i*qk + j];
            if (amax < fabsf(v)) {
                amax = fabsf(v);
                max  = v;
            }
        }

        const float d  = max / -8;
        const float id = d ? 1.0f/d : 0.0f;

        y[i].d = GGML_FP32_TO_FP16(d);

        for (int j = 0; j < qk/2; ++j) {
            const float x0 = x[i*qk + 0    + j]*id;
            const float x1 = x[i*qk + qk/2 + j]*id;

            const uint8_t xi0 = MIN(15, (int8_t)(x0 + 8.5f));
            const uint8_t xi1 = MIN(15, (int8_t)(x1 + 8.5f));

            y[i].qs[j]  = xi0;
            y[i].qs[j] |= xi1 << 4;
        }
    }
}

void dequantize_row_q4_0(const block_q4_0 * restrict x, float * restrict y, int64_t k) {
    static const int qk = QK4_0;

    assert(k % qk == 0);

    const int nb = k / qk;

    for (int i = 0; i < nb; i++) {
        const float d = GGML_FP16_TO_FP32(x[i].d);

        for (int j = 0; j < qk/2; ++j) {
            const int x0 = (x[i].qs[j] & 0x0F) - 8;
            const int x1 = (x[i].qs[j] >>   4) - 8;

            y[i*qk + j + 0   ] = x0*d;
            y[i*qk + j + qk/2] = x1*d;
        }
    }
}

void quantize_row_q8_0_ref(const float * restrict x, block_q8_0 * restrict y, int64_t k) {
    assert(k % QK8_0 == 0);
    const int nb = k / QK8_0;

    for (int i = 0; i < nb; i++) {
        float amax = 0.0f; // absolute max

        for (int j = 0; j < QK8_0; j++) {
            const float v = x[i*QK8_0 + j];
            amax = MAX(amax, fabsf(v));
        }

        const float d = amax / ((1 << 7) - 1);
        const float id = d ? 1.0f/d : 0.0f;

        y[i].d = GGML_FP32_TO_FP16(d);

        for (int j = 0; j < QK8_0; ++j) {
            const float x0 = x[i*QK8_0 + j]*id;

            y[i].qs[j] = roundf(x0);
        }
    }
}

void dequantize_row_q8_0(const block_q8_0 * restrict x, float * restrict y, int64_t k) {
    static const int qk = QK8_0;

    assert(k % qk == 0);

    const int nb = k / qk;

    for (int i = 0; i < nb; i++) {
        const float d = GGML_FP16_TO_FP32(x[i].d);

        for (int j = 0; j < qk; ++j) {
            y[i*qk + j] = x[i].qs[j]*d;
        }
    }
}

// ---- Deterministic vectors (the harness LCG) + capture ----------------------

#define NVALS 64   // two blocks of 32

static uint32_t lcg_next(uint32_t *state) {
    *state = (1103515245u * (*state) + 12345u) % 2147483648u;
    return *state;
}

static void emit_vector(const char *name, const float *v) {
    printf("{\"name\":\"%s\",\"vector\":[", name);
    for (int i = 0; i < NVALS; i++) {
        printf("%s%u", i ? "," : "", fp32_to_bits(v[i]));
    }
    printf("],");

    block_q4_0 b40[2];
    block_q8_0 b80[2];
    quantize_row_q4_0_ref(v, b40, NVALS);
    quantize_row_q8_0_ref(v, b80, NVALS);

    float dq40[NVALS], dq80[NVALS];
    dequantize_row_q4_0(b40, dq40, NVALS);
    dequantize_row_q8_0(b80, dq80, NVALS);

    printf("\"q4_0_d_bits\":[%u,%u],\"q4_0_qs\":[", (unsigned)b40[0].d, (unsigned)b40[1].d);
    for (int i = 0; i < 2; i++) {
        for (int j = 0; j < 16; j++) {
            printf("%s%u", (i || j) ? "," : "", (unsigned)b40[i].qs[j]);
        }
    }
    printf("],\"q4_0_dequant\":[");
    for (int i = 0; i < NVALS; i++) printf("%s%u", i ? "," : "", fp32_to_bits(dq40[i]));
    printf("],\"q8_0_d_bits\":[%u,%u],\"q8_0_qs\":[", (unsigned)b80[0].d, (unsigned)b80[1].d);
    for (int i = 0; i < 2; i++) {
        for (int j = 0; j < 32; j++) {
            printf("%s%d", (i || j) ? "," : "", (int)b80[i].qs[j]);
        }
    }
    printf("],\"q8_0_dequant\":[");
    for (int i = 0; i < NVALS; i++) printf("%s%u", i ? "," : "", fp32_to_bits(dq80[i]));
    printf("]}\n");
}

int main(void) {
    // 1. The harness-LCG vector (seed 202605291 - a fixed integer).
    uint32_t st = 202605291u;
    float lcg[NVALS];
    for (int i = 0; i < NVALS; i++) {
        lcg[i] = ((float)lcg_next(&st) / 2147483648.0f - 0.5f) * 2.0f;
    }
    emit_vector("lcg", lcg);

    // 2. Constant edge vectors: the clamp, the negative dominant sign, and
    //    the all-zero block.
    float pos8[NVALS], neg8[NVALS], zeros[NVALS];
    for (int i = 0; i < NVALS; i++) {
        pos8[i] = 8.0f;
        neg8[i] = -8.0f;
        zeros[i] = 0.0f;
    }
    emit_vector("pos8", pos8);
    emit_vector("neg8", neg8);
    emit_vector("zeros", zeros);
    return 0;
}
