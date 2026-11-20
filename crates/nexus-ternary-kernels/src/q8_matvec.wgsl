// Q8_0 blocks are 34 bytes: little-endian f16 scale followed by 32 signed i8s.
// Rows are contiguous and may start halfway through a u32 word.
struct Params {
    rows: u32,
    cols: u32,
    blocks_per_row: u32,
    row_bytes: u32,
};
@group(0) @binding(0) var<uniform> params: Params;
@group(0) @binding(1) var<storage, read> weights: array<u32>;
@group(0) @binding(2) var<storage, read> x: array<f32>;
@group(0) @binding(3) var<storage, read_write> out: array<f32>;

fn byte_at(index: u32) -> u32 {
    return (weights[index / 4u] >> ((index % 4u) * 8u)) & 255u;
}

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) id: vec3<u32>) {
    let row = id.x;
    if row >= params.rows { return; }
    var sum: f32 = 0.0;
    for (var block = 0u; block < params.blocks_per_row; block += 1u) {
        let base = row * params.row_bytes + block * 34u;
        let scale_bits = byte_at(base) | (byte_at(base + 1u) << 8u);
        let scale = unpack2x16float(scale_bits).x;
        var block_sum: f32 = 0.0;
        for (var j = 0u; j < 32u; j += 1u) {
            let raw = byte_at(base + 2u + j);
            let signed = select(i32(raw), i32(raw) - 256, raw >= 128u);
            block_sum += f32(signed) * x[block * 32u + j];
        }
        sum += block_sum * scale;
    }
    out[row] = sum;
}
