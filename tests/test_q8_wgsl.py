"""Opt-in Q8 WGSL parity test using a WGPU adapter (software is permitted)."""
from __future__ import annotations

import os
import random
import struct
import unittest
from pathlib import Path

SHADER = Path(__file__).resolve().parents[1] / "crates/nexus-ternary-kernels/src/q8_matvec.wgsl"


@unittest.skipUnless(os.environ.get("NEXUS_TEST_WGPU_SOFTWARE") == "1", "opt-in WGPU adapter and Python wgpu required")
class Q8ShaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import wgpu
        cls.wgpu = wgpu
        cls.device = wgpu.gpu.request_adapter_sync().request_device_sync()
        module = cls.device.create_shader_module(code=SHADER.read_text(encoding="utf-8"))
        cls.pipeline = cls.device.create_compute_pipeline(layout="auto", compute={"module": module, "entry_point": "main"})

    def test_q8_blocks_and_unaligned_row_offsets_against_cpu(self) -> None:
        wgpu, device = self.wgpu, self.device
        random_gen = random.Random(7319)
        for rows, cols in [(1, 32), (3, 32), (65, 32), (5, 64), (7, 96)]:
            with self.subTest(rows=rows, cols=cols):
                x = [random_gen.randint(-32, 32) / 16 for _ in range(cols)]
                payload = bytearray()
                expected = []
                for row in range(rows):
                    result = 0.0
                    for block in range(cols // 32):
                        scale = ([-0.5, 0.0, 0.125, 1.0][(row + block) % 4])
                        quant = [random_gen.randint(-128, 127) for _ in range(32)]
                        payload.extend(struct.pack("<e", scale))
                        payload.extend(struct.pack("<32b", *quant))
                        result += scale * sum(q * x[block * 32 + i] for i, q in enumerate(quant))
                    expected.append(result)
                row_bytes = 34 * (cols // 32)
                payload.extend(b"\0" * (-len(payload) % 4))
                uniform = device.create_buffer_with_data(data=struct.pack("<4I", rows, cols, cols // 32, row_bytes), usage=wgpu.BufferUsage.UNIFORM)
                weights = device.create_buffer_with_data(data=payload, usage=wgpu.BufferUsage.STORAGE)
                input_buf = device.create_buffer_with_data(data=struct.pack(f"<{cols}f", *x), usage=wgpu.BufferUsage.STORAGE)
                output = device.create_buffer(size=rows * 4, usage=wgpu.BufferUsage.STORAGE | wgpu.BufferUsage.COPY_SRC)
                group = device.create_bind_group(layout=self.pipeline.get_bind_group_layout(0), entries=[
                    {"binding": 0, "resource": {"buffer": uniform}}, {"binding": 1, "resource": {"buffer": weights}},
                    {"binding": 2, "resource": {"buffer": input_buf}}, {"binding": 3, "resource": {"buffer": output}},
                ])
                encoder = device.create_command_encoder()
                compute = encoder.begin_compute_pass()
                compute.set_pipeline(self.pipeline)
                compute.set_bind_group(0, group)
                compute.dispatch_workgroups((rows + 63) // 64)
                compute.end()
                device.queue.submit([encoder.finish()])
                values = struct.unpack(f"<{rows}f", device.queue.read_buffer(output))
                for actual, reference in zip(values, expected):
                    self.assertLessEqual(abs(actual - reference), 1e-4 * (1 + abs(reference)))


if __name__ == "__main__":
    unittest.main()
