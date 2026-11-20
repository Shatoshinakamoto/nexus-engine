"""Safetensors interoperability for the bounded toy; not real-model inference.
Security: checks no-overwrite behavior and rejects non-finite input (CWE-20/73).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

HAS_DEPS = importlib.util.find_spec("numpy") is not None and importlib.util.find_spec("safetensors") is not None


@unittest.skipUnless(HAS_DEPS, "numpy and safetensors are needed for this research prototype")
class UnifiedContainerPrototypeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import numpy as np
        from safetensors import safe_open

        path = Path(__file__).resolve().parents[1] / "research/weight-compiler/prototype_unified_container.py"
        spec = importlib.util.spec_from_file_location("nexus_unified_toy", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cls.np, cls.safe_open, cls.toy = np, staticmethod(safe_open), module

    def test_one_standard_file_preserves_source_codes_scales_and_graph(self) -> None:
        np = self.np
        source = np.array([[-2, 0, 1, 0.5, -0.5], [0, 0, 0, 4, -2]], dtype=np.float32)
        graph = {"nodes": [{"id": "memory-1", "text": "The key is blue"}], "edges": []}
        with tempfile.TemporaryDirectory(prefix="nexus-dual-toy-") as tmp:
            path = Path(tmp) / "model.nexus"
            self.toy.build_toy_artifact(path, source, graph, group_size=3)
            with self.safe_open(str(path), framework="np") as file:
                self.assertEqual(file.metadata()["nexus.schema"], "nexus-safetensors-toy/0")
                self.assertEqual(set(file.keys()), {"source.weight", "nexus.ternary.codes", "nexus.ternary.scales", "nexus.context.graph", "nexus.manifest"})
                original = file.get_tensor("source.weight")
                row_chunk = file.get_slice("source.weight")[1:2, :]
                codes = file.get_tensor("nexus.ternary.codes")
                scales = file.get_tensor("nexus.ternary.scales")
                manifest = json.loads(file.get_tensor("nexus.manifest").tobytes())
                graph_roundtrip = json.loads(file.get_tensor("nexus.context.graph").tobytes())
            self.assertEqual(original.tobytes(), source.tobytes())
            np.testing.assert_array_equal(row_chunk, source[1:2, :])
            self.assertEqual(manifest["logical_tensor"]["source_row_chunks"], [[0, 1], [1, 2]])
            self.assertEqual(manifest["logical_tensor"]["source_sha256"], hashlib.sha256(source.tobytes()).hexdigest())
            self.assertEqual(manifest["status"], "experimental-not-executable")
            self.assertEqual(graph_roundtrip, graph)
            np.testing.assert_array_equal(codes, np.array([[82, 2], [64, 2]], dtype=np.uint8))
            np.testing.assert_array_equal(scales, np.array([[1, .5], [0, 3]], dtype=np.float32))
            decoded = np.zeros(source.shape, dtype=np.float32)
            for r in range(source.shape[0]):
                for c in range(source.shape[1]):
                    code = (int(codes[r, c // 4]) >> (2 * (c % 4))) & 3
                    self.assertNotEqual(code, 3)
                    decoded[r, c] = (0, 1, -1)[code] * scales[r, c // 3]
            np.testing.assert_array_equal(decoded, np.array([[-1, 0, 1, .5, -.5], [0, 0, 0, 3, -3]], dtype=np.float32))
            before = path.read_bytes()
            with self.assertRaises(FileExistsError):
                self.toy.build_toy_artifact(path, source, graph)
            self.assertEqual(path.read_bytes(), before)

    def test_prototype_rejects_invalid_or_unbounded_inputs(self) -> None:
        np = self.np
        with tempfile.TemporaryDirectory(prefix="nexus-dual-bounds-") as tmp:
            path = Path(tmp) / "model.nexus"
            for value, group in [
                (np.array([[np.nan]], dtype=np.float32), 3),
                (np.zeros((0, 1), dtype=np.float32), 3),
                (np.zeros((65, 65), dtype=np.float32), 3),
                (np.zeros((1, 1), dtype=np.float64), 3),
                (np.zeros((1, 1), dtype=np.float32), 0),
            ]:
                with self.assertRaises(ValueError):
                    self.toy.build_toy_artifact(path, value, {}, group)
                self.assertFalse(path.exists())
            with self.assertRaises(ValueError):
                self.toy.build_toy_artifact(path, np.zeros((1, 1), dtype=np.float32), {"x": "a" * 20000})
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
