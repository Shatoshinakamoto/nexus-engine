# tests/test_unx_perf_budgets.py — UNX-QA-07 conformance (standard library only).
# The budget file must exist, cover the scan and inspect operations, and stay
# honest about what has and has not been measured yet.
import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUDGETS = json.load(open(os.path.join(ROOT, "registry", "unx-perf-budgets.json")))

OPS = {o["id"]: o for o in BUDGETS["operations"]}


class TestPerfBudgets(unittest.TestCase):
    def test_scan_and_inspect_operations_are_covered(self):
        for required in [
            "sniff_16mb",
            "safetensors_header_1k_tensors",
            "gguf_header_1k_kv",
            "rule_pack_10k_facts",
            "build_record_1k_tensors",
            "validate_record",
            "classify_names_10k",
            "overlay_roundtrip_1k",
            "license_aggregate_1k",
            "capability_ledger_1k",
        ]:
            self.assertIn(required, OPS, f"budget missing for {required}")

    def test_every_budget_is_positive_and_labelled(self):
        for o in BUDGETS["operations"]:
            self.assertGreaterEqual(o["budget_ms"], 1)
            self.assertTrue(o["op"])
            self.assertTrue(o["input"])

    def test_unmeasured_budgets_admit_it(self):
        # Honesty: a budget with no measurement carries measured_at null and
        # the file note says the budgets are provisional until the harness
        # runs on a machine with a toolchain.
        for o in BUDGETS["operations"]:
            if o["measured_at"] is not None:
                self.assertRegex(o["measured_at"], r"^\d{4}-\d{2}-\d{2}T")
        self.assertIn("provisional", BUDGETS["note"])
        self.assertIn("perf_budgets.rs", BUDGETS["note"])

    def test_schema_file_matches_the_data(self):
        with open(os.path.join(ROOT, "registry", "schemas", "unx-perf-budgets.schema.json")) as f:
            schema = json.load(f)
        self.assertEqual(schema["properties"]["operations"]["minItems"], 8)
        self.assertEqual(BUDGETS["schema_version"], 1)
        self.assertEqual(BUDGETS["task_id"], "UNX-QA-07")


if __name__ == "__main__":
    unittest.main()
