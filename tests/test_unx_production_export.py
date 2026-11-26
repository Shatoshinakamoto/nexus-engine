# tests/test_unx_production_export.py — UNX-TAX-12 conformance (standard library only).
# Every production entry of page 03 sections 7 and 8 must be in the export
# table with a mapping to one of the Hub's four base_model_relation values,
# and the production roles must exist in the role registry.
import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPORT = json.load(open(os.path.join(ROOT, "registry", "unx-production-export.json")))
ROLES = json.load(open(os.path.join(ROOT, "registry", "unx-features-and-roles.json")))

ROLE_IDS = {r["id"] for r in ROLES["roles"]}
ENTRIES = {e["entry"]: e for e in EXPORT["entries"]}
HUB_FOUR = {"adapter", "merge", "quantized", "finetune"}

PRODUCTION_ROLES = [
    "training-set", "calibration-set", "importance-matrix",
    "production-recipe", "optimizer-state",
]


class TestProductionExport(unittest.TestCase):
    def test_hub_carries_exactly_the_four_values(self):
        self.assertEqual(set(EXPORT["hub_relations"]), HUB_FOUR)
        self.assertEqual(len(EXPORT["hub_relations"]), 4)

    def test_every_hub_relation_is_one_of_the_four_or_none(self):
        for e in EXPORT["entries"]:
            self.assertIn(e["hub_relation"], HUB_FOUR | {"none"}, f"{e['entry']}")

    def test_every_page_03_production_entry_is_present(self):
        for entry in [
            "finetune", "adapter", "quantized", "merge", "extracted",
            "distilled", "converted", "pruned", "calibrated-on",
            "adapter-kind", "adapter-layout", "local-production",
        ] + PRODUCTION_ROLES:
            self.assertIn(entry, ENTRIES, f"{entry} missing from the export table")

    def test_the_page_stated_export_rules_hold(self):
        # extracted exports as adapter (page 03, section 7).
        self.assertEqual(ENTRIES["extracted"]["hub_relation"], "adapter")
        # distilled becomes finetune on export.
        self.assertEqual(ENTRIES["distilled"]["hub_relation"], "finetune")
        # converted becomes quantized only when the encoding changed.
        self.assertEqual(ENTRIES["converted"]["hub_relation"], "quantized")
        self.assertIn("only when", ENTRIES["converted"]["note"])
        # calibrated-on rides the quantized edge.
        self.assertEqual(ENTRIES["calibrated-on"]["hub_relation"], "quantized")
        self.assertIn("quantized edge", ENTRIES["calibrated-on"]["note"])
        # provenance and roles have no Hub relation.
        for e in ["local-production"] + PRODUCTION_ROLES:
            self.assertEqual(ENTRIES[e]["hub_relation"], "none", f"{e}")
        # every adapter kind and layout exports as adapter
        for e in ["adapter-kind", "adapter-layout"]:
            self.assertEqual(ENTRIES[e]["hub_relation"], "adapter")

    def test_production_roles_are_in_the_role_registry(self):
        for r in PRODUCTION_ROLES:
            self.assertIn(r, ROLE_IDS, f"production role {r} missing from the role registry")

    def test_kinds_are_well_formed(self):
        kinds = {
            "finetune": "relation", "adapter": "relation", "quantized": "relation",
            "merge": "relation", "extracted": "relation", "distilled": "relation",
            "converted": "relation", "pruned": "relation", "calibrated-on": "annotation",
            "adapter-kind": "tag", "adapter-layout": "tag",
            "local-production": "provenance",
        }
        for entry, kind in kinds.items():
            self.assertEqual(ENTRIES[entry]["kind"], kind, f"{entry}")
        for r in PRODUCTION_ROLES:
            self.assertEqual(ENTRIES[r]["kind"], "role", f"{r}")

    def test_export_rule_never_raises_trust(self):
        self.assertIn("Trust never rises on export", EXPORT["export_rule"])

    def test_schema_file_matches_the_data(self):
        with open(os.path.join(ROOT, "registry", "schemas", "unx-production-export.schema.json")) as f:
            schema = json.load(f)
        self.assertEqual(schema["properties"]["entries"]["minItems"], 17)
        self.assertEqual(schema["properties"]["hub_relations"]["maxItems"], 4)
        self.assertEqual(EXPORT["schema_version"], 1)
        self.assertEqual(EXPORT["task_id"], "UNX-TAX-12")


if __name__ == "__main__":
    unittest.main()
