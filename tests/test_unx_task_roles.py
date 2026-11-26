# tests/test_unx_task_roles.py — UNX-TAX-11 conformance (standard library only).
# The task-to-roles table must cover every capability row of page 03 section 9.2,
# must only reference role ids from the UNX-TAX-03 role registry, and its
# missing-parts evaluation (mirrored here) must name the missing part.
import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TABLE = json.load(open(os.path.join(ROOT, "registry", "unx-task-roles.json")))
ROLES = json.load(open(os.path.join(ROOT, "registry", "unx-features-and-roles.json")))

ROLE_IDS = {r["id"] for r in ROLES["roles"]}
CAPS = {c["capability"]: c for c in TABLE["capabilities"]}

# The capability rows of page 03, section 9.2 (pinned 2026-11-26).
SECTION_9_2 = [
    "text-generation", "image-text-to-text", "audio-text-to-text",
    "feature-extraction", "sentence-similarity", "text-retrieval",
    "text-to-image", "image-to-image", "image-to-image/image-inpainting",
    "control-features", "style-and-subject-adapters",
    "image-to-image/super-resolution", "automatic-speech-recognition",
    "text-ranking", "text-to-speech", "nx:voice-chat", "text-to-video",
    "image-to-video", "any-to-any",
]


def missing_parts(capability, present, satisfied):
    c = CAPS[capability]
    missing = []
    for r in c["required"]:
        if r not in present:
            missing.append(f"missing role: {r}")
    for group in c["required_one_of"]:
        if not any(r in present for r in group):
            missing.append("one of: " + " or ".join(group))
    for gi, group in enumerate(c["required_alternative_groups"]):
        if not any(all(r in present for r in alt) for alt in group):
            alts = " or ".join("[" + " + ".join(alt) + "]" for alt in group)
            missing.append(f"alternative set {gi + 1} missing: {alts}")
    for dep in c["requires_capability"]:
        if dep not in satisfied:
            missing.append(f"missing capability: {dep}")
    return missing


class TestTaskRoles(unittest.TestCase):
    def test_every_section_9_2_capability_is_present(self):
        for cap in SECTION_9_2:
            self.assertIn(cap, CAPS, f"{cap} missing from the table")
        self.assertEqual(set(CAPS.keys()), set(SECTION_9_2), "no extra rows")

    def test_every_referenced_role_is_in_the_role_registry(self):
        for c in TABLE["capabilities"]:
            refs = list(c["required"]) + list(c["optional"])
            for g in c["required_one_of"]:
                refs.extend(g)
            for group in c["required_alternative_groups"]:
                for alt in group:
                    refs.extend(alt)
            for r in refs:
                self.assertIn(r, ROLE_IDS, f"{c['capability']} references unknown role {r}")

    def test_cross_references_resolve_and_groups_are_wellformed(self):
        for c in TABLE["capabilities"]:
            self.assertLessEqual(len(c["capability"]), 64)
            for dep in c["requires_capability"]:
                self.assertIn(dep, CAPS, f"{c['capability']} requires unknown capability {dep}")
            for g in c["required_one_of"]:
                self.assertGreaterEqual(len(g), 2, f"{c['capability']} one-of group < 2")
            for group in c["required_alternative_groups"]:
                self.assertGreaterEqual(len(group), 2, f"{c['capability']} alt group < 2 sets")

    def test_incomplete_names_the_missing_part(self):
        present = {"text-encoder", "tokenizer", "denoiser-unet"}
        missing = missing_parts("text-to-image", present, set())
        self.assertTrue(any("vae" in m for m in missing))
        self.assertTrue(all("denoiser" not in m for m in missing))
        full = {"text-encoder", "tokenizer", "denoiser-dit", "vae"}
        self.assertEqual(missing_parts("text-to-image", full, set()), [])
        # Optional roles never make a capability incomplete.
        self.assertEqual(
            missing_parts("text-to-speech", {"tokenizer", "tts-end-to-end"}, set()), [])
        # Alternative sets: acoustic needs a vocoder or a codec.
        missing2 = missing_parts("text-to-speech", {"tokenizer", "tts-acoustic"}, set())
        self.assertTrue(any("vocoder" in m and "audio-codec" in m for m in missing2))
        # Modifier rows need their base capability.
        missing3 = missing_parts("style-and-subject-adapters", {"lora"}, set())
        self.assertTrue(any("text-to-image" in m for m in missing3))
        self.assertEqual(
            missing_parts("style-and-subject-adapters", {"lora"}, {"text-to-image"}), [])

    def test_unknown_capability_is_refused(self):
        with self.assertRaises(KeyError):
            missing_parts("robotics-obscura", set(), set())

    def test_schema_file_matches_the_data(self):
        with open(os.path.join(ROOT, "registry", "schemas", "unx-task-roles.schema.json")) as f:
            schema = json.load(f)
        self.assertEqual(schema["properties"]["capabilities"]["minItems"], 19)
        self.assertEqual(schema["properties"]["task_id"]["const"], "UNX-TAX-11")
        self.assertEqual(TABLE["schema_version"], 1)
        self.assertEqual(TABLE["task_id"], "UNX-TAX-11")


if __name__ == "__main__":
    unittest.main()
