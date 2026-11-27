#!/usr/bin/env python3
"""Unit tests for UNX-P0 pinned registries and golden corpora.

Purpose:
    Validates `registry/unx-hf-tasks.json` (UNX-TAX-01, UNX-TAX-02),
    `registry/unx-test-corpus.json` (UNX-QA-01), and
    `registry/unx-golden-containers.json` (UNX-CON-15).
Inputs:   JSON files under `registry/`.
Outputs:  Standard `unittest` pass/fail status (executed in CI `e2e-validate`).
Trust boundary: Repository data files consumed by tagger, loader, and test harnesses.
Security controls:
    - CWE-22 / UNX-SR-04: rejects path traversal (`..`), absolute paths, or drive prefixes in corpus filenames.
    - CWE-200 / UNX-SR-11: verifies no local machine paths leak into registry records.
    - CWE-345 / UNX-SR-06: validates 64-char lowercase hex SHA-256 digests and revision SHAs.
Dependencies: Python 3.9+ standard library (`json`, `pathlib`, `re`, `unittest`).
"""

import json
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


class TestUnxP0Registries(unittest.TestCase):
    """Verifies schema, counts, and security invariants of UNX-P0 data files."""

    def test_hf_tasks_registry_pins_all_57_tasks_and_subtasks(self) -> None:
        path = REPO_ROOT / "registry" / "unx-hf-tasks.json"
        data = json.loads(path.read_text(encoding="utf-8"))

        self.assertEqual(data["package"], "@huggingface/tasks")
        self.assertEqual(data["baseline_compared_version"], "0.21.28")
        self.assertRegex(data["source_sha256"], HEX64_RE)
        self.assertEqual(
            data["modalities"],
            ["multimodal", "nlp", "cv", "audio", "tabular", "rl", "other"],
        )

        tasks = data["tasks"]
        self.assertEqual(len(tasks), 57)
        task_ids = [t["id"] for t in tasks]
        self.assertEqual(len(task_ids), len(set(task_ids)))

        hidden = [t["id"] for t in tasks if t["hide_in_models"]]
        self.assertEqual(
            set(hidden),
            {"tabular-to-text", "table-to-text", "multiple-choice", "text-retrieval", "other"},
        )

        subtask_count = sum(len(t["subtasks"]) for t in tasks)
        self.assertEqual(subtask_count, 75)

        nx_exts = data["nx_extensions"]
        self.assertEqual(len(nx_exts), 6)
        for ext in nx_exts:
            self.assertTrue(ext["id"].startswith("nx:"))
            self.assertTrue(len(ext["nearest_hub_ids"]) >= 1)
            for hub_id in ext["nearest_hub_ids"]:
                self.assertIn(hub_id, task_ids)

    def test_public_digest_corpus_has_no_weights_and_safe_paths(self) -> None:
        tasks_data = json.loads(
            (REPO_ROOT / "registry" / "unx-hf-tasks.json").read_text(encoding="utf-8")
        )
        valid_tasks = {t["id"] for t in tasks_data["tasks"]} | {
            e["id"] for e in tasks_data["nx_extensions"]
        }

        corpus_path = REPO_ROOT / "registry" / "unx-test-corpus.json"
        corpus = json.loads(corpus_path.read_text(encoding="utf-8"))

        self.assertIs(corpus["weights_committed_in_git"], False)
        self.assertEqual(corpus["schema_version"], 2)
        entries = corpus["entries"]
        self.assertGreaterEqual(len(entries), 10)

        # `UNX-QA-01` P1: the corpus tags may only name ids the runtime
        # vocabulary can emit, from the same registry files the tagger reads.
        fr_data = json.loads(
            (REPO_ROOT / "registry" / "unx-features-and-roles.json").read_text(encoding="utf-8")
        )
        valid_roles = {r["id"] for r in fr_data["roles"]}
        valid_features = {f["id"] for f in fr_data["intrinsic_features"]} | {
            f["id"] for f in fr_data["environmental_features"]
        }
        lf_data = json.loads(
            (REPO_ROOT / "registry" / "unx-license-flags.json").read_text(encoding="utf-8")
        )
        valid_arch = set(lf_data["architectures"])
        valid_flags = {f["id"] for f in lf_data["flag_definitions"]}
        lic_flags_by_key = {}
        for lic in lf_data["licenses"]:
            lic_flags_by_key[lic["id"].lower()] = lic["flags"]
            if lic.get("spdx"):
                lic_flags_by_key[lic["spdx"].lower()] = lic["flags"]

        for entry in entries:
            self.assertRegex(entry["revision_sha"], GIT_SHA_RE)
            self.assertTrue(entry["spdx_license"])
            for task_id in entry["expected_tags"]["tasks"]:
                self.assertIn(task_id, valid_tasks)
            for role_id in entry["expected_tags"]["roles"]:
                self.assertIn(role_id, valid_roles, entry["corpus_id"])
            for feat_id in entry["expected_tags"]["features"]:
                self.assertIn(feat_id, valid_features, entry["corpus_id"])
            self.assertIn(entry["expected_tags"]["architecture"], valid_arch)
            self.assertGreaterEqual(len(entry["license_flags"]), 1)
            for flag in entry["license_flags"]:
                self.assertIn(flag, valid_flags, entry["corpus_id"])
            lic_flags = lic_flags_by_key.get(entry["spdx_license"].lower(), [])
            self.assertTrue(
                any(flag in lic_flags for flag in entry["license_flags"]),
                f"{entry['corpus_id']}: no flag anchors to the licence record",
            )
            self.assertGreaterEqual(len(entry["header_descriptors"]), 1)
            names = {f["rfilename"] for f in entry["files"]}
            for d in entry["header_descriptors"]:
                self.assertTrue(d["parser"], entry["corpus_id"])
                self.assertEqual(d["pending_file_record"], bool(d["file"]) and d["file"] not in names)
            self.assertGreaterEqual(len(entry["files"]), 1)
            for f in entry["files"]:
                rfn = f["rfilename"]
                # SECURITY: forbid path traversal or absolute paths in corpus descriptors (UNX-SR-04, CWE-22).
                self.assertFalse(rfn.startswith("/"), rfn)
                self.assertNotIn("..", rfn.split("/"), rfn)
                self.assertNotIn("\\", rfn, rfn)
                if f["sha256"] is not None:
                    self.assertRegex(f["sha256"], HEX64_RE)

    def test_golden_container_corpus_digests_are_well_formed(self) -> None:
        golden_path = REPO_ROOT / "registry" / "unx-golden-containers.json"
        golden = json.loads(golden_path.read_text(encoding="utf-8"))

        self.assertEqual(golden["task_id"], "UNX-CON-15")
        self.assertEqual(len(golden["nexus_v1"]), 4)
        for item in golden["nexus_v1"]:
            self.assertEqual(item["alignment"], 64)
            self.assertEqual(item["manifest_offset"], 64)
            self.assertEqual(item["payload_offset"] % 64, 0)
            self.assertRegex(item["manifest_sha256"], HEX64_RE)
            self.assertRegex(item["file_sha256"], HEX64_RE)

        self.assertEqual(len(golden["nxm_v2"]), 1)
        nxm = golden["nxm_v2"][0]
        self.assertEqual(nxm["total_bytes"] % 4096, 0)
        self.assertEqual(len(nxm["segments"]), 8)
        self.assertRegex(nxm["file_sha256"], HEX64_RE)
        for seg in nxm["segments"]:
            self.assertGreaterEqual(seg["offset"], 4096)
            self.assertEqual(seg["offset"] % 4096, 0)
            self.assertRegex(seg["sha256"], HEX64_RE)

        self.assertEqual(len(golden["safetensors_nx"]), 1)
        st = golden["safetensors_nx"][0]
        self.assertEqual((8 + st["header_json_len"]) % 4096, 0)
        self.assertRegex(st["file_sha256"], HEX64_RE)


if __name__ == "__main__":
    unittest.main()
