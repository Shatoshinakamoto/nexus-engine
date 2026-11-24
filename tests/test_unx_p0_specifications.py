#!/usr/bin/env python3
"""Unit tests for UNX-P0 Stretch 1 specifications, schemas, registries, and isolation spike.

Purpose:
    Validates `registry/schemas/unx-*.schema.json`, `registry/unx-formats.json`,
    `registry/unx-features-and-roles.json`, `registry/unx-license-flags.json`,
    the `.nxm` v2.1 identity-vs-location digest split (`UNX-CON-16`), all four
    canonical production records (`UNX-DOC-11`), and the Linux `seccomp-bpf` +
    pre-opened `O_RDONLY` FD isolation profile (`UNX-RUN-21`).
Inputs:   Schemas and registries under `registry/` and spec docs under `docs/specs/`.
Outputs:  Standard `unittest` pass/fail status (executed in CI `e2e-validate`).
Trust boundary: Untrusted model metadata, container directories, and helper sandboxes.
Security controls:
    - CWE-345 / UNX-SR-09: rejects stored `"trust": "verified"` in Tag Records.
    - CWE-502 / UNX-SR-01: enforces `S2 => T4` and non-link actions in `unx-formats.json`.
    - CWE-347 / UNX-CON-16: proves `identity_root_sha256` invariance across relink/compaction.
    - CWE-250 / UNX-RUN-21: verifies `seccomp-bpf` blocks `openat` and `socket` while reading `ro_fd`.
Dependencies: Python 3.9+ standard library only.
"""

import copy
import ctypes
import hashlib
import json
import os
import pathlib
import platform
import re
import socket
import struct
import sys
import tempfile
import unittest
from typing import Any, Dict

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def validate_json_schema(instance: Any, schema: Dict[str, Any], path: str = "$") -> None:
    """Minimal deterministic Draft 2020-12 subset validator using stdlib only."""
    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(instance, dict):
            raise ValueError(f"{path}: expected object, got {type(instance).__name__}")
        for req in schema.get("required", []):
            if req not in instance:
                raise ValueError(f"{path}: missing required key '{req}'")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(instance.keys()) - set(props.keys())
            if extra:
                raise ValueError(f"{path}: unexpected keys {sorted(extra)}")
        for k, v in instance.items():
            if k in props:
                validate_json_schema(v, props[k], f"{path}.{k}")
    elif expected_type == "array":
        if not isinstance(instance, list):
            raise ValueError(f"{path}: expected array, got {type(instance).__name__}")
        if "minItems" in schema and len(instance) < schema["minItems"]:
            raise ValueError(f"{path}: len {len(instance)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            raise ValueError(f"{path}: len {len(instance)} > maxItems {schema['maxItems']}")
        if schema.get("uniqueItems"):
            rendered = [json.dumps(x, sort_keys=True) for x in instance]
            if len(rendered) != len(set(rendered)):
                raise ValueError(f"{path}: duplicate items")
        if "items" in schema:
            for idx, item in enumerate(instance):
                validate_json_schema(item, schema["items"], f"{path}[{idx}]")
    elif expected_type == "string":
        if not isinstance(instance, str):
            raise ValueError(f"{path}: expected string, got {type(instance).__name__}")
        if "minLength" in schema and len(instance) < schema["minLength"]:
            raise ValueError(f"{path}: string shorter than {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            raise ValueError(f"{path}: string longer than {schema['maxLength']}")
        if "pattern" in schema and not re.match(schema["pattern"], instance):
            raise ValueError(f"{path}: '{instance}' fails pattern {schema['pattern']}")
    elif expected_type == "integer":
        if isinstance(instance, bool) or not isinstance(instance, int):
            raise ValueError(f"{path}: expected integer, got {type(instance).__name__}")
        if "minimum" in schema and instance < schema["minimum"]:
            raise ValueError(f"{path}: {instance} < {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            raise ValueError(f"{path}: {instance} > {schema['maximum']}")
    elif expected_type == "number":
        if isinstance(instance, bool) or not isinstance(instance, (int, float)):
            raise ValueError(f"{path}: expected number, got {type(instance).__name__}")
        if "minimum" in schema and instance < schema["minimum"]:
            raise ValueError(f"{path}: {instance} < {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            raise ValueError(f"{path}: {instance} > {schema['maximum']}")
    elif expected_type == "boolean":
        if not isinstance(instance, bool):
            raise ValueError(f"{path}: expected boolean")

    if "const" in schema and instance != schema["const"]:
        raise ValueError(f"{path}: expected const {schema['const']!r}, got {instance!r}")
    if "enum" in schema and instance not in schema["enum"]:
        raise ValueError(f"{path}: {instance!r} not in enum {schema['enum']}")


def jcs_bytes(obj: Any) -> bytes:
    """Canonical JSON serializer (sorted keys, no whitespace, UTF-8) for integer/string trees."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class TestUnxP0Specifications(unittest.TestCase):
    """Tests UNX-P0 JSON Schemas, registries, container identity split, and Linux isolation."""

    def test_tag_record_schema_accepts_valid_and_rejects_spoofed_trust(self) -> None:
        schema = json.loads(
            (REPO_ROOT / "registry/schemas/unx-tag-record.schema.json").read_text("utf-8")
        )
        valid_record = {
            "tag_record_version": 1,
            "taxonomy": {"nx": "1.0.0", "hf_tasks": "0.22.27"},
            "rule_pack": {"version": "1.0.0", "sha256": "a" * 64},
            "subject": {
                "kind": "group",
                "id": "sha256:" + "b" * 64,
                "display_name": "qwen2.5-vl-instruct",
            },
            "modality": {"in": ["text", "image"], "out": ["text"]},
            "tasks": [
                {
                    "id": "image-text-to-text",
                    "trust": "derived",
                    "confidence": 0.98,
                    "completeness": "complete",
                    "evidence": [{"rule": "bind.projector-width", "saw": "proj_out==hidden_size"}],
                }
            ],
            "features": [{"id": "vision", "trust": "derived"}, {"id": "tools", "trust": "declared"}],
            "roles": [
                {"component": "sha256:" + "c" * 64, "role": "llm", "trust": "derived"},
                {"component": "sha256:" + "d" * 64, "role": "mm-projector", "trust": "derived"},
                {"component": "sha256:" + "e" * 64, "role": "vision-encoder", "trust": "derived"},
            ],
            "architecture": {
                "arch": "arch:qwen2",
                "structural_class": "DenseTransformer",
                "base_group": "base:qwen2.5-7b",
                "params": 7615616512,
                "context": 32768,
            },
            "format": {"container": "gguf", "encoding": "q4_k_m", "safety_class": "S0"},
            "governance": {
                "license": "apache-2.0",
                "license_flags": ["permissive", "commercial-allowed", "attribution"],
                "integrity": "digest-verified",
                "provenance": "imported",
            },
            "disagreements": [],
            "unknowns": ["languages"],
            "generated_at": "2026-11-24T22:00:00Z",
        }
        validate_json_schema(valid_record, schema)

        # SECURITY: stored Tag Record must never claim "verified" trust (UNX-SR-09).
        spoofed = copy.deepcopy(valid_record)
        spoofed["tasks"][0]["trust"] = "verified"
        with self.assertRaises(ValueError):
            validate_json_schema(spoofed, schema)

        # SECURITY: unexpected local_path field must be rejected (UNX-SR-11).
        leaked = copy.deepcopy(valid_record)
        leaked["local_path"] = "/home/user/models"
        with self.assertRaises(ValueError):
            validate_json_schema(leaked, schema)

    def test_format_registry_validates_and_enforces_s2_refusal_rules(self) -> None:
        schema = json.loads(
            (REPO_ROOT / "registry/schemas/unx-formats.schema.json").read_text("utf-8")
        )
        registry = json.loads((REPO_ROOT / "registry/unx-formats.json").read_text("utf-8"))
        validate_json_schema(registry, schema)

        ids = [f["id"] for f in registry["formats"]]
        self.assertEqual(len(ids), len(set(ids)))
        for fmt in registry["formats"]:
            if fmt["safety_class"] == "S2":
                # SECURITY: S2 code-carrying formats can never exceed T4 or link directly (UNX-SR-01, UNX-D5).
                self.assertEqual(fmt["planned_tier"], "T4", fmt["id"])
                self.assertIn(
                    fmt["default_action"],
                    {"convert-in-sandbox", "refuse-with-guidance"},
                    fmt["id"],
                )
                self.assertTrue(fmt.get("guidance"), f"{fmt['id']} missing refusal guidance")

    def test_roles_and_license_registries_enforce_contracts(self) -> None:
        fr = json.loads((REPO_ROOT / "registry/unx-features-and-roles.json").read_text("utf-8"))
        roles = fr["roles"]
        self.assertGreaterEqual(len(roles), 60)
        for role in roles:
            self.assertGreaterEqual(len(role["inputs"]), 1, role["id"])
            self.assertGreaterEqual(len(role["outputs"]), 1, role["id"])
            self.assertGreaterEqual(len(role["must_match"]), 1, role["id"])
            if role["group"] == "production":
                self.assertFalse(role["pipeline_bindable"], role["id"])

        lic = json.loads((REPO_ROOT / "registry/unx-license-flags.json").read_text("utf-8"))
        self.assertIn("arch:unknown", lic["architectures"])
        self.assertIn("base:unknown", lic["base_groups"])
        unk_lic = next(x for x in lic["licenses"] if x["id"] == "unknown")
        self.assertEqual(unk_lic["flags"], ["unknown"])

    def test_container_identity_root_survives_relink_and_compaction(self) -> None:
        schema = json.loads(
            (REPO_ROOT / "registry/schemas/unx-container-directory.schema.json").read_text("utf-8")
        )
        identity = {
            "legacy_digests": {
                "encrypted_segments_mask": 0,
                "segment_sha256": [str(i) * 64 for i in range(8)],
            },
            "blobs": [
                {
                    "sha256": "1" * 64,
                    "byte_len": "4194304",
                    "chunk_size_bytes": 1048576,
                    "chunk_tree_root_sha256": "2" * 64,
                    "kind": "single-file",
                }
            ],
            "components": [{"id": "comp-llm", "blob_sha256": "1" * 64, "roles": ["llm"]}],
            "bindings": [],
            "pipelines": [],
            "tag_record": {"tag_record_version": 1},
            "defaults": {"composite": {"temperature_milli": 700, "source": "user"}},
            "licenses": [{"id": "apache-2.0"}],
            "productions": [],
        }
        id_root_1 = hashlib.sha256(b"nxm-identity-v2.1:" + jcs_bytes(identity)).hexdigest()

        dir_linked = {
            "profile": {
                "version": "2.1",
                "min_reader_version": "2.1",
                "file_uuid": "12345678-1234-4123-8123-123456789abc",
                "generation": "1",
                "features": ["linked-store"],
            },
            "identity": identity,
            "location": {
                "legacy_extents": [{"offset": str(4096 * (i + 1)), "byte_len": "0"} for i in range(8)],
                "blob_locations": [
                    {
                        "sha256": "1" * 64,
                        "storage_mode": "linked",
                        "root_alias": "hf-cache",
                        "rel_path_hint": "qwen/model.gguf",
                    }
                ],
            },
            "identity_root_sha256": id_root_1,
            "ledger": {"generation": "1", "action": "create"},
        }
        validate_json_schema(dir_linked, schema)

        # Simulate packing + compacting to a new in-file offset: location & generation change, identity does not!
        dir_packed = copy.deepcopy(dir_linked)
        dir_packed["profile"]["generation"] = "2"
        dir_packed["location"]["blob_locations"] = [
            {
                "sha256": "1" * 64,
                "storage_mode": "packed",
                "offset": "36864",
                "byte_len": "4194304",
            }
        ]
        validate_json_schema(dir_packed, schema)
        id_root_2 = hashlib.sha256(
            b"nxm-identity-v2.1:" + jcs_bytes(dir_packed["identity"])
        ).hexdigest()
        self.assertEqual(id_root_1, id_root_2)
        self.assertNotEqual(jcs_bytes(dir_linked), jcs_bytes(dir_packed))

    def test_four_canonical_production_records_validate_against_schema(self) -> None:
        schema = json.loads(
            (REPO_ROOT / "registry/schemas/unx-production-record.schema.json").read_text("utf-8")
        )
        examples = [
            {
                "production_record_version": 1,
                "output_component_sha256": "a" * 64,
                "ledger_generation": "2",
                "job_kind": "adapter",
                "modality": "text",
                "tool": {
                    "id": "trl-peft",
                    "version": "0.15.2",
                    "spdx_license": "Apache-2.0",
                    "connection_mode": "user-installed-isolated",
                },
                "recipe_blob_sha256": "b" * 64,
                "parents": [{"sha256": "c" * 64, "relation": "adapter", "spdx_license": "Apache-2.0"}],
                "datasets": [
                    {"sha256": "d" * 64, "role": "training-set", "spdx_license": "Apache-2.0", "private_data": False}
                ],
                "inherited_license_flags": ["permissive", "commercial-allowed", "attribution"],
                "consent_record_ids": [],
                "evaluation_report_blob_sha256": "e" * 64,
                "evaluation_summary": {
                    "suite_id": "unx-text-eval-v1",
                    "primary_metric": "heldout_perplexity",
                    "base_score": 8.42,
                    "output_score": 7.91,
                    "passed_threshold": True,
                    "not_measured": ["adversarial_backdoor_triggers", "multilingual_drift"],
                },
                "created_at": "2026-11-24T22:10:00Z",
            },
            {
                "production_record_version": 1,
                "output_component_sha256": "1" * 64,
                "ledger_generation": "3",
                "job_kind": "merge",
                "modality": "text",
                "tool": {
                    "id": "mergekit",
                    "version": "0.0.5.1",
                    "spdx_license": "LGPL-3.0-only",
                    "connection_mode": "user-installed-isolated",
                },
                "recipe_blob_sha256": "2" * 64,
                "parents": [
                    {"sha256": "3" * 64, "relation": "merge", "spdx_license": "Apache-2.0"},
                    {"sha256": "4" * 64, "relation": "merge", "spdx_license": "MIT"},
                ],
                "datasets": [],
                "inherited_license_flags": ["permissive", "commercial-allowed", "attribution"],
                "consent_record_ids": [],
                "evaluation_report_blob_sha256": "5" * 64,
                "evaluation_summary": {
                    "suite_id": "unx-text-eval-v1",
                    "primary_metric": "heldout_perplexity",
                    "base_score": 7.80,
                    "output_score": 7.65,
                    "passed_threshold": True,
                    "not_measured": ["long_context_32k_recall"],
                },
                "created_at": "2026-11-24T22:11:00Z",
            },
            {
                "production_record_version": 1,
                "output_component_sha256": "6" * 64,
                "ledger_generation": "4",
                "job_kind": "quantize",
                "modality": "text",
                "tool": {
                    "id": "nexus-ollama",
                    "version": "0.1.0",
                    "spdx_license": "MIT OR Apache-2.0",
                    "connection_mode": "bundled-permissive-native",
                },
                "recipe_blob_sha256": "7" * 64,
                "parents": [{"sha256": "8" * 64, "relation": "quantized", "spdx_license": "Apache-2.0"}],
                "datasets": [
                    {"sha256": "9" * 64, "role": "calibration-set", "spdx_license": "Apache-2.0", "private_data": False},
                    {"sha256": "0" * 64, "role": "importance-matrix", "spdx_license": "Apache-2.0", "private_data": False},
                ],
                "inherited_license_flags": ["permissive", "commercial-allowed", "attribution"],
                "consent_record_ids": [],
                "evaluation_report_blob_sha256": "f" * 64,
                "evaluation_summary": {
                    "suite_id": "unx-quant-fidelity-v1",
                    "primary_metric": "kl_divergence_nats",
                    "base_score": 0.0,
                    "output_score": 0.041,
                    "weight_cosine_diagnostic": 0.972,
                    "passed_threshold": True,
                    "not_measured": ["code_execution_pass_at_1"],
                },
                "created_at": "2026-11-24T22:12:00Z",
            },
            {
                "production_record_version": 1,
                "output_component_sha256": "a1" * 32,
                "ledger_generation": "5",
                "job_kind": "fine-tune",
                "modality": "speech",
                "tool": {
                    "id": "piper-train",
                    "version": "1.2.0",
                    "spdx_license": "GPL-3.0-or-later",
                    "connection_mode": "user-installed-isolated",
                },
                "recipe_blob_sha256": "b2" * 32,
                "parents": [{"sha256": "c3" * 32, "relation": "finetune", "spdx_license": "MIT"}],
                "datasets": [
                    {"sha256": "d4" * 32, "role": "training-set", "spdx_license": "CC-BY-4.0", "private_data": True}
                ],
                "inherited_license_flags": ["commercial-allowed", "attribution"],
                "consent_record_ids": ["consent-spk-20261124a"],
                "evaluation_report_blob_sha256": "e5" * 32,
                "evaluation_summary": {
                    "suite_id": "unx-speech-eval-v1",
                    "primary_metric": "wer_pct",
                    "base_score": 6.8,
                    "output_score": 5.4,
                    "passed_threshold": True,
                    "not_measured": ["prosody_mos_human_panel"],
                },
                "created_at": "2026-11-24T22:13:00Z",
            },
        ]
        for ex in examples:
            validate_json_schema(ex, schema)

    @unittest.skipUnless(
        sys.platform == "linux" and platform.machine() == "x86_64",
        "Linux x86_64 seccomp-bpf spike check",
    )
    def test_linux_seccomp_bpf_parser_isolation_spike(self) -> None:
        """Executes the UNX-RUN-21 Linux parser helper isolation profile on a real child process."""
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        pr_set_no_new_privs, pr_set_seccomp, seccomp_mode_filter = 38, 22, 2
        seccomp_ret_allow, seccomp_ret_errno, eacces = 0x7FFF0000, 0x00050000, 13
        seccomp_ret_kill_process = 0x80000000
        audit_arch_x86_64 = 0xC000003E
        bpf_ld, bpf_w, bpf_abs, bpf_jmp, bpf_jeq, bpf_k, bpf_ret = (
            0x00, 0x00, 0x20, 0x05, 0x10, 0x00, 0x06,
        )

        # Block socket(41), connect(42), open(2), openat(257), creat(85), openat2(437), unlink(87), unlinkat(263)
        blocked_syscalls = [41, 42, 2, 257, 85, 437, 87, 263]
        insns = [
            struct.pack("HBBI", bpf_ld | bpf_w | bpf_abs, 0, 0, 4),
            struct.pack("HBBI", bpf_jmp | bpf_jeq | bpf_k, 1, 0, audit_arch_x86_64),
            struct.pack("HBBI", bpf_ret | bpf_k, 0, 0, seccomp_ret_kill_process),
            struct.pack("HBBI", bpf_ld | bpf_w | bpf_abs, 0, 0, 0),
        ]
        for nr in blocked_syscalls:
            insns.append(struct.pack("HBBI", bpf_jmp | bpf_jeq | bpf_k, 0, 1, nr))
            insns.append(struct.pack("HBBI", bpf_ret | bpf_k, 0, 0, seccomp_ret_errno | eacces))
        insns.append(struct.pack("HBBI", bpf_ret | bpf_k, 0, 0, seccomp_ret_allow))
        prog_bytes = b"".join(insns)

        class SockFprog(ctypes.Structure):
            _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_char_p)]

        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"GGUF\x03\x00\x00\x00")
            tpath = tf.name

        ro_fd = os.open(tpath, os.O_RDONLY)
        r_pipe, w_pipe = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r_pipe)
            ok = True
            if libc.prctl(pr_set_no_new_privs, 1, 0, 0, 0) != 0:
                ok = False
            buf = ctypes.create_string_buffer(prog_bytes)
            prog = SockFprog(len(insns), ctypes.cast(buf, ctypes.c_char_p))
            if libc.prctl(pr_set_seccomp, seccomp_mode_filter, ctypes.byref(prog), 0, 0) != 0:
                ok = False
            if os.pread(ro_fd, 4, 0) != b"GGUF":
                ok = False
            for attempt_fn in (
                lambda: open("/etc/passwd", "rb"),
                lambda: open(tpath + ".evil", "wb"),
                lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM),
            ):
                try:
                    attempt_fn()
                    ok = False
                except PermissionError:
                    pass
            os.write(w_pipe, b"PASS" if ok else b"FAIL")
            os.close(w_pipe)
            os._exit(0 if ok else 1)
        else:
            os.close(w_pipe)
            verdict = os.read(r_pipe, 16)
            os.close(r_pipe)
            _, status = os.waitpid(pid, 0)
            os.close(ro_fd)
            os.unlink(tpath)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            self.assertEqual(verdict, b"PASS")


if __name__ == "__main__":
    unittest.main()
