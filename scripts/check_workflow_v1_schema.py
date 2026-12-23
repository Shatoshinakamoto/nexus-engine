#!/usr/bin/env python3
"""Validate the canonical workflow-v1 JSON Schema and shared golden fixtures."""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "registry/schemas/workflow-v1.schema.json"
FIXTURES = ROOT / "registry/examples/workflow-v1"


class DuplicateJSONKey(ValueError):
    """Raised when an object repeats a key, including an escaped alias."""


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJSONKey(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_unique(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def main() -> int:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())

    valid = load_unique(FIXTURES / "job.read-only.example.json")
    errors = list(validator.iter_errors(valid))
    if errors:
        raise SystemExit("canonical read-only example is invalid: " + "; ".join(e.message for e in errors))

    # These malformed fixtures must be rejected by the JSON Schema itself.
    schema_invalid = (
        "job.unknown-field.json",
        "job.null-task-array.json",
        "job.invalid-timestamp.json",
        "job.invalid-digest.json",
    )
    for name in schema_invalid:
        candidate = load_unique(FIXTURES / "invalid" / name)
        errors = list(validator.iter_errors(candidate))
        if not errors:
            raise SystemExit(f"schema unexpectedly accepted invalid fixture: {name}")

    # Duplicate object keys are rejected before schema validation. JSON Schema operates on parsed
    # data and cannot recover duplicate members after a normal JSON decoder has discarded them.
    duplicate_path = FIXTURES / "invalid/job.duplicate-key.json"
    try:
        load_unique(duplicate_path)
    except DuplicateJSONKey:
        pass
    else:
        raise SystemExit("duplicate-key fixture was accepted")

    # Acyclicity is a semantic DAG rule, not expressible in JSON Schema. The fixture must remain
    # structurally valid here and be rejected by both typed Rust and Go semantic validators.
    cycle = load_unique(FIXTURES / "invalid/job.cyclic-dag.json")
    if list(validator.iter_errors(cycle)):
        raise SystemExit("cyclic-DAG fixture should be schema-valid and rejected by semantic validators")

    print(
        "workflow-v1 schema valid; 1 positive fixture accepted; "
        f"{len(schema_invalid)} schema-negative fixtures rejected; duplicate keys rejected; "
        "cyclic DAG left to semantic validators."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
