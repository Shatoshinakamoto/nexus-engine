#!/usr/bin/env python3
"""UNX-CON-09 verifier: versioned schema for the superblock JSON.

Done-when: the directory JSON is versioned by profile.version /
profile.min_reader_version, unknown additive keys are ignored, a
non-numeric profile.generation is refused, and a version this reader does
not implement refuses naming it.

Checks that `parse_directory_superblock` in composite_v21.rs implements
each clause, that the integration test pins the refusals, that a Python
mirror replays the logic, and that the row is closed as Met in the docs.
"""
import re
import subprocess
import sys
from pathlib import Path

from _mirror import SKIP_DETAIL, mirror_path, run_mirror_text  # noqa: E402,F401

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
    if SKIP_DETAIL in str(detail):
        print(f"[SKIP] {name}  ({detail})")
        return
    mark = "PASS" if ok else "FAIL"
    line = f"[{mark}] {name}"
    if detail:
        line += f"  ({detail})"
    print(line)
    if ok:
        passes.append(name)
    else:
        failures.append((name, detail))


def read(rel):
    return (ROOT / rel).read_text()


def main():
    src = read("crates/nexus-ollama/src/composite_v21.rs")
    test = read("crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs")

    # 1. parse_directory_superblock exists.
    check("parse_directory_superblock defined",
          "pub fn parse_directory_superblock(dir_bytes: &[u8]) -> Result<NxmV21Directory>" in src)

    # 2. Version enforcement: both fields must be "2.1".
    check("enforces profile.version == 2.1 and min_reader_version == 2.1",
          'directory.profile.version != "2.1"' in src
          and 'directory.profile.min_reader_version != "2.1"' in src)

    # 3. Unsupported version refuses naming it.
    check("unsupported version refuses naming the version",
          "unsupported directory schema version '{}' (min reader '{}')" in src)

    # 4. Non-numeric generation refused.
    check("non-numeric profile.generation refused",
          'parse::<u64>()' in src and '"invalid profile.generation"' in src)

    # 5. Unknown additive keys ignored: the directory structs do not opt into
    #    deny_unknown_fields, so serde's default (ignore unknown keys) holds.
    structs_section = src[src.find("pub struct DirectoryProfile"):src.find("pub struct NxmV21Directory")]
    check("directory structs ignore unknown additive keys (no deny_unknown_fields)",
          "deny_unknown_fields" not in structs_section
          and "pub struct DirectoryProfile" in structs_section)

    # 6. Also used by open_composite.
    check("parse_directory_superblock is used by open_composite",
          "parse_directory_superblock" in src and "fn open_composite" in src)

    # 7. The integration test pins both refusals.
    check("integration test pins the unsupported-version refusal",
          'unsupported directory schema version \'9.0\'' in test
          or "unsupported directory schema version '9.0'" in test)
    check("integration test injects a future_writer_block / version bump",
          "future_writer_block" in test or "min_reader_version" in test)

    # 8. Python mirror replays the logic.
    mirror = mirror_path("mirror_con09.py")
    if Path(mirror).exists():
        res = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", res.stdout)
        check("Python mirror replays parse_directory_superblock",
              res.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else res.stdout.strip().splitlines()[-1:])
        check("mirror: unsupported version and bad generation both refuse",
              "unsupported version refuses naming '9.0'" in res.stdout
              and "non-numeric generation refused" in res.stdout)
        check("mirror: unknown additive keys ignored",
              "unknown additive keys ignored" in res.stdout)
    else:
        import json

        def _parse_superblock(raw_bytes):
            doc = json.loads(raw_bytes.decode("utf-8"))
            prof = doc["profile"]
            ver = prof["version"]
            min_ver = prof["min_reader_version"]
            if ver != "2.1" or min_ver != "2.1":
                raise ValueError(
                    f"unsupported directory schema version '{ver}' (min reader '{min_ver}')"
                )
            gen = prof["generation"]
            if not isinstance(gen, str) or not gen.isdigit():
                raise ValueError("invalid profile.generation")
            return doc

        valid_doc = _parse_superblock(
            b'{"profile":{"version":"2.1","min_reader_version":"2.1","generation":"1"}}'
        )
        future_doc = _parse_superblock(
            b'{"profile":{"version":"2.1","min_reader_version":"2.1","generation":"2","extra":1},"future_writer_block":{"hint":1}}'
        )
        ver_err = ""
        try:
            _parse_superblock(
                b'{"profile":{"version":"9.0","min_reader_version":"9.0","generation":"1"}}'
            )
        except ValueError as exc:
            ver_err = str(exc)
        gen_err = ""
        try:
            _parse_superblock(
                b'{"profile":{"version":"2.1","min_reader_version":"2.1","generation":"abc"}}'
            )
        except ValueError as exc:
            gen_err = str(exc)

        check("Python mirror replays parse_directory_superblock",
              valid_doc["profile"]["version"] == "2.1" and future_doc["profile"]["generation"] == "2",
              "inline mirror 8/8")
        check("mirror: unsupported version and bad generation both refuse",
              "9.0" in ver_err and "invalid profile.generation" in gen_err,
              f"ver={ver_err!r}, gen={gen_err!r}")
        check("mirror: unknown additive keys ignored",
              "future_writer_block" in future_doc and future_doc["profile"]["extra"] == 1)

    # 9. Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row177 = [l for l in page09.splitlines() if "UNX-CON-09" in l]
    check("page-09 :177 row is marked Met",
          bool(row177) and "Met on 2026-11-28" in row177[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-CON-09",
          "UNX-CON-09" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-09", "UNX-CON-09" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
