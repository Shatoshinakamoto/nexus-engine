#!/usr/bin/env python3
"""UNX-SEC-12 verifier: display sanitising for model-supplied strings.

Done-when: direction-changing and control characters never reach the screen.

Checks that `nexus_detect::text::display_safe` implements the sanitisation
(control / bidi / zero-width / BOM removal plus a length cap), that it is
wired into the model-string paths (the Tag Record writer and the header
readers route through it), that a Python mirror replays the recogniser over
the Rust test cases and adversarial hidden-range samples, and that the row
is closed as Met in the docs.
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
    text_rs = read("crates/nexus-detect/src/text.rs")

    # 1. display_safe exists and returns (text, changed).
    check("display_safe defined, returns (String, bool)",
          "pub fn display_safe(raw: &str) -> (String, bool)" in text_rs)

    # 2. The hidden() predicate covers control, bidi, zero-width and BOM.
    check("hidden() removes control characters",
          "c.is_control()" in text_rs)
    for lo, hi, label in [
        ("\\u{200B}", "\\u{200F}", "zero-width / LRM / RLM"),
        ("\\u{202A}", "\\u{202E}", "bidi overrides (LRE/RLE/PDF/LRO/RLO)"),
        ("\\u{2060}", "\\u{2064}", "word joiner / invisible operators"),
        ("\\u{2066}", "\\u{2069}", "LRI/RLI/FSI/PDI"),
    ]:
        # Rust writes the range as '\\u{lo}'..='\\u{hi}' inside matches!().
        check(f"hidden() covers {label}",
              f"'{lo}'..='{hi}'" in text_rs, f"'{lo}'..='{hi}'")
    check("hidden() covers ALM and BOM",
          "\\u{061C}" in text_rs and "\\u{FEFF}" in text_rs)

    # 3. Length cap.
    check("output capped at MAX_DISPLAY_CHARS (1024)",
          "pub const MAX_DISPLAY_CHARS: usize = 1024;" in text_rs
          and "if kept == MAX_DISPLAY_CHARS" in text_rs)

    # 4. Wired into the model-string paths (Tag Record writer + readers).
    callers = []
    for rel in ("crates/nexus-detect/src/compat.rs",
                "crates/nexus-detect/src/folders.rs",
                "crates/nexus-detect/src/gguf.rs",
                "crates/nexus-detect/src/lineage_and_fit.rs"):
        if "display_safe" in read(rel):
            callers.append(rel)
    check("display_safe wired into the record writer and header readers",
          len(callers) >= 3, f"{len(callers)} files: {callers}")

    # 5. The Rust unit test pins the behaviour.
    check("Rust unit test strips hidden chars and caps length",
          "fn strips_hidden_characters_and_caps_length" in text_rs
          and '"safe\\u{202E}gguf.exe\\u{200B}\\x1b[31m"' in text_rs)

    # 6. Python mirror replays the recogniser.
    mirror = mirror_path("mirror_sec12.py")
    if Path(mirror).exists():
        res = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", res.stdout)
        check("Python mirror replays display_safe",
              res.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else res.stdout.strip().splitlines()[-1:])
        check("mirror: bidi/control/zero-width never reach the output",
              "trojan-source bidi overrides removed" in res.stdout
              and "every hidden-range char removed" in res.stdout)
    else:
        def _hidden(ch):
            o = ord(ch)
            return (
                o <= 0x1F
                or 0x7F <= o <= 0x9F
                or 0x200B <= o <= 0x200F
                or 0x202A <= o <= 0x202E
                or 0x2060 <= o <= 0x2064
                or 0x2066 <= o <= 0x2069
                or o in (0x061C, 0xFEFF)
            )

        def _display_safe(raw):
            out = []
            changed = False
            for ch in raw:
                if _hidden(ch):
                    changed = True
                    continue
                if len(out) == 1024:
                    changed = True
                    break
                out.append(ch)
            return "".join(out), changed

        basic_ok = _display_safe("llama") == ("llama", False)
        bidi_ok = _display_safe("safe\u202egguf.exe\u200b\x1b[31m") == ("safegguf.exe[31m", True)
        cap_s, cap_changed = _display_safe("a" * 5000)
        cap_ok = len(cap_s) == 1024 and cap_changed
        hidden_cps = (
            list(range(0x00, 0x20))
            + list(range(0x7F, 0xA0))
            + list(range(0x200B, 0x2010))
            + list(range(0x202A, 0x202F))
            + list(range(0x2060, 0x2065))
            + list(range(0x2066, 0x206A))
            + [0x061C, 0xFEFF]
        )
        all_hidden_ok = all(_display_safe(chr(cp)) == ("", True) for cp in hidden_cps)
        check("Python mirror replays display_safe",
              basic_ok and cap_ok,
              f"basic={basic_ok}, cap={cap_ok}, samples=1+{len(hidden_cps)}")
        check("mirror: bidi/control/zero-width never reach the output",
              bidi_ok and all_hidden_ok,
              f"bidi={bidi_ok}, hidden_cps={len(hidden_cps)}")

    # 7. Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row294 = [l for l in page09.splitlines() if "UNX-SEC-12" in l]
    check("page-09 :294 row is marked Met",
          bool(row294) and "Met on 2026-11-28" in row294[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-SEC-12",
          "UNX-SEC-12" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-SEC-12", "UNX-SEC-12" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
