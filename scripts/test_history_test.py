#!/usr/bin/env python3
"""Unit tests for scripts/history_test.py (TEST TOOLING, no network, no Docker).

Ported with the recorder from the P2P-AI repository (same author, Apache-2.0) on 2026-11-23. Lines marked
`gitleaks:allow` hold deliberately fake secrets that the redaction tests feed to the recorder.

Covers the security rules of the HistoryTest packer: redaction of secrets and personal details (CWE-532), the copy
rules (symlinks CWE-59, names CWE-22, secret-looking files CWE-312, size limits CWE-400), the checksum check that
finds changed, missing and added files, the chain link between runs, the generated INDEX.csv (CWE-1236), the
invalid mark and notes (append-only), and the wrapped command (argument list, exit code recorded).
Run: python3 -I scripts/test_history_test.py
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("history_test.py")
SPEC = importlib.util.spec_from_file_location("history_test", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load history_test.py")
H = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(H)

# Fake secrets, assembled at run time so secret scanners do not flag this test file.
FAKE_GH = "ghp_" + "a1B2" * 8
FAKE_PEM = "-----BEGIN EC " + "PRIVATE KEY-----\nMHcCAQEEIabc\n-----END EC " + "PRIVATE KEY-----"


def call(*argv: str) -> tuple[int, str]:
    """Run the tool in-process; returns (exit code, stdout+stderr)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            rc = H.main(list(argv))
        except SystemExit as e:
            rc = int(e.code or 0)
    return rc, out.getvalue()


class Redaction(unittest.TestCase):
    def test_secrets_are_blanked(self) -> None:
        text = "\n".join([
            "Authorization: Bearer abc123def456ghi789",
            "GATEWAY_ADMIN_KEY=supersecretvalue99",
            '      GATEWAY_SIGNING_KEY: "c2lnbmluZ2tleXZhbHVlMDAwMQ=="',  # gitleaks:allow (fake secret for the redaction test)
            "x-api-key: userkeyvalue0001 node_identity_seed=seedvalue00000001",
            '{"api_key": "sk_live_abcdefgh1234"}',  # gitleaks:allow (fake secret for the redaction test)
            "token " + FAKE_GH,
            FAKE_PEM,
            "postgres://app:hunter2secret@db:5432/x",
            "Set-Cookie: session=abcdef0123456789; Path=/",
            "mail someone@example.org now",
            r"C:\Users\realname\Projects\x and /home/realname/x and /home/user/x",
            "node at 192.168.1.50:9000 and 10.0.0.7 and 172.20.0.3, loopback 127.0.0.1, version 1.27.3",
        ])
        clean, counts = H.redact(text, extra=["MYHOSTNAME"])
        for leaked in ("abc123def456", "supersecretvalue99", "c2lnbmluZ2tleXZhbHVl", "userkeyvalue0001",  # gitleaks:allow (fake secret for the redaction test)
                       "seedvalue00000001", "sk_live_abcdefgh1234", FAKE_GH, "MHcCAQEEIabc",  # gitleaks:allow (fake secret for the redaction test)
                       "hunter2secret", "abcdef0123456789", "someone@example.org", "realname", "192.168.1.50",  # gitleaks:allow (fake secret for the redaction test)
                       "10.0.0.7", "172.20.0.3"):
            self.assertNotIn(leaked, clean)
        for kept in ("/home/user/x", "GATEWAY_ADMIN_KEY=", "127.0.0.1", "1.27.3", "[REDACTED:secret]",
                     "[REDACTED:username]", "[REDACTED:private-ip]", "[REDACTED:email]"):
            self.assertIn(kept, clean)
        self.assertEqual(H.hard_hits(clean), [])
        self.assertGreaterEqual(sum(counts.values()), 12)

    def test_ordinary_text_stays(self) -> None:
        text = ("max_tokens=4096 token_count: 12 Bearer authentication is basic operations PASSWORD=true ok 5 tests "
                "key: calc.py keyboard=qwertyuiop monkey=bananas123 PUBKEY_FILE: /run/keys/gateway.pub "
                "gateway_public_key_hex=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef "
                "GPG_KEY=0123456789ABCDEF0123456789ABCDEF01234567")  # gitleaks:allow (fake secret for the redaction test)
        clean, counts = H.redact(text)
        self.assertEqual(clean, text)
        self.assertEqual(counts, {})

    def test_redaction_is_stable(self) -> None:
        once, _ = H.redact("X_SECRET=abcdefgh1234 Bearer zzzz9999yyyy " + FAKE_PEM + " u://a:pw12345@h/ cookie: abcd1234efgh")  # gitleaks:allow (fake secret for the redaction test)
        twice, counts = H.redact(once)
        self.assertEqual(once, twice)
        self.assertEqual(counts, {})

    def test_extra_word(self) -> None:
        clean, _ = H.redact("built on MyBox-01 today", extra=["mybox-01"])
        self.assertEqual(clean, "built on [REDACTED:hostname] today")

    def test_counts_from_logs(self) -> None:
        self.assertEqual(H.count_results("Ran 13 tests in 0.1s\n\nFAILED (failures=1, errors=2, skipped=3)\n"),
                         {"passed": 7, "failed": 3, "skipped": 3, "unit": "tests"})
        self.assertEqual(H.count_results("--- PASS: TestA (0.00s)\n    --- FAIL: TestA/x (0.00s)\n--- SKIP: TestB\n"),
                         {"passed": 1, "failed": 1, "skipped": 1, "unit": "tests"})
        self.assertEqual(H.count_results("ok  \tp2p/gw\t1.2s\nFAIL\tp2p/x\t0.1s\n?   \tp2p/y\t[no test files]\n"),
                         {"passed": 1, "failed": 1, "skipped": 1, "unit": "packages"})
        self.assertIsNone(H.count_results("nothing to count here"))

    def test_counts_from_cargo_test(self) -> None:
        log = ("running 3 tests\ntest a ... ok\ntest b ... FAILED\ntest c ... ignored\n\n"
               "test result: FAILED. 1 passed; 1 failed; 1 ignored; 0 measured; 4 filtered out; finished in 0.01s\n\n"
               "running 10 tests\ntest result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.2s\n")
        self.assertEqual(H.count_results(log), {"passed": 11, "failed": 1, "skipped": 1, "unit": "tests"})
        self.assertNotEqual(H.count_results("test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")["unit"], "packages")


class PackAndVerify(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.hist = self.base / "HistoryTest"
        self.proj = self.base / "proj"
        (self.proj / "sub").mkdir(parents=True)
        (self.proj / "calc.py").write_text("def add(a, b):\n    return a - b\n")
        (self.proj / "sub" / "notes.txt").write_text("plain\n")
        self.n = 0

    def h(self, *argv: str) -> tuple[int, str]:
        return call("--dir", str(self.hist), *argv)

    def runs(self) -> list[Path]:
        return [self.hist / "runs" / i for i in H.run_ids(str(self.hist))]

    def add(self, *more: str) -> Path:
        """Record one run with `add`; returns its folder."""
        log = self.base / "run.log"
        if not log.exists():
            log.write_text("Ran 3 tests in 0.1s\n\nOK\nADMIN_KEY=topsecretvalue1\n")
        self.n += 1
        rc, out = self.h("add", "--area", "demo", "--kind", "unit", "--verdict", "pass", "--commit", "abcdef1234567",
                         "--when", "2026-11-11T08:45:%02dZ" % self.n, "--log", str(log), "--title", "Demo run", *more)
        self.assertEqual(rc, 0, out)
        return self.runs()[-1]

    def test_add_layout_and_verify(self) -> None:
        after = self.base / "after"
        after.mkdir()
        (after / "calc.py").write_text("def add(a, b):\n    return a + b\n")
        run = self.add("--input", str(self.proj), "--output", str(after), "--what", "adds two numbers",
                       "--note", "follow-up: none", "--env", "model=none", "--env-name", "GATEWAY_ADMIN_KEY",
                       "--source-path", r"D:\ci\logs", "--passed", "3", "--failed", "0", "--skipped", "0")
        self.assertEqual(run.name, "2026-11-11_084501Z_demo_abcdef1")
        for rel in ("RUN.md", "manifest.json", "command.txt", "environment.md", "results/summary.txt", "logs/run.log",
                    "projects/input/calc.py", "projects/input/sub/notes.txt", "projects/output/calc.py",
                    "projects/diff.patch", "NOTES.md"):
            self.assertTrue((run / rel).is_file(), rel)
        doc = json.loads((run / "manifest.json").read_text())
        meta = doc["run"]
        self.assertEqual((meta["record"], meta["verdict"], meta["dirty"], meta["passed"]), ("imported", "pass", False, 3))
        self.assertIsNone(doc["previous"])
        self.assertNotIn("topsecretvalue1", (run / "logs" / "run.log").read_text())
        self.assertIn("logs/run.log", meta["redactions"])
        patch = (run / "projects" / "diff.patch").read_text()
        self.assertIn("-    return a - b", patch)
        self.assertIn("+    return a + b", patch)
        self.assertIn("--- input/sub/notes.txt", patch)  # removed in the finished project
        md = (run / "RUN.md").read_text()
        for heading in ("## What was tested and why", "## How it was run", "## Results", "## Failures and analysis",
                        "## Verdict: pass", "## How to reproduce", "## Files in this snapshot",
                        "- **Machine:** cloud container", "adds two numbers", "passed 3, failed 0, skipped 0"):
            self.assertIn(heading, md)
        env = (run / "environment.md").read_text()
        self.assertIn("**model:** none", env)
        self.assertIn("`GATEWAY_ADMIN_KEY`", env)
        self.assertEqual(self.h("verify", "--no-gitleaks")[0], 0)
        index = (self.hist / "INDEX.csv").read_text().splitlines()
        self.assertEqual(index[0], ",".join(H.INDEX_COLUMNS))
        self.assertTrue(index[1].startswith(run.name + ",2026-11-11T08:45:01Z,demo,abcdef1,,cloud container,pass,3,0,0,"))
        self.assertIn("(runs/%s/RUN.md)" % run.name, (self.hist / "README.md").read_text())

    def test_chain_links_runs(self) -> None:
        first, second = self.add(), self.add()
        prev = json.loads((second / "manifest.json").read_text())["previous"]
        self.assertEqual(prev["run_id"], first.name)
        self.assertEqual(prev["manifest_sha256"], H.sha256_file(str(first / "manifest.json")))
        self.assertEqual(self.h("verify", "--no-gitleaks")[0], 0)
        # rewriting the first run, even with a fresh manifest, breaks the link kept by the second
        (first / "logs" / "run.log").write_text("Ran 99 tests\n")
        doc = json.loads((first / "manifest.json").read_text())
        H.write_manifest(str(first), doc["run"], doc["previous"])
        rc, out = self.h("verify", "--no-gitleaks")
        self.assertEqual(rc, 1)
        self.assertIn("chain: the manifest of %s changed" % first.name, out)

    def test_chain_correction_needs_exact_hashes_and_git_proof(self) -> None:
        """A CHAIN-CORRECTIONS.csv entry clears one broken link only with both exact hashes and Git proof."""
        first, second = self.add(), self.add()
        recorded = H.sha256_file(str(first / "manifest.json"))
        (first / "logs" / "run.log").write_text("Ran 99 tests\n")
        doc = json.loads((first / "manifest.json").read_text())
        H.write_manifest(str(first), doc["run"], doc["previous"])
        current = H.sha256_file(str(first / "manifest.json"))
        commit = "ab" * 20

        def write(rec: str, cur: str, proof: str) -> None:
            (self.hist / H.CHAIN_CORRECTIONS).write_text(
                "run_id,previous_run_id,recorded_sha256,current_sha256,proof_commit,date,reason\n"
                "%s,%s,%s,%s,%s,2026-12-06,test\n" % (second.name, first.name, rec, cur, proof))

        real = H.git_blob_sha256
        self.addCleanup(setattr, H, "git_blob_sha256", real)
        # 1. exact hashes, but Git cannot show the old manifest: still a failure
        write(recorded, current, commit)
        H.git_blob_sha256 = lambda c, r: None
        self.assertEqual(self.h("verify", "--no-gitleaks")[0], 1)
        # 2. Git proves the old manifest: passes, and the correction is printed even with --quiet
        H.git_blob_sha256 = lambda c, r: recorded if c == commit else None
        rc, out = self.h("verify", "--no-gitleaks", "--quiet")
        self.assertEqual(rc, 0, out)
        self.assertIn("note %s: chain link to %s corrected" % (second.name, first.name), out)
        # 3. any later change to the earlier manifest breaks it again
        (first / "logs" / "run.log").write_text("Ran 100 tests\n")
        H.write_manifest(str(first), doc["run"], doc["previous"])
        self.assertEqual(self.h("verify", "--no-gitleaks")[0], 1)
        # 4. a commit field that is not a full hex id (option injection attempt) is refused (CWE-88)
        write(recorded, H.sha256_file(str(first / "manifest.json")), "--output=/tmp/x")
        self.assertEqual(self.h("verify", "--no-gitleaks")[0], 1)

    def test_verify_finds_changes(self) -> None:
        run = self.add("--input", str(self.proj))
        (run / "logs" / "run.log").write_text("ok 99 tests\n")
        (run / "projects" / "input" / "calc.py").unlink()
        (run / "logs" / "extra.log").write_text("x\n")
        rc, out = self.h("verify", run.name)
        self.assertEqual(rc, 1)
        for want in ("changed: logs/run.log", "missing: projects/input/calc.py", "not in the manifest: logs/extra.log"):
            self.assertIn(want, out)

    def test_verify_flags_a_secret_added_later(self) -> None:
        run = self.add()
        (run / "NOTES.md").write_text("GATEWAY_ADMIN_KEY=leakedvalue1234\n")  # even in a file outside the manifest
        rc, out = self.h("verify", "--no-gitleaks")
        self.assertEqual(rc, 1)
        self.assertIn("looks like a secret (secret): NOTES.md", out)

    def test_repeated_runs_are_kept_as_a_sheet(self) -> None:
        ok = [sys.executable, "-c", "print('Ran 1 tests')"]
        rc, out = self.h("run", "--title", "t | = 1", "--area", "sheet", "--repeat", "3", "--target-seconds", "60", "--", *ok)
        self.assertEqual(rc, 0, out)
        run = next((self.hist / "runs").iterdir())
        sheet = (run / "results" / "summary.nxs").read_text()
        self.assertEqual(sum(line.startswith(("| 1 |", "| 2 |", "| 3 |")) for line in sheet.splitlines()), 3)
        self.assertIn("const Limit = 60", sheet)
        # A title is text in the sheet, never a table cell or a formula (CWE-94)
        self.assertTrue(sheet.splitlines()[0].startswith("// "))
        self.assertIn("results/summary.nxs", (run / "RUN.md").read_text())
        for bad in ("0", "101", "x"):
            self.assertNotEqual(self.h("run", "--title", "t", "--area", "sheet", "--repeat", bad, "--", *ok)[0], 0, bad)

    def test_the_example_sheet_is_what_the_recorder_writes(self) -> None:
        # scripts/cli_golden.py checks what `nexus-sheet print` makes of this file (plan OMS-E7)
        example = SCRIPT.parent.parent / "crates" / "nexus-sheet" / "examples" / "history.nxs"
        made = H.run_sheet("Three timed runs of one command (example)", [(12.3, 0), (11.9, 0), (14.2, 1)], 13.0)
        self.assertEqual(example.read_text(encoding="utf-8"), made)

    def test_note_and_invalidate_keep_the_run(self) -> None:
        run = self.add()
        before = H.sha256_file(str(run / "manifest.json"))
        self.assertEqual(self.h("note", run.name, "--text", "see the later run; PASSWORD=hunter2hunter2")[0], 0)
        self.assertEqual(self.h("invalidate", run.name, "--reason", "ran on a stale image")[0], 0)
        self.assertEqual(self.h("invalidate", run.name, "--reason", "second reason")[0], 0)
        self.assertEqual(before, H.sha256_file(str(run / "manifest.json")))
        self.assertNotIn("hunter2hunter2", (run / "NOTES.md").read_text())
        self.assertEqual((run / "INVALID.md").read_text().count("Reason: "), 2)  # appended, not replaced
        rc, out = self.h("verify", "--no-gitleaks")
        self.assertEqual(rc, 0, out)
        self.assertIn("(marked invalid)", out)
        row = (self.hist / "INDEX.csv").read_text().splitlines()[1]
        self.assertIn(",invalid,", row)
        self.assertIn("INVALID (ran on a stale image)", row)
        self.assertEqual(self.h("invalidate", "../x", "--reason", "r")[0], 2)

    def test_index_must_match_and_is_formula_safe(self) -> None:
        self.add("--branch-or-pr", "=cmd|' /C calc'!A0")
        text = (self.hist / "INDEX.csv").read_text()
        self.assertIn("'=cmd", text)  # SECURITY: no cell starts with a formula character (CWE-1236)
        (self.hist / "INDEX.csv").write_text(text.replace(",pass,", ",fail,"))
        rc, out = self.h("verify", "--no-gitleaks")
        self.assertEqual(rc, 1)
        self.assertIn("INDEX.csv", out)
        self.assertEqual(self.h("index")[0], 0)
        self.assertEqual(self.h("verify", "--no-gitleaks")[0], 0)

    def test_readme_text_is_kept(self) -> None:
        self.hist.mkdir()
        (self.hist / "README.md").write_text("# Title\n\nintro\n\n%s\nold\n%s\n\nfooter\n" % (H.INDEX_START, H.INDEX_END))
        run = self.add()
        text = (self.hist / "README.md").read_text()
        self.assertTrue(text.startswith("# Title\n\nintro\n"))
        self.assertTrue(text.endswith("\nfooter\n"))
        self.assertNotIn("\nold\n", text)
        self.assertIn(run.name, text)

    def test_copy_rules(self) -> None:
        (self.proj / ".env").write_text("X=1\n")
        (self.proj / "server.key").write_text("k\n")
        (self.proj / "model.gguf").write_bytes(b"GGUF")
        (self.proj / "big.bin").write_bytes(b"\x00" * (300 * 1024))
        (self.proj / ".git").mkdir()
        (self.proj / ".git" / "config").write_text("x\n")
        (self.proj / "node_modules").mkdir()
        (self.proj / "node_modules" / "x.js").write_text("x\n")
        (self.proj / "bad;name.txt").write_text("x\n")
        outside = self.base / "outside.txt"
        outside.write_text("outside the project\n")
        try:
            os.symlink(outside, self.proj / "link.txt")
            os.symlink(self.base, self.proj / "linkdir")
        except OSError:
            pass  # no symlink right (Windows without developer mode): the other rules are still checked
        run = self.add("--input", str(self.proj), "--max-file-mb", "0.25")
        stored = H.list_files(str(run / "projects" / "input"))
        self.assertEqual(stored, ["calc.py", "sub/notes.txt"])
        meta = json.loads((run / "manifest.json").read_text())["run"]
        reasons = {s["path"].split("/")[-1]: s["reason"] for s in meta["skipped_files"]}
        self.assertEqual(reasons[".env"], "secret-looking name")
        self.assertEqual(reasons["server.key"], "secret-looking name")
        self.assertEqual(reasons["bad;name.txt"], "name not allowed")
        self.assertIn("weights", reasons["model.gguf"])
        self.assertIn("limit", reasons["big.bin"])
        self.assertIn("node_modules", reasons)
        weights = next(s for s in meta["skipped_files"] if s["path"].endswith("model.gguf"))
        self.assertEqual(len(weights["sha256"]), 64)  # name, size and checksum are recorded instead of the file
        if (self.proj / "link.txt").is_symlink():
            self.assertEqual(reasons["link.txt"], "not a regular file")

    def test_long_log_keeps_head_and_tail(self) -> None:
        log = self.base / "run.log"
        log.write_text("FIRST LINE\n" + "x" * 400_000 + "\nLAST LINE\n")
        run = self.add("--max-file-mb", "0.1")
        text = (run / "logs" / "run.log").read_text()
        self.assertIn("FIRST LINE", text)
        self.assertIn("LAST LINE", text)
        self.assertIn("middle of the log left out", text)
        meta = json.loads((run / "manifest.json").read_text())["run"]
        self.assertEqual(meta["shortened_logs"][0]["size"], log.stat().st_size)

    def test_bad_arguments(self) -> None:
        for bad in (["--area", "../x"], ["--area", "Has Space"], ["--area", "ok", "--commit", "zz"],
                    ["--area", "ok", "--when", "yesterday"], ["--area", "ok", "--verdict", "invalid"]):
            args = ["add", "--results-text", "n", *(["--verdict", "pass"] if "--verdict" not in bad else []), *bad]
            self.assertEqual(self.h(*args)[0], 2, bad)
        self.assertEqual(self.h("add", "--area", "ok", "--verdict", "pass")[0], 2)  # a report needs the result text
        self.assertEqual(self.h("verify", "../../etc")[0], 2)
        self.assertEqual(self.runs(), [])
        leftovers = list((self.hist / "runs").iterdir()) if (self.hist / "runs").exists() else []
        self.assertEqual(leftovers, [])  # a refused record leaves nothing half-written behind

    def test_reported_run(self) -> None:
        rc, out = self.h("add", "--area", "pc-report", "--machine", "pc", "--verdict", "partial", "--commit",
                         "abcdef1", "--results-text", "24 of 25 checks passed", "--reason", "one check failed")
        self.assertEqual(rc, 0, out)
        run = self.runs()[0]
        self.assertEqual(json.loads((run / "manifest.json").read_text())["run"]["record"], "reported")
        md = (run / "RUN.md").read_text()
        self.assertIn("raw logs are not in this folder", md)
        self.assertIn("user PC (Windows)", md)
        self.assertIn("## Verdict: partial", md)

    def test_run_records_exit_code_and_output(self) -> None:
        base = ["run", "--area", "cmd", "--commit", "abcdef1"]
        rc, out = self.h(*base, "--", sys.executable, "-c", "print('hello from the test'); raise SystemExit(3)")
        self.assertEqual(rc, 0, out)  # recorded; the failure is in the record
        run = self.runs()[0]
        meta = json.loads((run / "manifest.json").read_text())["run"]
        self.assertEqual((meta["exit_code"], meta["verdict"], meta["record"]), (3, "fail", "captured"))
        self.assertIn("hello from the test", (run / "logs" / "output.log").read_text())
        self.assertIn("exit code 3", (run / "RUN.md").read_text())
        rc, _ = self.h(*base, "--strict", "--", sys.executable, "-c", "raise SystemExit(1)")
        self.assertEqual(rc, 1)
        # SECURITY: the command is an argument list; shell syntax is not interpreted (CWE-78).
        rc, _ = self.h(*base, "--", sys.executable, "-c", "import sys; print(sys.argv[1])", "$(echo injected); ls")
        last = self.runs()[-1]
        self.assertIn("$(echo injected); ls", (last / "logs" / "output.log").read_text())
        self.assertIn("$(echo injected); ls", (last / "command.txt").read_text())
        env = (last / "environment.md").read_text()
        self.assertIn("**OS:**", env)
        import getpass
        import socket
        for private in (socket.gethostname(), getpass.getuser()):
            if len(private) > 4:  # SECURITY: nothing that names the machine or the person is recorded
                self.assertNotIn(private, env + (last / "RUN.md").read_text())
        self.assertEqual(self.h("verify", "--quiet", "--no-gitleaks")[0], 0)


class NodeCounts(unittest.TestCase):
    """Added in nexus-engine: counts from Node's test runner (TAP), which also prints "ok 1 - name" lines."""

    def test_tap_summary(self) -> None:
        log = "ok 1 - a\nnot ok 2 - b\n1..2\n# tests 3\n# suites 0\n# pass 2\n# fail 1\n# skipped 0\n# todo 0\n"
        self.assertEqual(H.count_results(log), {"passed": 2, "failed": 1, "skipped": 0, "unit": "tests"})

    def test_go_lines_still_count_without_tap(self) -> None:
        self.assertEqual(H.count_results("ok  \texample.com/x\t0.1s\n")["unit"], "packages")


if __name__ == "__main__":
    unittest.main()
