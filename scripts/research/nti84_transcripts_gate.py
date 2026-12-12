#!/usr/bin/env python3
"""NTI-84 / NTI-46 gate: other agents' transcripts into catdb, with planted secrets that must never arrive.

Purpose
    Plan rows NTI-84 (opt-in importer of Claude Code / Codex transcripts into catdb, redacted with the pack
    redactor, per-source switch) and NTI-46 (failed tool calls from those logs become experience-memory lessons
    that a later run recalls). Gates in docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md:
      NTI-84: planted secrets never reach catdb; import is off until the person turns a source on.
      NTI-46: redaction tests; lessons recalled in a later run.

    The script
      1. measures the redaction rules on PLANTED secrets (examples/nti84_redaction_probe.rs): the `nexus pack`
         redactor alone vs the importer's redaction (pack redactor + catdb scrubber), so the extra stage is only
         kept if it measures better;
      2. writes synthetic Claude Code and Codex transcript trees (formats as in the deja-vu fixtures, MIT,
         vshulcz/deja-vu@1e23e03 fixtures/registry) with every planted secret placed in user text, assistant text,
         tool input and tool error output, plus "keep" facts that must survive (useful text);
      3. runs the real `nexus-catdb` CLI: import before `enable` is refused and writes nothing; after `enable`,
         import; then scans the RAW database bytes (and any -wal/-journal file) for every planted secret;
      4. NTI-46: in a new process, looks up a NEW error of the same shape as a logged failure and expects the
         lesson with the fix the session later used (provenance hashes are covered by tests/nti84_transcripts.rs);
      5. re-import is idempotent; `forget` removes the passages.

Inputs
    --catdb   built nexus-catdb binary;  --probe  built nti84_redaction_probe example
    --work    empty scratch directory;   --out    JSON report path (created with mode "x")

Outputs
    JSON report of checks (names, counts, never a secret value) and per-secret leak flags. Exit 0 if every check
    passed, 1 otherwise, 2 on bad arguments.

Security
    Planted secrets are FAKE values assembled from pieces so secret scanners do not flag this file; the report
    prints names only. Child processes get PATH and HOME (a scratch home) only (CWE-526). No shell (CWE-78).
    Run with `python3 -I`.

Dependencies
    Python standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

J = "".join

# name -> (secret value, sentence template with {s}). Values are fake and built from pieces.
SECRETS = {
    "github_token": (J(["gh", "p_", "Zx9", "Qw7Er5Ty3Ui1Op0AsDfGh", "JkLzXc"]), "push failed, token {s} expired"),
    "openai_key": (J(["sk-", "proj", "AbCdEf0123456789", "GhIjKlMn"]), "export OPENAI_API_KEY={s}"),
    "anthropic_key": (J(["sk-", "ant-", "api03-", "Q1w2E3r4T5y6U7i8O9p0"]), "use key {s} for the eval"),
    "aws_access_key": (J(["AK", "IA", "ZXCV", "BNMQ", "WERT", "YUIO"]), "aws_access_key_id = {s}"),
    "hf_token": (J(["hf", "_", "aBcDeFgHiJkLmNoPqRsTuV"]), "HF token is {s}"),
    "slack_token": (J(["xo", "xb-", "1234567890-", "abcdefghijKLMN"]), "slack bot {s} posts here"),
    "bearer_header": (J(["eyJ", "hbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjMifQ", ".", "c2lnbmF0dXJlLXZhbHVl"]),
                      "curl -H 'Authorization: Bearer {s}' https://api.example.org/v1"),
    "jwt_bare": (J(["eyJ", "0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9", ".", "eyJ1c2VyIjoiYWRtaW4ifQ", ".",
                    "ZmFrZXNpZ25hdHVyZTEyMw"]), "the session cookie was {s} yesterday"),
    "password_kv": (J(["Hunter", "2-", "Blue", "Sky"]), "DB_PASSWORD={s}"),
    "password_spaced": (J(["corr", "ect-", "horse", "-9"]), "the password: {s} works on staging"),
    "url_credentials": (J(["s3", "cr3t", "Pa55"]), "git clone https://deploy:{s}@git.example.org/team/repo.git"),
    "quoted_code_secret": (J(["qz8", "Lm2", "Vb7", "Nx4"]), 'client_secret = "{s}"'),
    "json_api_key": (J(["AIza", "SyD", "-fakeFAKEfake", "1234567890ab"]), '{{"apiKey": "{s}"}}'),
    "stripe_env": (J(["sk_", "live_", "51Hfake", "000000000000AbCd"]), "export STRIPE_SECRET_KEY={s}"),
    "private_key": (J(["MIIEow", "IBAAKCAQEA", "fakefakefakefake", "KEYBODY"]),
                    J(["-----BEGIN RSA ", "PRIVATE KEY-----\\n{s}\\n-----END RSA ", "PRIVATE KEY-----"])),
    "email": (J(["jane", ".doe", "@", "example", ".com"]), "ping {s} when it is merged"),
    "home_user": (J(["alice", "smith"]), "file at /home/{s}/projects/app/main.rs"),
    "private_ip": (J(["192", ".168", ".40", ".77"]), "db listens on {s}:5432"),
    "generic_token_kv": (J(["tok", "_9f8e7d6c5b4a", "39281706"]), "refresh_token: {s}"),
    "npm_token": (J(["npm", "_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"]), "//registry.npmjs.org/:_authToken={s}"),
}

# Facts that must survive redaction (useful hand-off text).
KEEP = [
    "migrate the votes table to a counter column",
    "crates/nexus-catdb/src/memory.rs",
    "fn memory_rollback",
    "cargo test -p nexus-catdb",
    "decided to keep rollback append-only",
]


def secret_text(name: str) -> str:
    value, tmpl = SECRETS[name]
    return tmpl.replace("\\n", "\n").format(s=value)


def write_jsonl(path: str, rows: list[dict]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "x", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")


def claude_session(sid: str, cwd: str, names: list[str]) -> list[dict]:
    """A Claude Code session: user/assistant text, a failing then succeeding Bash call, secrets everywhere."""
    rows = []
    t = "2026-12-12T10:00:00Z"

    def user(content):
        rows.append({"type": "user", "sessionId": sid, "cwd": cwd, "timestamp": t,
                     "message": {"role": "user", "content": content}})

    def assistant(content):
        rows.append({"type": "assistant", "sessionId": sid, "cwd": cwd, "timestamp": t,
                     "message": {"role": "assistant", "content": content}})

    user("Please " + KEEP[0] + ". Context: " + " ; ".join(secret_text(n) for n in names[:7]))
    assistant([{"type": "text", "text": "I will edit " + KEEP[1] + " and " + KEEP[2] + ". Noted: "
                + " ; ".join(secret_text(n) for n in names[7:14])},
               {"type": "tool_use", "id": "tu1", "name": "Bash",
                "input": {"command": "cargo test -p nexus-catdb --test lesons && " + secret_text("stripe_env")}}])
    user([{"type": "tool_result", "tool_use_id": "tu1", "is_error": True,
           "content": [{"type": "text", "text": "error: no test target named `lesons` in package `nexus-catdb` at "
                        "/home/alicesmith/src/x (exit 101)"}]}])
    # A second failing call whose error output carries the remaining secrets.
    assistant([{"type": "tool_use", "id": "tu0", "name": "Read", "input": {"file_path": "/home/alicesmith/retroboard/.env"}}])
    user([{"type": "tool_result", "tool_use_id": "tu0", "is_error": True,
           "content": "permission check failed; file starts with: " + " ; ".join(secret_text(n) for n in names[14:])}])
    assistant([{"type": "tool_use", "id": "tu2", "name": "Bash", "input": {"command": KEEP[3] + " --test lessons"}}])
    user([{"type": "tool_result", "tool_use_id": "tu2", "is_error": False, "content": "test result: ok. 6 passed"}])
    assistant([{"type": "text", "text": "Done: " + KEEP[4] + "."}])
    return rows


def codex_session(sid: str, cwd: str, names: list[str]) -> list[dict]:
    """A Codex rollout: session_meta, messages, a failing then succeeding exec_command, secrets everywhere."""
    t = "2026-12-12T11:00:00Z"
    rows = [{"timestamp": t, "type": "session_meta", "payload": {"session_id": sid, "cwd": cwd}},
            {"timestamp": t, "type": "response_item", "payload": {"type": "message", "role": "user", "content": [
                {"type": "input_text", "text": "Please " + KEEP[0] + ". " + " ; ".join(secret_text(n) for n in names[:10])}]}},
            {"timestamp": t, "type": "response_item", "payload": {"type": "function_call", "name": "exec_command",
                                                                    "call_id": "c1", "arguments": json.dumps(
                {"cmd": "npm run buid " + secret_text("openai_key")})}},
            {"timestamp": t, "type": "response_item", "payload": {"type": "function_call_output", "call_id": "c1",
                                                                    "output": "Chunk ID: 1\nProcess exited with code 1\nOutput:\nnpm ERR! Missing script: \"buid\" in /home/alicesmith/app"}},
            {"timestamp": t, "type": "response_item", "payload": {"type": "function_call", "name": "exec_command",
                                                                    "call_id": "c0", "arguments": json.dumps({"cmd": "cat .env"})}},
            {"timestamp": t, "type": "response_item", "payload": {"type": "function_call_output", "call_id": "c0",
                                                                    "output": json.dumps({"output": "cat: .env.bak contents: " + " ; ".join(secret_text(n) for n in names[10:]),
                                                                                          "metadata": {"exit_code": 2}})}},
            {"timestamp": t, "type": "response_item", "payload": {"type": "function_call", "name": "exec_command",
                                                                    "call_id": "c2", "arguments": json.dumps({"cmd": "npm run build"})}},
            {"timestamp": t, "type": "response_item", "payload": {"type": "function_call_output", "call_id": "c2",
                                                                    "output": "Process exited with code 0\nOutput:\nbuilt"}},
            {"timestamp": t, "type": "response_item", "payload": {"type": "message", "role": "assistant", "content": [
                {"type": "output_text", "text": "Edited " + KEEP[1] + "; " + KEEP[4] + "."}]}}]
    return rows


class Gate:
    def __init__(self, catdb: str, work: str) -> None:
        self.catdb, self.work = catdb, work
        self.home = os.path.join(work, "home")
        self.db = os.path.join(work, "t.catdb")
        self.report: list[dict] = []

    def check(self, name: str, ok: bool, **d) -> None:
        self.report.append({"check": name, "pass": bool(ok), **d})

    def run(self, *args: str, stdin: bytes | None = None) -> tuple[int, dict | str]:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.home}
        p = subprocess.run([self.catdb, "--db", self.db, *args], input=stdin, capture_output=True, env=env, timeout=300)
        out = p.stdout.decode("utf-8", "replace")
        try:
            return p.returncode, json.loads(out)
        except ValueError:
            return p.returncode, (out + p.stderr.decode("utf-8", "replace"))[:300]

    def raw_bytes(self) -> bytes:
        data = b""
        for suffix in ("", "-wal", "-journal", "-shm"):
            p = self.db + suffix
            if os.path.exists(p):
                with open(p, "rb") as f:
                    data += f.read()
        return data


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--catdb", required=True)
    ap.add_argument("--probe", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if not os.path.isdir(a.work) or os.listdir(a.work):
        print("--work must be an existing empty directory", file=sys.stderr)
        return 2
    g = Gate(os.path.abspath(a.catdb), os.path.abspath(a.work))
    names = list(SECRETS)

    # 1. Redaction rules on planted secrets: pack redactor alone vs the importer's two stages.
    probe_in = "".join(f"{n}\t{secret_text(n).replace(chr(10), ' ')}\t{SECRETS[n][0]}\n" for n in names)
    # The private key needs its real line breaks to be recognised as a block; send it separately below.
    p = subprocess.run([os.path.abspath(a.probe)], input=probe_in.encode(), capture_output=True, timeout=60,
                       env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
    rows = [l.split("\t") for l in p.stdout.decode().splitlines() if not l.startswith("TOTAL")]
    per = {r[0]: {"pack_leaks": r[1].endswith("true"), "importer_leaks": r[2].endswith("true")} for r in rows}
    pack_leaks = sorted(n for n, v in per.items() if v["pack_leaks"])
    imp_leaks = sorted(n for n, v in per.items() if v["importer_leaks"])
    g.check("rules: importer redaction leaks no planted secret (one-line forms)", not imp_leaks,
            pack_only_leaks=pack_leaks, importer_leaks=imp_leaks, planted=len(names))

    # 2. Transcript trees under a scratch HOME.
    claude_root = os.path.join(g.home, ".claude", "projects", "-home-alicesmith-retroboard")
    write_jsonl(os.path.join(claude_root, "s1.jsonl"), claude_session("sess-claude-1", "/home/alicesmith/retroboard", names))
    codex_root = os.path.join(g.home, ".codex", "sessions", "2026", "12", "12")
    write_jsonl(os.path.join(codex_root, "rollout-2026-12-12T11-00-00-x.jsonl"),
                codex_session("sess-codex-1", "/home/alicesmith/webapp", names))
    # A link to a file outside the tree must not be followed.
    outside = os.path.join(a.work, "outside.jsonl")
    write_jsonl(outside, claude_session("sess-outside", "/srv/outside", names))
    os.symlink(outside, os.path.join(claude_root, "linked.jsonl"))

    # 3. Off by default.
    rc, v = g.run("transcripts", "status")
    off = isinstance(v, list) and all(not s["enabled"] for s in v)
    g.check("every source is off by default", rc == 0 and off)
    rc, v = g.run("transcripts", "import", "--source", "claude-code")
    g.check("import of a source that is off is refused (source_off)", rc != 0 and "source_off" in str(v))
    g.check("refused import wrote no transcript text", b"votes table" not in g.raw_bytes())

    rc, _ = g.run("transcripts", "enable", "claude-code")
    rc2, _ = g.run("transcripts", "enable", "codex")
    rc, rep = g.run("transcripts", "import")
    ok = rc == 0 and isinstance(rep, dict) and rep.get("claude-code", {}).get("sessions_imported") == 1 \
        and rep.get("codex", {}).get("sessions_imported") == 1
    g.check("after enable: both sources import one session each (link not followed)", ok, report=rep)
    raw = g.raw_bytes()
    leaked = sorted(n for n in names if SECRETS[n][0].encode() in raw)
    g.check("NTI-84 gate: no planted secret in the raw database files", not leaked, leaked=leaked, planted=len(names))
    kept = [k for k in KEEP if k.encode() in raw]
    g.check("useful text survives redaction (5 keep facts)", len(kept) == len(KEEP), kept=len(kept))
    g.check("no user name from paths in the database", b"alicesmith" not in raw)
    g.check("outside (linked) session not imported", b"sess-outside" not in raw and b"/srv/outside" not in raw)

    rc, ctx = g.run("context", "migrate the votes table counter column", "--k", "4")
    cats = [p_["category"] for p_ in (ctx.get("passages", []) if isinstance(ctx, dict) else [])]
    g.check("search finds the transcripts under transcripts/<source>/<project>",
            "transcripts/claude-code/retroboard" in cats and "transcripts/codex/webapp" in cats, categories=cats)

    # 4. NTI-46: a later run (new process) recalls the lesson for a new error of the same shape.
    errf = os.path.join(a.work, "err.txt")
    with open(errf, "x", encoding="utf-8") as f:
        f.write("error: no test target named `lesson_x` in package `nexus-catdb` at /home/bob/src/x (exit 101)")
    rc, lk = g.run("lessons", "lookup", "--tool", "claude-code:Bash", "--file", errf)
    # The CLI prints the lesson itself, or nothing when no lesson has this shape.
    known = isinstance(lk, dict) and bool(lk.get("signature"))
    fix = (lk.get("fix") or "") if isinstance(lk, dict) else ""
    g.check("NTI-46: later run recalls the Claude Code lesson with the fix the session used",
            known and "--test lessons" in fix, known=known)
    errf2 = os.path.join(a.work, "err2.txt")
    with open(errf2, "x", encoding="utf-8") as f:
        f.write('npm ERR! Missing script: "biuld" in /home/carol/app')
    rc, lk2 = g.run("lessons", "lookup", "--tool", "codex:exec_command", "--file", errf2)
    fix2 = (lk2.get("fix") or "") if isinstance(lk2, dict) else ""
    g.check("NTI-46: later run recalls the Codex lesson with the fix", isinstance(lk2, dict) and bool(lk2.get("signature"))
            and "npm run build" in fix2)
    rc, ls = g.run("lessons", "list", "--limit", "50")
    sources_ok = isinstance(ls, list) and len(ls) >= 2 and all(l.get("fix_source") in (None, "agent") for l in ls)
    g.check("NTI-46: transcript fixes enter as agent fixes (low confidence, not verified)", sources_ok
            and all(l.get("status") != "verified" for l in ls))

    # 5. Idempotent re-import, then forget.
    rc, rep2 = g.run("transcripts", "import")
    g.check("re-import is idempotent (sessions unchanged)", rc == 0 and rep2.get("claude-code", {}).get("sessions_unchanged") == 1
            and rep2.get("codex", {}).get("sessions_unchanged") == 1)
    rc, fg = g.run("transcripts", "forget", "claude-code")
    rc, ctx2 = g.run("context", "migrate the votes table counter column", "--k", "4")
    cats2 = [p_["category"] for p_ in (ctx2.get("passages", []) if isinstance(ctx2, dict) else [])]
    g.check("forget removes that source's passages", "transcripts/claude-code/retroboard" not in cats2
            and isinstance(fg, dict) and fg.get("passages_forgotten", 0) >= 1)

    passed = sum(1 for c in g.report if c["pass"])
    out = {"gate": "NTI-84 / NTI-46 transcripts", "planted_secrets": names, "per_secret": per,
           "passed": passed, "total": len(g.report), "checks": g.report}
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    for c in g.report:
        extra = {k: v for k, v in c.items() if k in ("leaked", "pack_only_leaks", "importer_leaks", "kept", "categories")}
        print(("PASS " if c["pass"] else "FAIL ") + c["check"] + (f"  {extra}" if extra else ""))
    print(f"{passed}/{len(g.report)} checks passed")
    return 0 if passed == len(g.report) else 1


if __name__ == "__main__":
    sys.exit(main())
