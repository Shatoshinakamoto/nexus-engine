#!/usr/bin/env python3
"""scripts/real/dst_long_lesson.py -- one long distillation lesson with a pass rule fixed before it starts (DST-14).

Purpose
    Answer one question with real models: does a lesson make the student's own answers better? It runs
    `nexus-runtime distil` once and judges the report by a rule that is given on the command line before anything is
    trained, so the number of held-out questions and the meaning of "pass" cannot be chosen after seeing the result.
    Works the same on Linux and Windows (no shell, no bash).

Usage
    dst_long_lesson.py --runtime BIN --student FILE --teacher FILE --rows DIR --items FILE --out DIR
                       --steps N --check-answers N [--lr X] [--text reference|teacher|student] [--need better|kept]
                       [--student-sha256 HEX] [--teacher-sha256 HEX] [--continue]

    --runtime BIN        built `nexus-runtime` program
    --student FILE       the model that learns (`.nexus` or GGUF)
    --teacher FILE       the model that teaches
    --rows DIR           folder with train.jsonl and heldout.jsonl (scripts/real/dst_rows_gsm8k.py writes it)
    --items FILE         benchmark items (JSONL); training rows that repeat one are removed by the job
    --out DIR            new folder for adapter.nxu, run.json and summary.json; must not exist yet, except with --continue
    --steps N            optimiser steps, 1..100000
    --check-answers N    held-out rows the student answers before and after, 0..2000. Fix it before the run:
                         `nexus-distil answer-rows --gain-percent G` says how many rows a gain of G points needs
    --lr X               learning rate, default 0.0002 (the job's default). Lower it when a pilot ends with
                         `norm_too_large`
    --text reference|teacher|student
                         default `reference`: the rows' own answers with the teacher's word probabilities (same
                         vocabulary needed, fast). `teacher`: the teacher writes the answers (any two models, slow).
                         `student`: the student writes them and the teacher's word probabilities correct it (same
                         vocabulary needed)
    --need better|kept   the pass rule, default `better`: the adapter was kept AND its answers are proven better
                         (at least 100 rows, at least 6 changed answers, gain of at least 2 %, Wilson 95 % bound).
                         `kept` only asks that the job kept the adapter
    --student-sha256, --teacher-sha256
                         expected SHA-256 of the model files; a different file ends the run before any training
    --continue           go on with a run in --out that was cut off (restart, power). Give the same options as before;
                         other values are refused, so the pass rule cannot change on the way. Finished parts are
                         read from <out>/checkpoint and the result is the same as without the cut

Exit status
    0 the pass rule holds; 1 it does not (the lesson ran, the result is in summary.json); 2 bad input or the job
    itself failed.

Inputs (trust boundaries)
    * Model and row files are named by the caller and handed to `nexus-runtime`, which checks them itself. With the
      two SHA-256 options the model files are hashed here first, so a run on another machine uses the same bytes
      (CWE-494). This script does not choose the teacher and knows no licences: `nexus-distil pairs` does both.
    * The job is started with a fixed argument list and no shell (CWE-78). Its report is parsed with the json module.
    * --out must be new, or hold an unfinished run of this script with the same rule, so no result is overwritten
      (CWE-73). The signing keys of the adapter (Ed25519 and, beside it, ML-DSA-65) are throwaways made by the job
      inside --out and removed when the job ends: the signed adapter only needs the public halves. No key or path is
      printed (CWE-532).

Outputs
    <out>/rule.json (the settings and the pass rule, written before anything runs), <out>/checkpoint (finished parts,
    with training text; removed when the summary is written), <out>/adapter.nxu (only when kept), <out>/run.json (the
    job's report, input of `nexus-distil result`), <out>/summary.json and the same summary on stdout.

Dependencies
    Python 3 standard library only. Run it with `python3 -I`. No network, no GPU.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

MAX_STEPS = 100_000
MAX_HELDOUT = 2000
# The rule's floor: fewer rows can never prove a lesson better (crates/nexus-distil/src/select.rs Rule::LOCAL).
MIN_ROWS_FOR_BETTER = 100


def die(code: str) -> None:
    """Ends with a short code on stderr and exit status 2; no file content is echoed (CWE-209)."""
    print(f"error: {code}", file=sys.stderr)
    sys.exit(2)


def sha256_file(path: str) -> str:
    """SHA-256 of a file, read in 1 MiB pieces so a model of any size fits in memory."""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for piece in iter(lambda: f.read(1 << 20), b""):
                h.update(piece)
    except OSError:
        die("model_unreadable")
    return h.hexdigest()


def check_pin(path: str, want: str | None) -> str | None:
    """Returns the file's SHA-256 when a pin was given; ends the run when it differs (CWE-494)."""
    if want is None:
        return None
    if not re.fullmatch(r"[0-9a-f]{64}", want):
        die("bad_sha256")
    got = sha256_file(path)
    if got != want:
        die("model_is_not_the_pinned_file")
    return got


def main() -> None:
    ap = argparse.ArgumentParser(description="One long distillation lesson with a pass rule fixed beforehand.")
    for name in ("runtime", "student", "teacher", "rows", "items", "out"):
        ap.add_argument(f"--{name}", required=True)
    ap.add_argument("--steps", required=True, type=int)
    ap.add_argument("--check-answers", required=True, type=int)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--text", choices=["reference", "teacher", "student"], default="reference")
    ap.add_argument("--need", choices=["better", "kept"], default="better")
    ap.add_argument("--student-sha256")
    ap.add_argument("--teacher-sha256")
    ap.add_argument("--continue", dest="go_on", action="store_true")
    a = ap.parse_args()

    # SECURITY: allow-listed ranges before anything runs (CWE-20).
    if not 1 <= a.steps <= MAX_STEPS:
        die("bad_steps")
    if not 0 <= a.check_answers <= MAX_HELDOUT:
        die("bad_check_answers")
    if not 0.0 < a.lr <= 0.01:
        die("bad_lr")
    if a.need == "better" and a.check_answers < MIN_ROWS_FOR_BETTER:
        die("too_few_answers_to_prove_better")
    train, heldout = os.path.join(a.rows, "train.jsonl"), os.path.join(a.rows, "heldout.jsonl")
    for path in (a.runtime, a.student, a.teacher, a.items, train, heldout):
        if not os.path.isfile(path):
            die("input_missing")
    pins = {"student_sha256": check_pin(a.student, a.student_sha256),
            "teacher_sha256": check_pin(a.teacher, a.teacher_sha256)}
    adapter, report, key, saved, rule_file, summary_file = (os.path.join(a.out, n) for n in (
        "adapter.nxu", "run.json", "throwaway-key.pk8", "checkpoint", "rule.json", "summary.json"))
    rule = {"steps": a.steps, "check_answers": a.check_answers, "lr": a.lr, "text": a.text, "need": a.need, **pins}
    if a.go_on:
        try:
            with open(rule_file, encoding="utf-8") as f:
                before = json.load(f)
        except (OSError, ValueError):
            die("nothing_to_continue")
        # SECURITY: the rule was fixed before the run; it cannot be changed after a look at a part of it (CWE-345).
        if before != rule:
            die("not_the_same_rule")
        if os.path.lexists(summary_file):
            die("already_finished")
        # Without a summary these two are leftovers of the last moments before the cut; the job writes them again.
        for path in (adapter, report):
            if os.path.lexists(path):
                os.remove(path)
    else:
        try:
            # SECURITY: a new folder only, so an earlier run is never overwritten (CWE-73).
            os.makedirs(a.out, exist_ok=False)
        except OSError:
            die("out_exists_or_cannot_be_made")
        with open(rule_file, "x", encoding="utf-8") as f:
            json.dump(rule, f)
            f.flush()
            os.fsync(f.fileno())

    # SECURITY: fixed argument list, no shell (CWE-78).
    cmd = [a.runtime, "distil", "--student", a.student, "--teacher", a.teacher, "--train", train,
           "--heldout", heldout, "--benchmark", a.items, "--out", adapter, "--report", report,
           "--text", a.text, "--steps", str(a.steps), "--check-answers", str(a.check_answers),
           "--lr", repr(a.lr), "--key", key, "--checkpoint", saved]
    started = time.time()
    try:
        done = subprocess.run(cmd, stdout=subprocess.PIPE, text=True, check=False)
    finally:
        # SECURITY: the private halves of the throwaway signing keys do not outlive the run (CWE-522). The job writes
        # its post-quantum key beside the one named with --key; --out was made by this script, so every `.pk8` file
        # in it is one of the two.
        for name in os.listdir(a.out):
            if name.endswith(".pk8"):
                try:
                    os.remove(os.path.join(a.out, name))
                except OSError:
                    pass
    if done.returncode != 0:
        die("the_job_failed")
    try:
        rep = json.loads(done.stdout.strip().splitlines()[-1])
        run = rep["run"]
    except (ValueError, KeyError, IndexError):
        die("report_unreadable")

    verdict = rep.get("answers_verdict")
    passed = bool(run["kept"]) and (a.need == "kept" or verdict == "better")
    summary = {
        "pass": passed, "need": a.need, "kept": run["kept"], "reason": run["reason"],
        "answers": run.get("answers"), "answers_verdict": verdict,
        "loss_before": run["loss_before_micro"] / 1e6, "loss_after": run["loss_after_micro"] / 1e6,
        "largest_change": rep.get("largest_change"), "mode": run["mode"],
        "steps": a.steps, "check_answers": a.check_answers, "lr": a.lr, "text": a.text,
        "train_rows": run["train_rows"], "heldout_rows": run["heldout_rows"], "rows_removed": run["rows_removed"],
        "train_sha256": run["train_sha256"], "heldout_sha256": run["heldout_sha256"],
        "teacher_minutes": round(rep["teacher_seconds"] / 60, 1), "train_minutes": round(rep["train_seconds"] / 60, 1),
        "total_minutes": round((time.time() - started + rep.get("earlier_seconds", 0.0)) / 60, 1),
        "minutes_before_the_last_cut": round(rep.get("earlier_seconds", 0.0) / 60, 1), "hardware": run["hardware"], **pins,
    }
    text = json.dumps(summary, indent=1)
    with open(summary_file, "x", encoding="utf-8") as f:
        f.write(text + "\n")
    # SECURITY: training text does not stay behind (CWE-459). The folder was made by the job inside --out.
    shutil.rmtree(saved, ignore_errors=True)
    print(text)
    print("PASS: dst_long_lesson" if passed else "NOT PASSED: dst_long_lesson")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
