#!/usr/bin/env python3
"""scripts/bench/nbs_adapters.py -- NEXUS network benchmark adapters, wave 1 (plan row NBS-4).

Purpose
    Turn a public benchmark into a NEXUS benchmark pack and run it against an OpenAI-compatible endpoint (the native
    ``nexus-runtime serve`` first), producing per-item scores and an unsigned ``nexus-bench-result-v1`` record that
    ``nexus-bench sign-result`` signs. This is the harness half of plan section 8.3 (a provider fetches the model and
    the pack, runs the pinned adapter, returns signed per-item results).

Subcommands
    fetch ADAPTER --out-dir DIR         download the pinned source files and check every SHA-256
    items ADAPTER --src DIR --out-dir DIR
                                        normalise the source into items.jsonl + spec.json (input of `nexus-bench pack build`)
    run   --adapter A --pack DIR --endpoint URL --model NAME --model-cid CID --out-dir DIR
          [--limit N] [--seed S | --selection FILE] [--hardware ID] [--nexus-bench BIN] [--max-tokens N] [--api-key-env VAR]
                                        verify the pack, ask the model every selected item, score, write
                                        samples.jsonl, summary.json and result.unsigned.json

Adapters (zero-shot, generative, greedy; prompts follow the lm-evaluation-harness generative variants)
    gsm8k     openai/grade-school-math test (1,319), MIT; final number after "####" (fallback: last number)
    math-500  openai/prm800k MATH-500 split (500), MIT; last \\boxed{} answer, normalised string or numeric match
    bbh       suzgunmirac/BIG-Bench-Hard, 27 tasks (6,511), MIT; text after "the answer is", normalised exact match
    ifeval    google/IFEval (541), Apache-2.0; the prompt as written; prompt-level loose accuracy from
              ifeval_checks.py (25 instruction checkers; strict score kept in each sample)

Inputs (trust boundaries)
    * Downloaded source files: untrusted bytes, accepted only when their SHA-256 equals the pin below (CWE-494),
      parsed with the json module only (no pickle, no eval).
    * Pack folder: verified with ``nexus-bench pack verify`` (signature, licence gate, digests) before any item is read.
    * Model output: untrusted text, capped at MAX_COMPLETION_CHARS and only searched with linear-time patterns or
      hand-written scanners (CWE-1333); never executed.
    * Endpoint URL: operator input, http(s) only; API key only from the environment variable named by --api-key-env
      (CWE-214 / CWE-532: never on the command line, never written to output files).

Outputs
    JSON/JSONL files inside the chosen --out-dir (paths built from fixed names, CWE-22). Archive runs with
    scripts/history_test.py. Lines end with LF on every system, so one question set has one SHA-256 on Windows,
    Linux and macOS (checked by tests/test_bench_line_endings.py).

Security controls
    CWE-494 (pinned digests), CWE-400 (download, line and completion caps; per-request timeout), CWE-1333 (no
    backtracking-heavy regex on model output), CWE-532 (no secrets in outputs), NIST SI-7 (pack verified first),
    NIST SA-9 (licence per source recorded in spec.json and gated by `nexus-bench pack build`).

Dependencies
    Python standard library only; the ``nexus-bench`` binary for pack verification.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ifeval_checks  # noqa: E402  (same folder; run with python3 -I, so the folder is added explicitly)

ADAPTER_VERSION = "2"  # 2: BBH also reads "the correct/final answer is", "Answer:" and \boxed{}; scores recomputed on resume
MAX_DOWNLOAD = 64 * 1024 * 1024
MAX_COMPLETION_CHARS = 64 * 1024
# lm-evaluation-harness v0.4.13: the reference definitions these adapters follow (pinned in every pack spec).
LM_EVAL = {"name": "lm-evaluation-harness", "version": "0.4.13",
           "source_url": "https://github.com/EleutherAI/lm-evaluation-harness",
           "commit": "ddd67220430a2470529f25fd5c05a576ca1057a0", "licence": "MIT"}

GSM_COMMIT = "3101c7d5072418e28b9008a6636bde82a006892c"
PRM_COMMIT = "7ecc794703b2877f63226f2477a49b34f9b25163"
BBH_COMMIT = "9ee07bd481feebf959a6b59d61ea57bdcf30964d"
IFEVAL_REV = "966cd89545d6b6acfd7638bc708b98261ca58e84"
MMLU_PRO_REV = "b189ec765aa7ed75c8acfea42df31fdae71f97be"
BBH_TASKS = {
    "boolean_expressions": "ea6c754ec005e2d3f2d085d349a740f593b5764f32ea4638ffed4cfc0061b12a",
    "causal_judgement": "6e8bca44dd402008ed41c07a3d0a1d5e7b03db7001a7e002fcdf4c60985ea081",
    "date_understanding": "0148d4ac5fca05b2f82373e5fef7208e15363b9c6079493034d77b3dab496bf5",
    "disambiguation_qa": "cf06df9ebf911b883671cb1b35d3fbd1a1c306b19b9e9a012407e596c85fe8c6",
    "dyck_languages": "3f9badedf15c2be1ce53d94fdf016299bb30ba231ef087ab9f51a7ed6d0bdc25",
    "formal_fallacies": "4c1adb664821157faade1d4153685403afcc02648f3c180a608a18f17f589629",
    "geometric_shapes": "07be68a124420caa2ebc0b2c858ad79fc55c5c8806170e496e1e17ebfb11f31c",
    "hyperbaton": "b6d7f55c75f5d02f2987a4f3123802dfa093872089a56a334144aae8a7264fdc",
    "logical_deduction_five_objects": "d2df31394b903b7f0e085d42a69572a092987856eac076799017d70ef266fa8f",
    "logical_deduction_seven_objects": "2896c7e3482eea318dd37bcc370d24ec3cc91e8374c1784287b5dbd38a529e33",
    "logical_deduction_three_objects": "e590fae72e3a6041fbd23bd8ff6b74baf44ca563f6ba40a041c55e7b867c1681",
    "movie_recommendation": "a8b53a87ee21a865b7248e694f388a9b8f7cf6b839b11d44796a2dd3fc088983",
    "multistep_arithmetic_two": "c9d5a6433c9b78256422a15c78463949c8bec8d85607aa28b52d7234ad4a8595",
    "navigate": "b7944dfd3c81da5c4815bd75b00d6fa3c64140823498e78ed496f4c3d36f7f0d",
    "object_counting": "8acef14dbbdd40d2326ef7755750b6b5fe919fef06276af1bab3f1c297f022ff",
    "penguins_in_a_table": "bb87ee449698eee51215e025a453b1bcb2f5e6589c2063b2c79e68b8f0655228",
    "reasoning_about_colored_objects": "0a8850cf95166020fce7a78244026ceedd7ea839302471512b4f8744e85a6a49",
    "ruin_names": "b6f723aef2bafdd4c7bfc3c7e0329c7e8a8279391a609969c8ed76c9319f5f7f",
    "salient_translation_error_detection": "becf3eb8dd53c821a555ecd5c1334ecd93eb25f980e63be963c518e7138de5da",
    "snarks": "54a0661fe2de06167645a4965e6bcf963c4ba307e76262a7c750998b0e3d0d0e",
    "sports_understanding": "63ca262858f6176864515cd8cf53cdaa40839ebecc155b726d77930855d167bf",
    "temporal_sequences": "92a1189faaa84aacc4c405aaa13f13f48c2992eb884772eedb622505252baef5",
    "tracking_shuffled_objects_five_objects": "2063a46a4fb484236ed4310523606543a3e1dd4a4dc34eda65d407910ece25a5",
    "tracking_shuffled_objects_seven_objects": "b59fd05b850c37cf57cb514ae1e6975c00b1638ade2291722056b2af3c54084d",
    "tracking_shuffled_objects_three_objects": "546cc7bf10c6a01a6a4c17ae28a4966485f21f29fd5d111f37858ec78e354f6b",
    "web_of_lies": "3e60323f8514a107fdb4edf35f8832a9171c5a09c0eaa47823559de905e8ab8b",
    "word_sorting": "2a6132d2c99f00d0d2eb1113ac6b4a918bd969d863c48749210d969713db8d43",
}

# Every adapter: registry benchmark, pinned files (name -> (url, sha256)), licence, source page, revision, scorer.
SOURCES = {
    "gsm8k": {
        "benchmark": "gsm8k", "title": "GSM8K test (openai/grade-school-math)",
        "files": {"test.jsonl": (f"https://raw.githubusercontent.com/openai/grade-school-math/{GSM_COMMIT}/"
                                 "grade_school_math/data/test.jsonl",
                                 "3730d312f6e3440559ace48831e51066acaca737f6eabec99bccb9e4b3c39d14")},
        "source_url": "https://github.com/openai/grade-school-math", "revision": GSM_COMMIT,
        "licence": "MIT", "licence_url": "https://github.com/openai/grade-school-math/blob/master/LICENSE",
        "scorer": {"kind": "numeric", "params": {"extract": "#### then last number"}}, "max_tokens": 512,
    },
    "math-500": {
        "benchmark": "math-500", "title": "MATH-500 (openai/prm800k math_splits/test.jsonl)",
        "files": {"test.jsonl": (f"https://media.githubusercontent.com/media/openai/prm800k/{PRM_COMMIT}/"
                                 "prm800k/math_splits/test.jsonl",
                                 "35dc41080a3680858b27fa7e0533d2d547825316fc5dafe5d316f4ccc5a06132")},
        "source_url": "https://github.com/openai/prm800k", "revision": PRM_COMMIT,
        "licence": "MIT", "licence_url": "https://github.com/openai/prm800k/blob/main/LICENSE",
        "scorer": {"kind": "exact_match", "params": {"extract": "last boxed", "normalise": "nexus-math-v1"}},
        "max_tokens": 1024,
    },
    "bbh": {
        "benchmark": "bbh", "title": "BIG-Bench Hard, 27 tasks (suzgunmirac/BIG-Bench-Hard)",
        "files": {f"{t}.json": (f"https://raw.githubusercontent.com/suzgunmirac/BIG-Bench-Hard/{BBH_COMMIT}/bbh/{t}.json",
                                h) for t, h in BBH_TASKS.items()},
        "source_url": "https://github.com/suzgunmirac/BIG-Bench-Hard", "revision": BBH_COMMIT,
        "licence": "MIT", "licence_url": "https://github.com/suzgunmirac/BIG-Bench-Hard/blob/main/LICENSE",
        "scorer": {"kind": "exact_match", "params": {"extract": "the answer is", "normalise": "nexus-bbh-v1"}},
        "max_tokens": 512,
    },
    "mmlu-pro": {
        "benchmark": "mmlu-pro", "title": "MMLU-Pro test (TIGER-Lab/MMLU-Pro)",
        # Hugging Face stores it as Parquet; the datasets-server JSON pages are assembled into one JSONL file
        # (rows sorted by row_idx, keys sorted, compact) whose SHA-256 is pinned like any downloaded file.
        "files": {"test.jsonl": ("https://datasets-server.huggingface.co/rows", "3f22e18b9e944d8b76c92a32bfc7c872b5a6c2286eac68e819bad324008a98a0")},
        "pages": {"dataset": "TIGER-Lab/MMLU-Pro", "config": "default", "split": "test", "total": 12032},
        "source_url": "https://huggingface.co/datasets/TIGER-Lab/MMLU-Pro", "revision": MMLU_PRO_REV,
        "licence": "MIT", "licence_url": "https://huggingface.co/datasets/TIGER-Lab/MMLU-Pro",
        "scorer": {"kind": "choice", "params": {"choices": "A-J", "extract": "the answer is (X)"}},
        "max_tokens": 1024,
    },
    "ifeval": {
        "benchmark": "ifeval", "title": "IFEval (google/IFEval input data)",
        "files": {"ifeval_input_data.jsonl": (f"https://huggingface.co/datasets/google/IFEval/resolve/{IFEVAL_REV}/"
                                              "ifeval_input_data.jsonl",
                                              "6a85310ca8ce15eff755aa08a3a4ff931c7e273e7515ebb3c492ea85fd8288f2")},
        "source_url": "https://huggingface.co/datasets/google/IFEval", "revision": IFEVAL_REV,
        "licence": "Apache-2.0", "licence_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "scorer": {"kind": "metric", "params": {"metric": "prompt_level_loose_acc"}}, "max_tokens": 1024,
    },
}
RUNNABLE = {"gsm8k", "math-500", "bbh", "ifeval", "mmlu-pro"}
PAGE = 100


def die(msg: str) -> "None":
    """Prints a short error and exits 1 (no stack trace, CWE-209)."""
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(1)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def dataset_digest(files: dict) -> str:
    """The pack spec's `dataset.sha256`: the file's own digest for one file; for several, the SHA-256 of the sorted
    listing lines "<sha256>  <name>\\n" (the `sha256sum` format), so one value pins every file."""
    if len(files) == 1:
        return next(iter(files.values()))[1]
    listing = "".join(f"{h}  {n}\n" for n, (_, h) in sorted(files.items()))
    return sha256_bytes(listing.encode())


def fixed_child(folder: Path, name: str) -> Path:
    """A file directly inside `folder` named by a fixed, plain name (CWE-22)."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", name) or name.startswith("."):
        die("bad_name")
    return folder / name


def http_get(url: str) -> bytes:
    """Downloads `url` (https only, TLS verified by default) with a size cap (CWE-400)."""
    if urllib.parse.urlsplit(url).scheme != "https":
        die("https_only")
    req = urllib.request.Request(url, headers={"User-Agent": "nexus-bench-adapters/1"})
    for attempt in range(7):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                data = r.read(MAX_DOWNLOAD + 1)
            break
        except urllib.error.HTTPError as e:
            # Rate limits and server errors: back off (honouring a short Retry-After) and try again.
            if e.code not in (429, 500, 502, 503, 504) or attempt == 6:
                die(f"http_{e.code}")
            wait = min(120, 5 * 2 ** attempt)
            ra = e.headers.get("Retry-After", "") if e.headers else ""
            if ra.isdigit():
                wait = min(300, max(wait, int(ra)))
            time.sleep(wait)
        except (urllib.error.URLError, TimeoutError):
            if attempt == 6:
                die("download_failed")
            time.sleep(5 * 2 ** attempt)
    if len(data) > MAX_DOWNLOAD:
        die("download_too_big")
    return data


def fetch_pages(url: str, pages: dict) -> bytes:
    """Assembles a datasets-server split into one JSONL text: every row object, sorted by row_idx, keys sorted."""
    rows = {}
    for offset in range(0, pages["total"], PAGE):
        q = urllib.parse.urlencode({"dataset": pages["dataset"], "config": pages["config"], "split": pages["split"],
                                    "offset": offset, "length": PAGE})
        body = json.loads(http_get(f"{url}?{q}"))
        for r in body["rows"]:
            rows[int(r["row_idx"])] = r["row"]
        time.sleep(1.5)  # stay under the Hugging Face API rate limit
    if sorted(rows) != list(range(pages["total"])):
        die("pages_incomplete")
    return "".join(json.dumps(rows[i], ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
                   for i in range(pages["total"])).encode("utf-8")


def cmd_fetch(a) -> int:
    src = SOURCES[a.adapter]
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, (url, want) in sorted(src["files"].items()):
        p = fixed_child(out, name)
        if p.exists() and sha256_bytes(p.read_bytes()) == want:
            continue
        data = fetch_pages(url, src["pages"]) if "pages" in src else http_get(url)
        if a.print_digest:
            # Pin-setting mode: keep the unverified bytes under another name for review; `items` never reads it.
            print(json.dumps({"file": name, "sha256": sha256_bytes(data)}))
            if sha256_bytes(data) != want:
                fixed_child(out, name + ".unpinned").write_bytes(data)
        # SECURITY: only the pinned bytes are accepted (CWE-494).
        if sha256_bytes(data) != want:
            die(f"sha256_mismatch {name}")
        p.write_bytes(data)
    print(json.dumps({"adapter": a.adapter, "files": len(src["files"]), "dataset_sha256": dataset_digest(src["files"])}))
    return 0


def read_checked(src_dir: Path, adapter: str) -> dict:
    """Reads every pinned file of `adapter` from `src_dir`, refusing any byte difference."""
    files = {}
    for name, (_, want) in SOURCES[adapter]["files"].items():
        p = fixed_child(src_dir, name)
        if p.is_symlink() or not p.is_file():
            die(f"missing {name}")
        data = p.read_bytes()
        if sha256_bytes(data) != want:
            die(f"sha256_mismatch {name}")
        files[name] = data
    return files


def jsonl(data: bytes) -> list:
    # split on "\n" only: str.splitlines() also breaks on U+2028 and other separators inside JSON strings.
    return [json.loads(line) for line in data.decode("utf-8").split("\n") if line.strip()]


def build_items(adapter: str, files: dict) -> list:
    """Source rows -> pack items (objects with a unique string `id`)."""
    items = []
    if adapter == "gsm8k":
        for i, r in enumerate(jsonl(files["test.jsonl"])):
            items.append({"id": f"gsm8k-test-{i:04d}", "question": r["question"],
                          "answer": r["answer"].split("####")[-1].strip().replace(",", "")})
    elif adapter == "math-500":
        for r in jsonl(files["test.jsonl"]):
            items.append({"id": r["unique_id"], "problem": r["problem"], "answer": r["answer"],
                          "subject": r.get("subject", ""), "level": r.get("level", 0)})
    elif adapter == "bbh":
        for name in sorted(files):
            task = name[:-5]
            for i, r in enumerate(json.loads(files[name])["examples"]):
                items.append({"id": f"{task}-{i:03d}", "task": task, "input": r["input"], "target": r["target"]})
    elif adapter == "mmlu-pro":
        for r in jsonl(files["test.jsonl"]):
            items.append({"id": f"mmlu-pro-{r['question_id']}", "question": r["question"], "options": r["options"],
                          "answer": r["answer"], "category": r["category"]})
    elif adapter == "ifeval":
        for r in jsonl(files["ifeval_input_data.jsonl"]):
            items.append({"id": str(r["key"]), "prompt": r["prompt"],
                          "instruction_id_list": r["instruction_id_list"], "kwargs": r["kwargs"]})
    ids = [it["id"] for it in items]
    if len(set(ids)) != len(ids):
        die("duplicate_item_id")
    return items


def cmd_items(a) -> int:
    src = SOURCES[a.adapter]
    items = build_items(a.adapter, read_checked(Path(a.src), a.adapter))
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    # SECURITY: newline="\n" keeps the bytes, and so the SHA-256 that names this question set, the same on Windows,
    # where Python would otherwise write "\r\n" (NIST SI-7: an integrity value must not depend on the computer).
    with open(fixed_child(out, "items.jsonl"), "w", encoding="utf-8", newline="\n") as f:
        for it in items:
            f.write(json.dumps(it, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
    spec = {"benchmark": src["benchmark"], "benchmark_version": "1", "title": src["title"],
            "dataset": {"source_url": src["source_url"], "revision": src["revision"],
                        "sha256": dataset_digest(src["files"]), "licence": src["licence"],
                        "licence_url": src["licence_url"]},
            "harness": LM_EVAL, "scorer": src["scorer"]}
    fixed_child(out, "spec.json").write_text(json.dumps(spec, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"adapter": a.adapter, "items": len(items)}))
    return 0


# ---------------------------------------------------------------- prompts and answer extraction (untrusted text)

def prompt(adapter: str, it: dict) -> str:
    if adapter == "gsm8k":
        return ("Solve the following math problem step by step. At the end, write the final answer as a number on its "
                "own line in the form '#### <number>'.\n\n" + it["question"])
    if adapter == "math-500":
        return "Solve the following problem. Put your final answer within \\boxed{}.\n\n" + it["problem"]
    if adapter == "ifeval":
        return it["prompt"]
    if adapter == "mmlu-pro":
        opts = "\n".join(f"{LETTERS[i]}. {o}" for i, o in enumerate(it["options"]))
        return (f"The following is a multiple choice question about {it['category']}. Think step by step and then "
                f"finish your answer with \"the answer is (X)\" where X is the correct letter choice.\n\n"
                f"Question: {it['question']}\nOptions:\n{opts}")
    if adapter == "bbh":
        return (it["input"] + "\n\nThink step by step, then finish with a line of the form "
                "'So the answer is <answer>.'")
    die("adapter_not_runnable")
    return ""


LETTERS = "ABCDEFGHIJ"
CHOICE_1 = re.compile(r"answer is \(?([A-J])\)?")
CHOICE_2 = re.compile(r"[aA]nswer:\s*\(?([A-J])\)?")


def extract_choice(text: str):
    """MMLU-Pro's own extraction: the last "answer is (X)", else the last "Answer: X"."""
    text = text[:MAX_COMPLETION_CHARS]
    for pat in (CHOICE_1, CHOICE_2):
        found = pat.findall(text)
        if found:
            return found[-1]
    return None


NUM = re.compile(r"-?\d[\d,]*(?:\.\d+)?")


def to_number(s: str):
    try:
        return float(s.replace(",", "").rstrip("."))
    except ValueError:
        return None


def extract_gsm8k(text: str):
    """The number after the last '####', else the last number in the text (lm-eval 'flexible-extract')."""
    text = text[:MAX_COMPLETION_CHARS]
    i = text.rfind("####")
    if i >= 0:
        m = NUM.search(text, i)
        if m:
            return m.group(0).replace(",", "")
    nums = NUM.findall(text)
    return nums[-1].replace(",", "") if nums else None


def last_boxed(text: str):
    """Contents of the last \\boxed{...} (or \\fbox{...}), matching braces by hand (no regex backtracking)."""
    text = text[:MAX_COMPLETION_CHARS]
    i = max(text.rfind("\\boxed"), text.rfind("\\fbox"))
    if i < 0:
        return None
    j = text.find("{", i)
    if j < 0:
        return None
    depth = 0
    for k in range(j, len(text)):
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            depth -= 1
            if depth == 0:
                return text[j + 1:k]
    return None


def strip_wrapper(s: str, cmd: str) -> str:
    """Replaces every `\\cmd{x}` by `x` (balanced braces, single pass per occurrence)."""
    while True:
        i = s.find(cmd + "{")
        if i < 0:
            return s
        j = i + len(cmd)
        depth = 0
        for k in range(j, len(s)):
            if s[k] == "{":
                depth += 1
            elif s[k] == "}":
                depth -= 1
                if depth == 0:
                    s = s[:i] + s[j + 1:k] + s[k + 1:]
                    break
        else:
            return s


def norm_math(s: str) -> str:
    """nexus-math-v1: a conservative string normaliser for MATH answers (a subset of the Minerva / Hendrycks rules)."""
    s = s.strip()
    for cmd in ("\\text", "\\textbf", "\\mathrm", "\\mbox"):
        s = strip_wrapper(s, cmd)
    for a, b in (("\\left", ""), ("\\right", ""), ("\\!", ""), ("\\,", ""), ("\\;", ""), ("\\ ", ""),
                 ("dfrac", "frac"), ("tfrac", "frac"), ("^\\circ", ""), ("^{\\circ}", ""), ("\\$", ""), ("$", ""),
                 ("\\%", ""), ("%", ""), (" ", "")):
        s = s.replace(a, b)
    s = s.rstrip(".")
    if re.fullmatch(r"[a-zA-Z]=.+", s):
        s = s[2:]
    if re.fullmatch(r"-?\d+\.0+", s):
        s = s.split(".")[0]
    # \frac12 -> \frac{1}{2}
    s = re.sub(r"\\frac(\d)(\d)", r"\\frac{\1}{\2}", s)
    return s


def math_equal(pred, gold: str) -> bool:
    if pred is None:
        return False
    a, b = norm_math(pred), norm_math(gold)
    if a == b:
        return True
    x, y = to_number(a), to_number(b)
    return x is not None and y is not None and math.isclose(x, y, rel_tol=1e-9, abs_tol=1e-9)


def extract_bbh(text: str):
    """The answer after the last "answer is" / "answer:" (case-insensitive; covers "the correct answer is" and
    "Final answer:"), up to the end of that line; a \\boxed{} there, or anywhere when no such phrase exists, wins."""
    text = text[:MAX_COMPLETION_CHARS]
    low = text.lower()
    i, n = max((low.rfind(k), len(k)) for k in ("answer is", "answer:"))
    if i < 0:
        return last_boxed(text)
    rest = text[i + n:].split("\n", 1)[0].strip().lstrip(":").strip()
    if not rest:
        # "The answer is:" followed by the answer on the next non-empty line.
        nxt = [line.strip() for line in text[i + n:].split("\n")[1:4] if line.strip()]
        rest = nxt[0] if nxt else ""
    boxed = last_boxed(rest)
    return (boxed if boxed is not None else rest) or None


def norm_bbh(s: str) -> str:
    """nexus-bbh-v1: lower-case, drop surrounding markup, a trailing period and option parentheses: '(A).' -> 'a'."""
    for _ in range(2):
        s = s.strip().rstrip(".").strip().strip("*_`\"'")
    if re.fullmatch(r"\([A-Za-z]\)", s):
        s = s[1]
    return " ".join(s.lower().split())


def score_item(adapter: str, it: dict, text: str) -> tuple:
    """(score 0 or 1, extracted answer) for one completion."""
    if adapter == "gsm8k":
        got = extract_gsm8k(text)
        x, y = (to_number(got) if got else None), to_number(it["answer"])
        return (1 if x is not None and y is not None and math.isclose(x, y, abs_tol=1e-9) else 0), got
    if adapter == "math-500":
        got = last_boxed(text)
        return (1 if math_equal(got, it["answer"]) else 0), got
    if adapter == "bbh":
        got = extract_bbh(text)
        if got is None:
            return 0, None
        g, t = norm_bbh(got), norm_bbh(it["target"])
        # A model may write "(A) Yes" for the option "(A)": accept the option letter alone or with its text.
        ok = g == t or (len(t) == 1 and re.match(r"\(?" + re.escape(t) + r"\)?(\s|$)", g) is not None)
        return (1 if ok else 0), got
    if adapter == "mmlu-pro":
        got = extract_choice(text)
        return (1 if got == it["answer"] else 0), got
    if adapter == "ifeval":
        strict, loose, _ = ifeval_checks.follows(it, text[:MAX_COMPLETION_CHARS])
        return (1 if loose else 0), f"strict={int(strict)} loose={int(loose)}"
    die("adapter_not_runnable")
    return 0, None


# ---------------------------------------------------------------- run

def wilson(p: float, n: int, z: float = 1.96) -> tuple:
    if n == 0:
        return (0.0, 0.0)
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def select(items: list, limit: int, seed: int) -> list:
    """All items, or a seeded subset of `limit` chosen by SHA-256(seed:id) order (stable, reproducible)."""
    if limit <= 0 or limit >= len(items):
        return items
    keyed = sorted(items, key=lambda it: sha256_bytes(f"{seed}:{it['id']}".encode()))
    return sorted(keyed[:limit], key=lambda it: it["id"])


def shard_items(items: list, shard: int, shards: int) -> list:
    """Part `shard` (from 0) of `shards` equal parts, taken in turns so every part covers the whole set.

    The parts never overlap and together are exactly `items`, so scores of all parts can be combined by item.
    SECURITY: bounds are checked, and an empty part is refused instead of being scored as nothing (CWE-20).
    """
    if not 1 <= shards <= 256 or not 0 <= shard < shards:
        die("bad_shard")
    part = items[shard::shards]
    if not part:
        die("shard_has_no_items")
    return part


def quick_items(a, items: list, src: dict, v: dict) -> tuple:
    """NBS-14 Quick tier: the items an `nexus-bench irt select` file names, and the seed the record must carry.

    The selection names positions in a base item set (benchmark, pack digest, item count, seed); the base list is
    rebuilt with the same deterministic `select`, then the positions are taken in ascending order. The record's
    `config.seed` becomes the selection's seed, which binds it to these exact items (`nexus-bench irt estimate`
    re-checks the binding and the seed's derivation).

    Security: the file is size-capped and every field type- and range-checked before use (CWE-20, CWE-400); no
    path or text from it is used for anything but comparison.
    """
    if a.limit or a.seed:
        die("selection_excludes_limit_and_seed")
    raw = Path(a.selection).read_bytes()[: 4 * 1024 * 1024 + 1]
    if len(raw) > 4 * 1024 * 1024:
        die("selection_too_large")
    try:
        sel = json.loads(raw)
        base, idx, seed = sel["base"], sel["indices"], sel["seed"]
        ok = (sel.get("format") == "nexus-bench-irt-selection-v1" and isinstance(idx, list) and idx
              and all(isinstance(i, int) and not isinstance(i, bool) for i in idx)
              and isinstance(seed, int) and not isinstance(seed, bool) and 0 < seed < 2 ** 53
              and isinstance(base.get("n_items"), int)
              and isinstance(base.get("seed"), int) and 0 <= base["seed"] < 2 ** 53)
    except (ValueError, KeyError, TypeError, AttributeError):
        ok = False
    if not ok:
        die("bad_selection")
    if base.get("benchmark") != src["benchmark"] or base.get("data_sha256") != v["items"]["sha256"]:
        die("selection_is_for_another_pack")
    n = base["n_items"]
    whole = n == len(items)
    pool = select(items, 0 if whole else n, base["seed"])
    if len(pool) != n or idx != sorted(set(idx)) or idx[0] < 0 or idx[-1] >= n:
        die("bad_selection")
    return [pool[i] for i in idx], seed


def call_endpoint(a, text: str, max_tokens: int) -> dict:
    """One greedy chat completion; the API key comes only from the environment (never logged)."""
    url = a.endpoint.rstrip("/") + "/v1/chat/completions"
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        die("bad_endpoint")
    headers = {"Content-Type": "application/json"}
    if a.api_key_env:
        key = os.environ.get(a.api_key_env)
        if not key:
            die(f"environment variable {a.api_key_env} is not set")
        headers["Authorization"] = f"Bearer {key}"
    body = {"model": a.model, "messages": [{"role": "user", "content": text}], "max_tokens": max_tokens,
            "temperature": 0, "seed": a.seed, "stream": False}
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=a.request_timeout) as r:
        resp = json.loads(r.read(MAX_COMPLETION_CHARS * 8))
    choice = resp["choices"][0]
    content = (choice.get("message") or {}).get("content") or ""
    return {"text": content[:MAX_COMPLETION_CHARS], "finish": choice.get("finish_reason"),
            "usage": resp.get("usage", {}), "seconds": round(time.time() - t0, 3)}


def verify_pack(a) -> dict:
    """Runs `nexus-bench pack verify` (signature, licence gate, digests) and returns its JSON."""
    r = subprocess.run([a.nexus_bench, "pack", "verify", a.pack], capture_output=True, text=True, timeout=600,
                       check=False)
    if r.returncode != 0:
        die("pack_refused " + r.stderr.strip()[:200])
    v = json.loads(r.stdout)
    if not v.get("items_checked"):
        die("pack_has_no_items")
    return v


def cmd_run(a) -> int:
    if a.adapter not in RUNNABLE:
        die("adapter_not_runnable")
    src = SOURCES[a.adapter]
    if not re.fullmatch(r"[a-z0-9-]{1,48}", a.hardware):
        die("bad_hardware")
    v = verify_pack(a)
    if v["benchmark"] != src["benchmark"]:
        die("pack_is_for_another_benchmark")
    items = jsonl(fixed_child(Path(a.pack), "items.jsonl").read_bytes())
    chosen = select(items, a.limit, a.seed)
    if a.selection:
        if a.shards != 1:
            die("selection_with_shards")  # a selection is a Quick run, which is one shard
        chosen, a.seed = quick_items(a, items, src, v)
    chosen = shard_items(chosen, a.shard, a.shards)
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    samples_path = fixed_child(out, "samples.jsonl")
    done = {}
    if samples_path.exists():
        by_id = {it["id"]: it for it in items}
        for r in jsonl(samples_path.read_bytes()):
            # Re-score stored completions with this adapter version, so a resumed run is scored consistently.
            if r["id"] in by_id:
                r["score"], r["extracted"] = score_item(a.adapter, by_id[r["id"]], r["completion"])
            done[r["id"]] = r
    max_tokens = a.max_tokens or src["max_tokens"]
    with open(samples_path, "a", encoding="utf-8", newline="\n") as f:  # same bytes on every system
        for n, it in enumerate(chosen, 1):
            if it["id"] in done:
                continue
            resp = call_endpoint(a, prompt(a.adapter, it), max_tokens)
            s, got = score_item(a.adapter, it, resp["text"])
            rec = {"id": it["id"], "score": s, "extracted": got, "completion": resp["text"], "finish": resp["finish"],
                   "usage": resp["usage"], "seconds": resp["seconds"]}
            done[it["id"]] = rec
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            print(f"[{n}/{len(chosen)}] {it['id']} score={s}", file=sys.stderr)
    # Rewrite the samples file so stored scores and extracted answers match this adapter version.
    tmp = fixed_child(out, "samples.jsonl.tmp")
    tmp.write_text("".join(json.dumps(done[it["id"]], ensure_ascii=False) + "\n" for it in chosen), encoding="utf-8",
                   newline="\n")
    os.replace(tmp, samples_path)
    scores = [done[it["id"]]["score"] for it in chosen]
    k, n = sum(scores), len(scores)
    p = k / n
    lo, hi = wilson(p, n)
    micro = lambda x: int(round(x * 1_000_000))  # noqa: E731 -- records store millionths (canonical JSON has no floats)
    result = {"format": "nexus-bench-result-v1", "model_cid": a.model_cid, "model_name": a.model_name or a.model,
              "benchmark": src["benchmark"], "benchmark_version": v["benchmark_version"],
              "data_sha256": v["items"]["sha256"],
              "config": {"shots": 0, "chain_of_thought": True, "tools": False, "thinking": "off",
                         "temperature_milli": 0, "seed": a.seed, "harness": "nexus-bench-adapters",
                         "harness_version": ADAPTER_VERSION},
              "value_micro": micro(p), "ci_low_micro": micro(lo), "ci_high_micro": micro(hi), "n_items": n,
              "hardware": a.hardware, "created_at": ""}
    if n <= 20000:
        result["item_scores_micro"] = [s * 1_000_000 for s in scores]
    # NBS-12: speed and usage facts, signed with the result but never part of any score (owner triangle rule).
    # Whole numbers only (canonical JSON has no floats); wall_ms is at least 1 so a reader never divides by zero.
    usage_of = [(done[it["id"]]["usage"] or {}) for it in chosen]
    result["usage"] = {
        "wall_ms": max(1, int(round(sum(done[it["id"]]["seconds"] for it in chosen) * 1000))),
        "prompt_tokens": sum(int(u.get("prompt_tokens", 0) or 0) for u in usage_of),
        "completion_tokens": sum(int(u.get("completion_tokens", 0) or 0) for u in usage_of),
    }
    fixed_child(out, "result.unsigned.json").write_text(json.dumps(result) + "\n", encoding="utf-8", newline="\n")
    per_task = {}
    if a.adapter == "bbh":
        for it in chosen:
            t = per_task.setdefault(it["task"], [0, 0])
            t[0] += done[it["id"]]["score"]
            t[1] += 1
    secs = sum(done[it["id"]]["seconds"] for it in chosen)
    toks = sum((done[it["id"]]["usage"] or {}).get("completion_tokens", 0) for it in chosen)
    summary = {"adapter": a.adapter, "adapter_version": ADAPTER_VERSION, "items": n, "pack_items": len(items),
               "correct": k, "accuracy": round(p, 4), "wilson95": [round(lo, 4), round(hi, 4)],
               "no_answer": sum(1 for it in chosen if done[it["id"]]["extracted"] is None),
               "seconds": round(secs, 1), "completion_tokens": toks,
               "per_task": {t: f"{c}/{m}" for t, (c, m) in sorted(per_task.items())}}
    fixed_child(out, "summary.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(summary))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="NEXUS benchmark adapters")
    sp = ap.add_subparsers(dest="cmd", required=True)
    f = sp.add_parser("fetch")
    f.add_argument("adapter", choices=sorted(SOURCES))
    f.add_argument("--out-dir", required=True)
    f.add_argument("--print-digest", action="store_true",
                   help="print each downloaded file's SHA-256 (to set a pin); the pin is still enforced")
    i = sp.add_parser("items")
    i.add_argument("adapter", choices=sorted(SOURCES))
    i.add_argument("--src", required=True)
    i.add_argument("--out-dir", required=True)
    r = sp.add_parser("run")
    r.add_argument("--adapter", required=True, choices=sorted(RUNNABLE))
    r.add_argument("--pack", required=True)
    r.add_argument("--endpoint", required=True)
    r.add_argument("--model", required=True)
    r.add_argument("--model-name", default=None)
    r.add_argument("--model-cid", required=True)
    r.add_argument("--out-dir", required=True)
    r.add_argument("--limit", type=int, default=0)
    r.add_argument("--seed", type=int, default=0)
    r.add_argument("--shard", type=int, default=0, help="which part of the chosen items to run (from 0)")
    r.add_argument("--shards", type=int, default=1, help="how many parts the chosen items are split into")
    r.add_argument("--selection", default=None, help="Quick tier: run only the items of a `nexus-bench irt select` file")
    r.add_argument("--hardware", default="cpu-generic")
    r.add_argument("--max-tokens", type=int, default=0)
    r.add_argument("--request-timeout", type=int, default=1800)
    r.add_argument("--api-key-env", default=None)
    r.add_argument("--nexus-bench", default="target/debug/nexus-bench")
    a = ap.parse_args(argv)
    return {"fetch": cmd_fetch, "items": cmd_items, "run": cmd_run}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
