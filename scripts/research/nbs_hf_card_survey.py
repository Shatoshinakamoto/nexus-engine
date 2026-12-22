#!/usr/bin/env python3
"""NBS-0 survey: which benchmarks do Hugging Face model cards actually report?

Purpose
    Research input for the Network Benchmark Scoring plan
    (docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md). For every Hugging Face
    pipeline tag it samples the most-downloaded models, the most-liked models
    and a slice of recently updated (long-tail) models, downloads each model's
    README, and counts which benchmark names appear in it. It also records
    whether the card carries structured results (`model-index` in the card
    metadata or the `eval-results` tag). The output answers two questions the
    plan depends on: which benchmarks matter per model type, and how many
    models report no benchmark at all.

Inputs / outputs / trust boundary
    Input: public Hugging Face Hub API + raw README files (untrusted text).
    The README text is only lower-cased and searched with fixed regexes built
    from the BENCHMARKS table below; it is never executed, rendered or parsed
    as code. Output: a JSON file of counts (no README text is stored).

Security
    - SECURITY: NIST SI-10 input handling: README text is untrusted data, only searched.
    - SECURITY: read-only GETs to huggingface.co only (fixed host, no user-given
      URLs) - no SSRF surface (CWE-918).
    - SECURITY: README bodies are capped at 400 KB and searched with simple,
      non-nested regexes (word boundaries + literal alternations) to avoid
      ReDoS (CWE-1333).
    - SECURITY: no token is sent; anonymous access only, so nothing secret can
      leak into logs (CWE-532).
    - Backs off on HTTP 429 and keeps a polite request rate.

Dependencies
    Python standard library only (urllib, json, re) - nothing to install.

Usage
    python3 -I scripts/research/nbs_hf_card_survey.py --out survey.json \
        [--top 60] [--liked 30] [--recent 40] [--workers 8] [--tags text-generation,...]
    python3 -I scripts/research/nbs_hf_card_survey.py --summarize survey.json [rerun.json ...]
"""
import argparse
import collections
import concurrent.futures
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://huggingface.co/api/models"
RAW = "https://huggingface.co/{repo}/raw/main/README.md"
MAX_README = 400_000
MAX_LISTING = 16_000_000  # model listings with card metadata can exceed 2 MB

# Canonical benchmark name -> (category, list of regex alternatives).
# Patterns are matched against the lower-cased README with \b boundaries.
BENCHMARKS = {
    # --- general knowledge / reasoning (text) ---
    "MMLU": ("knowledge", [r"mmlu(?![-_ ]?(pro|redux|prox))"]),
    "MMLU-Pro": ("knowledge", [r"mmlu[-_ ]?pro"]),
    "MMLU-Redux": ("knowledge", [r"mmlu[-_ ]?redux"]),
    "MMMLU / multilingual MMLU": ("multilingual", [r"mmmlu", r"global[-_ ]?mmlu", r"mmlu[-_ ]?prox"]),
    "GPQA": ("reasoning", [r"gpqa"]),
    "SuperGPQA": ("reasoning", [r"supergpqa"]),
    "Humanity's Last Exam": ("reasoning", [r"humanity'?s last exam", r"\bhle\b"]),
    "BBH (BIG-Bench Hard)": ("reasoning", [r"\bbbh\b", r"big[-_ ]?bench[-_ ]?hard"]),
    "BIG-Bench Extra Hard": ("reasoning", [r"bbeh", r"big[-_ ]?bench extra hard"]),
    "BIG-bench": ("reasoning", [r"big[-_ ]?bench(?![-_ ]?(hard|extra))"]),
    "ARC (AI2)": ("reasoning", [r"arc[-_ ]?(c|e|challenge|easy)\b", r"ai2 reasoning"]),
    "ARC-AGI": ("reasoning", [r"arc[-_ ]?agi"]),
    "HellaSwag": ("commonsense", [r"hellaswag"]),
    "WinoGrande": ("commonsense", [r"winogrande"]),
    "PIQA": ("commonsense", [r"\bpiqa\b"]),
    "SIQA": ("commonsense", [r"\bsiqa\b", r"social[-_ ]?iqa"]),
    "BoolQ": ("reading", [r"boolq"]),
    "OpenBookQA": ("knowledge", [r"openbookqa", r"\bobqa\b"]),
    "CommonsenseQA": ("commonsense", [r"commonsenseqa", r"\bcsqa\b"]),
    "TruthfulQA": ("truthfulness", [r"truthfulqa"]),
    "TriviaQA": ("knowledge", [r"triviaqa"]),
    "Natural Questions": ("knowledge", [r"natural questions", r"\bnq[-_ ]?open\b"]),
    "SimpleQA": ("factuality", [r"simpleqa"]),
    "AGIEval": ("knowledge", [r"agieval"]),
    "C-Eval": ("multilingual", [r"c[-_ ]?eval\b"]),
    "CMMLU": ("multilingual", [r"cmmlu"]),
    "DROP": ("reading", [r"\bdrop\b(?= ?\(| ?\d| ?f1| ?3-shot| score)"]),
    "MuSR": ("reasoning", [r"\bmusr\b"]),
    "Zebra/Logic puzzles": ("reasoning", [r"zebralogic", r"zebra[-_ ]?puzzle"]),
    # --- maths ---
    "GSM8K": ("math", [r"gsm[-_ ]?8k", r"gsm8k"]),
    "MATH / MATH-500": ("math", [r"\bmath[-_ ]?500\b", r"\bmath\b(?= ?\(| ?\d| ?lvl| ?level| ?4-shot| benchmark)", r"hendrycks math", r"minerva math"]),
    "AIME": ("math", [r"\baime\b", r"aime ?20\d\d"]),
    "HMMT": ("math", [r"\bhmmt\b"]),
    "AMC": ("math", [r"\bamc ?(12|23|2023)?\b"]),
    "OlympiadBench": ("math", [r"olympiadbench"]),
    "Omni-MATH": ("math", [r"omni[-_ ]?math"]),
    "FrontierMath": ("math", [r"frontiermath"]),
    "MGSM": ("math", [r"\bmgsm\b"]),
    "MathVista": ("vision-math", [r"mathvista"]),
    "MathVision / MathVerse": ("vision-math", [r"math[-_ ]?vision", r"mathverse"]),
    # --- code ---
    "HumanEval": ("code", [r"humaneval(?![-_ ]?\+|plus)"]),
    "HumanEval+ / EvalPlus": ("code", [r"humaneval[-_ ]?(\+|plus)", r"evalplus"]),
    "MBPP": ("code", [r"\bmbpp"]),
    "LiveCodeBench": ("code", [r"livecodebench", r"\blcb\b"]),
    "SWE-bench": ("code-agent", [r"swe[-_ ]?bench"]),
    "Aider Polyglot": ("code", [r"aider"]),
    "BigCodeBench": ("code", [r"bigcodebench"]),
    "MultiPL-E": ("code", [r"multipl-e\b", r"multiple-e\b"]),
    "CRUXEval": ("code", [r"cruxeval"]),
    "Codeforces / CodeElo": ("code", [r"codeforces", r"codeelo"]),
    "DS-1000": ("code", [r"ds[-_ ]?1000"]),
    "Spider / BIRD (text-to-SQL)": ("code", [r"\bspider\b", r"bird[-_ ]?(sql|bench)"]),
    "Terminal-Bench": ("code-agent", [r"terminal[-_ ]?bench"]),
    "RepoBench / CrossCodeEval": ("code", [r"repobench", r"crosscodeeval"]),
    "SciCode": ("code", [r"scicode"]),
    "OJBench / USACO": ("code", [r"ojbench", r"\busaco\b"]),
    # --- instruction following / chat ---
    "IFEval": ("instruction", [r"ifeval"]),
    "IFBench / Multi-IF": ("instruction", [r"ifbench", r"multi[-_ ]?if\b"]),
    "MT-Bench": ("chat", [r"mt[-_ ]?bench"]),
    "AlpacaEval": ("chat", [r"alpacaeval", r"alpaca[-_ ]?eval"]),
    "Arena-Hard": ("chat", [r"arena[-_ ]?hard"]),
    "Chatbot Arena / LMArena Elo": ("chat", [r"chatbot arena", r"lmarena", r"lmsys arena"]),
    "WildBench": ("chat", [r"wildbench"]),
    "Creative Writing / EQ-Bench": ("creative", [r"eq[-_ ]?bench", r"creative[-_ ]?writing ?(v3|bench)", r"writingbench"]),
    # --- long context ---
    "RULER": ("long-context", [r"\bruler\b"]),
    "LongBench": ("long-context", [r"longbench"]),
    "Needle-in-a-Haystack": ("long-context", [r"needle[-_ ]?in[-_ ]?a[-_ ]?haystack", r"\bniah\b"]),
    "InfiniteBench / HELMET / LV-Eval": ("long-context", [r"infinitebench", r"∞bench", r"\bhelmet ?(benchmark|\()", r"lv[-_ ]?eval"]),
    "MRCR / Fiction.LiveBench": ("long-context", [r"\bmrcr\b", r"fiction\.?livebench"]),
    # --- tools / agents ---
    "BFCL (Berkeley Function Calling)": ("tools", [r"\bbfcl\b", r"berkeley function"]),
    "tau-bench": ("tools", [r"τ[-²2]?[-_ ]?bench", r"tau[-_ ]?2?[-_ ]?bench"]),
    "ToolBench / API-Bank / NexusRaven": ("tools", [r"toolbench", r"api[-_ ]?bank", r"nexusraven"]),
    "GAIA": ("agent", [r"\bgaia\b"]),
    "WebArena / BrowseComp": ("agent", [r"webarena", r"browsecomp"]),
    "OSWorld / AndroidWorld": ("agent", [r"osworld", r"androidworld"]),
    "AgentBench": ("agent", [r"agentbench"]),
    # --- safety ---
    "Safety (HarmBench/XSTest/etc.)": ("safety", [r"harmbench", r"xstest", r"toxigen", r"realtoxicity", r"\bbbq\b", r"strongreject", r"wildguard"]),
    # --- aggregated leaderboards ---
    "Open LLM Leaderboard": ("aggregate", [r"open[-_ ]?llm[-_ ]?leaderboard"]),
    "HELM": ("aggregate", [r"\bhelm\b(?![-_ ]?et)"]),
    "LiveBench": ("aggregate", [r"(?<!code)livebench"]),
    "Artificial Analysis index": ("aggregate", [r"artificial analysis"]),
    # --- embeddings / retrieval ---
    "MTEB / MMTEB": ("embedding", [r"\bm?mteb\b"]),
    "BEIR": ("embedding", [r"\bbeir\b"]),
    "C-MTEB": ("embedding", [r"c[-_ ]?mteb"]),
    "MIRACL / MS MARCO": ("embedding", [r"miracl", r"ms[-_ ]?marco"]),
    "STS benchmark": ("embedding", [r"sts[-_ ]?b\b", r"stsbenchmark", r"sts[-_ ]?1[2-6]"]),
    "ViDoRe (visual doc retrieval)": ("embedding", [r"vidore"]),
    "BRIGHT (reasoning retrieval)": ("embedding", [r"\bbright\b(?= ?\(| benchmark| ?\d)"]),
    # --- classic NLP ---
    "GLUE / SuperGLUE": ("nlu", [r"\bglue ?(benchmark|score|tasks?|\()", r"superglue"]),
    "SQuAD": ("reading", [r"squad"]),
    "CoNLL (NER)": ("nlu", [r"conll"]),
    "XNLI / XTREME": ("multilingual", [r"\bxnli\b", r"xtreme"]),
    "FLORES / WMT (translation)": ("translation", [r"flores", r"\bwmt ?\d*\b"]),
    "BLEU / chrF / COMET": ("translation-metric", [r"\bbleu\b", r"\bchrf\+*", r"\bcomet\b"]),
    "ROUGE": ("summary-metric", [r"\brouge"]),
    "CNN/DailyMail / XSum": ("summarization", [r"cnn[_/ ]?daily ?mail", r"\bxsum\b"]),
    "Perplexity / WikiText": ("lm-metric", [r"perplexity", r"wikitext"]),
    # --- vision-language ---
    "MMMU": ("vlm", [r"\bmmmu\b", r"mmmu[-_ ]?pro"]),
    "MMBench": ("vlm", [r"mmbench"]),
    "MME / MMStar": ("vlm", [r"\bmme\b", r"mmstar"]),
    "DocVQA / InfoVQA": ("vlm-doc", [r"docvqa", r"infovqa", r"infographicsvqa"]),
    "ChartQA / CharXiv": ("vlm-doc", [r"chartqa", r"charxiv"]),
    "TextVQA / OCRBench": ("vlm-ocr", [r"textvqa", r"ocrbench", r"ocr[-_ ]?bench"]),
    "AI2D / ScienceQA": ("vlm", [r"\bai2d\b", r"scienceqa"]),
    "VQAv2 / GQA / OK-VQA": ("vlm", [r"vqav2", r"vqa[-_ ]?v2", r"ok[-_ ]?vqa"]),
    "RealWorldQA / BLINK / MMVP": ("vlm", [r"realworldqa", r"\bblink\b", r"\bmmvp\b"]),
    "HallusionBench / POPE": ("vlm-hallucination", [r"hallusionbench", r"\bpope\b"]),
    "SEED-Bench / MMVet": ("vlm", [r"seed[-_ ]?bench", r"mm[-_ ]?vet"]),
    "Video-MME / MVBench / LongVideoBench": ("video-understanding", [r"video[-_ ]?mme", r"mvbench", r"longvideobench", r"mlvu", r"egoschema", r"perceptiontest"]),
    "ScreenSpot (GUI grounding)": ("vlm-gui", [r"screenspot"]),
    "RefCOCO (grounding)": ("vlm-grounding", [r"refcoco"]),
    "OmniDocBench / olmOCR-Bench": ("vlm-ocr", [r"omnidocbench", r"olmocr[-_ ]?bench"]),
    "CIDEr / NoCaps / COCO captions": ("captioning", [r"\bcider\b", r"nocaps", r"coco caption"]),
    # --- image generation ---
    "FID": ("image-gen-metric", [r"\bfid\b", r"fréchet inception", r"frechet inception"]),
    "CLIP score": ("image-gen-metric", [r"clip[-_ ]?score"]),
    "Inception Score / KID / CMMD": ("image-gen-metric", [r"inception score", r"\bkid\b", r"\bcmmd\b"]),
    "GenEval": ("image-gen", [r"geneval"]),
    "DPG-Bench": ("image-gen", [r"dpg[-_ ]?bench"]),
    "T2I-CompBench": ("image-gen", [r"t2i[-_ ]?compbench"]),
    "HPS v2 / ImageReward / PickScore": ("image-gen-pref", [r"\bhps ?v?2", r"hpsv2", r"human preference score", r"imagereward", r"pickscore"]),
    "Aesthetic score / LAION aesthetics": ("image-gen-pref", [r"aesthetic score", r"laion[-_ ]?aesthetic"]),
    "Arena / Elo rating (any kind)": ("image-gen-pref", [r"image arena", r"text[-_ ]?to[-_ ]?image arena", r"\belo\b"]),
    "PartiPrompts / DrawBench": ("image-gen", [r"partiprompts", r"parti prompts", r"drawbench"]),
    "OneIG / TIIF / WISE / LongText-Bench": ("image-gen", [r"oneig", r"tiif[-_ ]?bench", r"\bwise\b(?= ?\(| ?bench| ?\d)", r"longtext[-_ ]?bench", r"cvtg"]),
    "GEdit / ImgEdit / EmuEdit (image editing)": ("image-edit", [r"gedit[-_ ]?bench", r"imgedit", r"emu[-_ ]?edit", r"magicbrush"]),
    "HEIM": ("image-gen", [r"\bheim\b"]),
    "PSNR / SSIM / LPIPS": ("image-recon-metric", [r"\bpsnr\b", r"\bssim\b", r"\blpips\b"]),
    # --- video generation ---
    "VBench": ("video-gen", [r"vbench"]),
    "FVD": ("video-gen-metric", [r"\bfvd\b"]),
    "EvalCrafter / T2V-CompBench": ("video-gen", [r"evalcrafter", r"t2v[-_ ]?compbench"]),
    "Video Arena / human eval": ("video-gen-pref", [r"video arena", r"\bgsb\b"]),
    "PhyGenBench / VideoPhy (physics)": ("video-gen", [r"phygenbench", r"videophy"]),
    # --- audio / speech ---
    "WER / CER": ("asr-metric", [r"\bwer\b", r"word error rate", r"\bcer\b"]),
    "LibriSpeech": ("asr", [r"librispeech"]),
    "Common Voice": ("asr", [r"common[-_ ]?voice"]),
    "FLEURS": ("asr", [r"fleurs"]),
    "Open ASR Leaderboard / ESB": ("asr", [r"open[-_ ]?asr[-_ ]?leaderboard", r"\besb\b"]),
    "GigaSpeech / TED-LIUM / AMI / Earnings": ("asr", [r"gigaspeech", r"tedlium", r"ted-lium", r"\bami\b", r"earnings[-_ ]?2[12]", r"spgispeech", r"voxpopuli"]),
    "MOS / UTMOS / DNSMOS": ("tts-metric", [r"\bmos\b", r"utmos", r"dnsmos", r"\bcmos\b", r"\bsmos\b"]),
    "Speaker similarity (SIM)": ("tts-metric", [r"speaker similarity", r"\bsim[-_ ]?o\b", r"spk[-_ ]?sim"]),
    "Seed-TTS-eval": ("tts", [r"seed[-_ ]?tts[-_ ]?eval"]),
    "TTS Arena": ("tts-pref", [r"tts[-_ ]?arena"]),
    "FAD / CLAP score (audio gen)": ("audio-gen-metric", [r"\bfad\b", r"fréchet audio", r"frechet audio", r"clap[-_ ]?score"]),
    "AudioCaps / MusicCaps / Clotho": ("audio-gen", [r"audiocaps", r"musiccaps", r"clotho"]),
    "MMAU / AIR-Bench / VoiceBench": ("audio-understanding", [r"\bmmau\b", r"air[-_ ]?bench", r"voicebench", r"\bmmar\b", r"big ?bench ?audio"]),
    "AudioSet / ESC-50 / VGGSound": ("audio-cls", [r"audioset", r"esc[-_ ]?50", r"vggsound"]),
    "SUPERB": ("speech", [r"superb\b"]),
    # --- omni / any-to-any ---
    "OmniBench / WorldSense / Daily-Omni": ("omni", [r"omnibench", r"worldsense", r"daily[-_ ]?omni"]),
    # --- classic vision ---
    "ImageNet": ("vision-cls", [r"imagenet"]),
    "COCO (detection/seg)": ("vision-det", [r"\bcoco\b", r"mscoco"]),
    "ADE20K / Cityscapes": ("vision-seg", [r"ade20k", r"cityscapes"]),
    "mAP / mIoU": ("vision-metric", [r"\bmap ?@", r"\bmap ?50", r"\b(box|mask|bbox) ?map\b", r"mean average precision", r"\bmiou\b"]),
    "Pascal VOC / LVIS / Objects365": ("vision-det", [r"pascal ?voc", r"\blvis\b", r"objects365"]),
    "NYUv2 / KITTI (depth)": ("vision-depth", [r"nyu[-_ ]?v?2", r"kitti"]),
    "Kinetics / UCF101 / SSv2": ("video-cls", [r"kinetics", r"ucf[-_ ]?101", r"something[-_ ]?something", r"\bssv2\b"]),
    # --- 3D ---
    "3D gen metrics (Chamfer / F-score / CLIP-3D)": ("3d-gen", [r"chamfer", r"f[-_ ]?score@", r"\bgso\b", r"objaverse", r"3d[-_ ]?arena", r"t3bench"]),
    # --- robotics / RL ---
    "Robotics (LIBERO/SimplerEnv/CALVIN)": ("robotics", [r"\blibero\b", r"simplerenv", r"\bcalvin\b", r"bridgedata"]),
    "Atari / MuJoCo / D4RL (RL)": ("rl", [r"atari", r"mujoco", r"d4rl", r"mean_reward"]),
    # --- time series ---
    "Time series (GIFT-Eval / Monash / MASE / CRPS)": ("timeseries", [r"gift[-_ ]?eval", r"monash", r"\bmase\b", r"\bcrps\b", r"\bwql\b"]),
    # --- harnesses ---
    "lm-evaluation-harness": ("harness", [r"lm[-_ ]?eval(uation)?[-_ ]?harness", r"lm_eval\b", r"lm-eval"]),
    "OpenCompass": ("harness", [r"opencompass"]),
    "VLMEvalKit": ("harness", [r"vlmevalkit"]),
    "lmms-eval": ("harness", [r"lmms[-_ ]?eval"]),
    "LightEval": ("harness", [r"lighteval"]),
    "evalscope / simple-evals / inspect": ("harness", [r"evalscope", r"simple[-_ ]?evals", r"inspect[-_ ]?ai", r"inspect_evals"]),
    "bigcode-evaluation-harness": ("harness", [r"bigcode[-_ ]?evaluation[-_ ]?harness"]),
    "MTEB harness": ("harness", [r"import mteb", r"mteb\.get_tasks", r"mteb\.evaluate"]),
}

COMPILED = {
    name: (cat, re.compile("|".join(r"(?:\b%s)" % p if not p.startswith("\\b") else r"(?:%s)" % p for p in pats)))
    for name, (cat, pats) in BENCHMARKS.items()
}

UA = {"User-Agent": "nexus-bench-survey/1 (research; anonymous)"}


def fetch(url, want_json=False, tries=6, max_bytes=MAX_README):
    """GET a URL with polite back-off on 429/5xx; returns text, dict or None on 404."""
    delay = 2.0
    for _ in range(tries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=30) as r:
                data = r.read(max_bytes + 1)[:max_bytes]  # SECURITY: size cap (CWE-400)
                txt = data.decode("utf-8", "replace")
                return json.loads(txt) if want_json else txt
        except urllib.error.HTTPError as e:
            if e.code in (401, 403, 404):
                return None  # gated / missing README
            if e.code == 429 or e.code >= 500:
                time.sleep(delay)
                delay = min(delay * 2, 120)
                continue
            return None
        except Exception:
            time.sleep(delay)
            delay = min(delay * 2, 60)
    return None


def list_models(tag, sort, limit):
    q = {"pipeline_tag": tag, "sort": sort, "limit": str(limit)}
    url = API + "?" + urllib.parse.urlencode(q) + "&expand[]=cardData&expand[]=tags&expand[]=downloads&expand[]=likes"
    return fetch(url, want_json=True, max_bytes=MAX_LISTING) or []


def scan(text):
    low = text.lower()
    return sorted(n for n, (_, rx) in COMPILED.items() if rx.search(low))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--top", type=int, default=60)
    ap.add_argument("--liked", type=int, default=30)
    ap.add_argument("--recent", type=int, default=30)
    ap.add_argument("--tags", default="")
    ap.add_argument("--sleep", type=float, default=0.25)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--cache", default="", help="optional scratch folder to keep README text for re-scans (keep it out of git)")
    a = ap.parse_args()
    tags = [t for t in a.tags.split(",") if t] or [
        "text-generation", "image-text-to-text", "any-to-any", "text-to-image", "image-to-image",
        "image-text-to-image", "text-to-video", "image-to-video", "video-text-to-text", "text-to-speech",
        "text-to-audio", "automatic-speech-recognition", "audio-text-to-text", "feature-extraction",
        "sentence-similarity", "text-ranking", "visual-document-retrieval", "image-to-text",
        "image-classification", "object-detection", "image-segmentation", "depth-estimation",
        "zero-shot-image-classification", "text-classification", "token-classification", "translation",
        "summarization", "fill-mask", "image-to-3d", "text-to-3d", "time-series-forecasting",
        "robotics", "reinforcement-learning", "audio-classification", "video-classification",
    ]
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tags": {}}
    for tag in tags:
        seen = {}
        for sort, n, bucket in (("downloads", a.top, "top"), ("likes", a.liked, "liked"), ("lastModified", a.recent, "recent")):
            for m in list_models(tag, sort, n):
                if m["id"] not in seen:
                    seen[m["id"]] = (bucket, m)
        def one(item):
            mid, (bucket, m) = item
            card = m.get("cardData") or {}
            cpath = os.path.join(a.cache, mid.replace("/", "__") + ".md") if a.cache else ""
            if cpath and os.path.exists(cpath):
                with open(cpath, encoding="utf-8") as cf:
                    txt = cf.read()
            else:
                txt = fetch(RAW.format(repo=mid))
                time.sleep(a.sleep)
                if cpath and txt is not None:
                    os.makedirs(a.cache, exist_ok=True)
                    with open(cpath, "w", encoding="utf-8", newline="") as cf:  # the card as published
                        cf.write(txt)
            found = scan(txt) if txt else []
            return {"id": mid, "bucket": bucket, "downloads": m.get("downloads", 0), "likes": m.get("likes", 0),
                    "readme": txt is not None, "readme_len": len(txt or ""),
                    "model_index": bool(card.get("model-index")),
                    "eval_results_tag": "eval-results" in (m.get("tags") or []), "benchmarks": found}

        # A few parallel workers keep the run short while staying polite (each worker sleeps between GETs).
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as ex:
            rows = list(ex.map(one, seen.items()))
        out["tags"][tag] = rows
        n = len(rows)
        any_b = sum(1 for r in rows if r["benchmarks"])
        print(f"{tag}: {n} models, {any_b} mention >=1 benchmark", file=sys.stderr, flush=True)
        with open(a.out, "w", encoding="utf-8", newline="\n") as f:
            json.dump(out, f)
    print("done", file=sys.stderr)


if __name__ == "__main__" and "--summarize" not in sys.argv:
    main()


# ---------------------------------------------------------------------------
# Summary step: `--summarize survey.json [more.json ...]` prints the Markdown
# tables used in docs/research/benchmark-catalog-2026-12.md. Later files win
# for a tag when they hold more models (used to re-run rate-limited tags).
# ---------------------------------------------------------------------------
GENERIC = {"Perplexity / WikiText", "WER / CER", "BLEU / chrF / COMET", "ROUGE", "mAP / mIoU", "FID", "CLIP score",
           "PSNR / SSIM / LPIPS", "MOS / UTMOS / DNSMOS", "Inception Score / KID / CMMD", "FVD",
           "FAD / CLAP score (audio gen)", "Speaker similarity (SIM)", "Aesthetic score / LAION aesthetics",
           "Arena / Elo rating (any kind)", "CIDEr / NoCaps / COCO captions"}


def summarize(paths, top_n=12):
    """Merge survey files and print per-tag coverage and top benchmarks as Markdown."""
    tags = {}
    for p in paths:
        with open(p) as f:
            for t, rows in json.load(f)["tags"].items():
                if len(rows) > len(tags.get(t, [])):
                    tags[t] = rows
    print("| Model type | Cards read | Any benchmark or metric | Named benchmark | Structured (model-index or eval-results) | Long tail: any benchmark | Most cited (cards) |")
    print("|---|---|---|---|---|---|---|")
    total = collections.Counter()
    for t, rows in tags.items():
        rd = [r for r in rows if r["readme"]]
        anyb = sum(1 for r in rd if r["benchmarks"])
        named = sum(1 for r in rd if set(r["benchmarks"]) - GENERIC)
        struct = sum(1 for r in rows if r["model_index"] or r["eval_results_tag"])
        tail = [r for r in rd if r["bucket"] == "recent"]
        tail_any = sum(1 for r in tail if r["benchmarks"])
        c = collections.Counter(b for r in rd for b in r["benchmarks"])
        total.update(c)
        top = ", ".join(f"{b} {n}" for b, n in c.most_common(top_n))
        pct = lambda a, b: f"{a}/{b} ({100 * a // max(b, 1)} %)"
        print(f"| {t} | {len(rd)} | {pct(anyb, len(rd))} | {pct(named, len(rd))} | {pct(struct, len(rows))} | {pct(tail_any, len(tail))} | {top} |")
    print()
    print("| Benchmark / metric | Category | Cards mentioning it (all types) |")
    print("|---|---|---|")
    for b, n in total.most_common():
        print(f"| {b} | {BENCHMARKS[b][0]} | {n} |")


if __name__ == "__main__" and len(sys.argv) > 2 and sys.argv[1] == "--summarize":
    summarize(sys.argv[2:])
