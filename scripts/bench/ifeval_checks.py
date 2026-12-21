#!/usr/bin/env python3
"""scripts/bench/ifeval_checks.py -- IFEval instruction checkers for the NBS-4 adapters (standard library only).

Purpose
    Score a model response against the 25 verifiable instruction types of IFEval (Zhou et al. 2023, "Instruction-
    Following Evaluation for Large Language Models"). The rules follow the reference implementation in
    google-research/instruction_following_eval (Apache-2.0), re-written here without nltk or langdetect:
    * word counting uses the reference's own `\\w+` tokenizer; capital-word counting uses `\\w+` tokens too
      (the reference uses nltk.word_tokenize; the all-caps count is the same for ordinary text);
    * sentence splitting ports the reference's regex splitter (`instructions_util.split_into_sentences`);
    * language detection (`language:response_language`, and the English check inside `change_case:english_*`) is
      `nexus-lang-v1`: dominant Unicode script, then a small stop-word vote between languages that share a script.
      This approximates langdetect; it is the one documented difference that can move a score.
    Both the strict score (response as written) and the loose score (any of 8 variants: first and/or last line
    removed, `*` removed) are provided, as in the reference.

Inputs (trust boundaries)
    Model responses are untrusted text. Every pattern used on them is linear (no nested quantifiers, CWE-1333);
    `json.loads` is the only parser; keywords from the (pinned) dataset are escaped before use in patterns.

Outputs
    Booleans per instruction; `follows(...)` returns (strict, loose) per prompt.

Dependencies
    Python standard library only.
"""

from __future__ import annotations

import json
import re
import unicodedata

# ---------------------------------------------------------------- text helpers (ported rules)

_ALPHABETS = "([A-Za-z])"
_PREFIXES = "(Mr|St|Mrs|Ms|Dr)[.]"
_SUFFIXES = "(Inc|Ltd|Jr|Sr|Co)"
_STARTERS = (r"(Mr|Mrs|Ms|Dr|Prof|Capt|Cpt|Lt|He\s|She\s|It\s|They\s|Their\s|Our\s|We\s|But\s|However\s|That\s|"
             r"This\s|Wherever)")
_ACRONYMS = "([A-Z][.][A-Z][.](?:[A-Z][.])?)"
_WEBSITES = "[.](com|net|org|io|gov|edu|me)"
_DIGITS = "([0-9])"
_MULTIPLE_DOTS = r"\.{2,}"


def split_into_sentences(text: str) -> list:
    """The reference's regex sentence splitter."""
    text = " " + text + "  "
    text = text.replace("\n", " ")
    text = re.sub(_PREFIXES, "\\1<prd>", text)
    text = re.sub(_WEBSITES, "<prd>\\1", text)
    text = re.sub(_DIGITS + "[.]" + _DIGITS, "\\1<prd>\\2", text)
    text = re.sub(_MULTIPLE_DOTS, lambda m: "<prd>" * len(m.group(0)) + "<stop>", text)
    if "Ph.D" in text:
        text = text.replace("Ph.D.", "Ph<prd>D<prd>")
    text = re.sub(r"\s" + _ALPHABETS + "[.] ", " \\1<prd> ", text)
    text = re.sub(_ACRONYMS + " " + _STARTERS, "\\1<stop> \\2", text)
    text = re.sub(_ALPHABETS + "[.]" + _ALPHABETS + "[.]" + _ALPHABETS + "[.]", "\\1<prd>\\2<prd>\\3<prd>", text)
    text = re.sub(_ALPHABETS + "[.]" + _ALPHABETS + "[.]", "\\1<prd>\\2<prd>", text)
    text = re.sub(" " + _SUFFIXES + "[.] " + _STARTERS, " \\1<stop> \\2", text)
    text = re.sub(" " + _SUFFIXES + "[.]", " \\1<prd>", text)
    text = re.sub(" " + _ALPHABETS + "[.]", " \\1<prd>", text)
    text = text.replace(".\u201d", "\u201d.").replace('."', '".').replace('!"', '"!').replace('?"', '"?')
    text = text.replace(".", ".<stop>").replace("?", "?<stop>").replace("!", "!<stop>").replace("<prd>", ".")
    sentences = [s.strip() for s in text.split("<stop>")]
    if sentences and not sentences[-1]:
        sentences = sentences[:-1]
    return sentences


def count_placeholders(text: str) -> int:
    """Same count as the reference's `re.findall(r"\\[.*?\\]", text)`, in one pass per line (CWE-1333)."""
    n = 0
    for line in text.split("\n"):
        pos = 0
        while True:
            i = line.find("[", pos)
            if i < 0:
                break
            j = line.find("]", i + 1)
            if j < 0:
                break
            n += 1
            pos = j + 1
    return n


def find_titles(text: str) -> list:
    """Same matches as the reference's `re.findall(r"<<[^\\n]+>>", text)`: per line, from the first `<<` to the last
    `>>` with at least one character between (the greedy match), in linear time."""
    out = []
    for line in text.split("\n"):
        i = line.find("<<")
        if i < 0:
            continue
        j = line.rfind(">>")
        while i >= 0 and j < i + 3:
            i = line.find("<<", i + 1)
        if i >= 0:
            out.append(line[i:j + 2])
    return out


def count_words(text: str) -> int:
    return len(re.findall(r"\w+", text))


def count_sentences(text: str) -> int:
    return len(split_into_sentences(text))


def relation_ok(value: int, relation: str, n: int) -> bool:
    if relation == "less than":
        return value < n
    if relation == "at least":
        return value >= n
    raise ValueError("bad relation")


# ---------------------------------------------------------------- nexus-lang-v1

_SCRIPT_LANGS = {
    "DEVANAGARI": ("hi", "mr", "ne"), "BENGALI": ("bn",), "GURMUKHI": ("pa",), "GUJARATI": ("gu",),
    "TAMIL": ("ta",), "TELUGU": ("te",), "KANNADA": ("kn",), "THAI": ("th",), "HANGUL": ("ko",),
    "ARABIC": ("ar", "fa", "ur"), "CYRILLIC": ("ru", "bg"), "LATIN": ("en", "de", "pt", "it", "fi", "sw", "vi"),
}
_STOP = {
    "hi": "है हैं और का की के में से को यह एक पर भी नहीं",
    "mr": "आहे आणि या हे की तो ती ते मध्ये आहेत एक नाही",
    "ne": "छ र को मा यो हो पनि गर्न एक छन् भएको",
    "ar": "في من على إلى أن هذا التي الذي عن مع هو",
    "fa": "و در به از که این را با است برای می",
    "ur": "اور کے میں کی ہے سے کو یہ کا ہیں نے",
    "ru": "и в не на что с это как по он она они",
    "bg": "и в не на че с това се да за от са",
    "en": "the and of to is in that it you for with are this",
    "de": "der die und das ist nicht ein zu mit sich auch den",
    "pt": "de que não um uma para com os da do são é",
    "it": "di che il non è un una per con sono gli della",
    "fi": "ja on ei se että hän ovat oli mutta kuin myös",
    "sw": "na ya wa kwa ni za katika la kuwa hii ambao",
    "vi": "và của là có không những được trong cho một các",
}
_STOP_SETS = {k: set(v.split()) for k, v in _STOP.items()}


def _script(ch: str):
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return None
    for s in _SCRIPT_LANGS:
        if name.startswith(s) or (s == "HANGUL" and name.startswith("HANGUL")):
            return s
    return None


def detect_language(text: str):
    """nexus-lang-v1: dominant script among letters, then a stop-word vote within that script's languages."""
    counts = {}
    for ch in text[:20000]:
        if ch.isalpha():
            s = _script(ch)
            if s:
                counts[s] = counts.get(s, 0) + 1
    if not counts:
        return None
    script = max(counts, key=counts.get)
    langs = _SCRIPT_LANGS[script]
    if len(langs) == 1:
        return langs[0]
    words = re.findall(r"\w+", text.lower())[:5000]
    votes = {lang: sum(1 for w in words if w in _STOP_SETS[lang]) for lang in langs}
    if script == "LATIN" and any(ch in text for ch in "ăâđêôơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ"):
        votes["vi"] = votes.get("vi", 0) + len(words)
    return max(langs, key=lambda lang: (votes[lang], -langs.index(lang)))


# ---------------------------------------------------------------- the 25 instruction checkers

def _check(iid: str, kw: dict, prompt: str, r: str) -> bool:
    if iid == "change_case:capital_word_frequency":
        caps = sum(1 for w in re.findall(r"\w+", r) if w.isupper())
        return relation_ok(caps, kw["capital_relation"], kw["capital_frequency"])
    if iid == "change_case:english_capital":
        return r.isupper() and detect_language(r) == "en"
    if iid == "change_case:english_lowercase":
        return r.islower() and detect_language(r) == "en"
    if iid == "combination:repeat_prompt":
        return r.strip().lower().startswith(kw["prompt_to_repeat"].strip().lower())
    if iid == "combination:two_responses":
        parts = [p.strip() for p in r.split("******") if p.strip()]
        return len(parts) == 2 and parts[0] != parts[1]
    if iid == "detectable_content:number_placeholders":
        return count_placeholders(r) >= kw["num_placeholders"]
    if iid == "detectable_content:postscript":
        marker = kw["postscript_marker"].strip()
        low = r.lower()
        if marker.lower() == "p.p.s":
            pat = r"p\.\s?p\.\s?s"
        elif marker.lower() == "p.s.":
            pat = r"p\.\s?s\."
        else:
            pat = re.escape(marker.lower())
        # The reference's leading `\s*` can match empty, so dropping it keeps the result and avoids quadratic scans.
        return re.search(pat, low) is not None
    if iid == "detectable_format:constrained_response":
        return any(o in r.strip() for o in ("My answer is yes.", "My answer is no.", "My answer is maybe."))
    if iid == "detectable_format:json_format":
        v = r.strip()
        for p in ("```json", "```Json", "```JSON", "```"):
            if v.startswith(p):
                v = v[len(p):]
                break
        v = v.removesuffix("```").strip()
        try:
            json.loads(v)
        except (ValueError, RecursionError):
            return False
        return True
    if iid == "detectable_format:multiple_sections":
        parts = re.split(r"\s?" + re.escape(kw["section_spliter"]) + r"\s?\d+\s?", r)
        return len(parts) - 1 >= kw["num_sections"]
    if iid == "detectable_format:number_bullet_lists":
        # `[^\S\n]*` instead of the reference's `\s*`: same count (a match spanning blank lines still ends on the
        # bullet line), without rescanning long runs of newlines (CWE-1333).
        stars = re.findall(r"^[^\S\n]*\*[^\*].*$", r, flags=re.MULTILINE)
        dashes = re.findall(r"^[^\S\n]*-.*$", r, flags=re.MULTILINE)
        return len(stars) + len(dashes) == kw["num_bullets"]
    if iid == "detectable_format:number_highlighted_sections":
        n = sum(1 for h in re.findall(r"\*[^\n\*]*\*", r) if h.strip("*").strip())
        n += sum(1 for h in re.findall(r"\*\*[^\n\*]*\*\*", r) if h.removeprefix("**").removesuffix("**").strip())
        return n >= kw["num_highlights"]
    if iid == "detectable_format:title":
        return any(t.lstrip("<").rstrip(">").strip() for t in find_titles(r))
    if iid == "keywords:existence":
        return all(re.search(re.escape(k), r, flags=re.IGNORECASE) for k in kw["keywords"])
    if iid == "keywords:forbidden_words":
        return not any(re.search(r"\b" + re.escape(w) + r"\b", r, flags=re.IGNORECASE) for w in kw["forbidden_words"])
    if iid == "keywords:frequency":
        n = len(re.findall(re.escape(kw["keyword"]), r, flags=re.IGNORECASE))
        return relation_ok(n, kw["relation"], kw["frequency"])
    if iid == "keywords:letter_frequency":
        return relation_ok(r.lower().count(kw["letter"].lower()), kw["let_relation"], kw["let_frequency"])
    if iid == "language:response_language":
        return detect_language(r) == kw["language"]
    if iid == "length_constraints:nth_paragraph_first_word":
        paragraphs = re.split(r"\n\n", r)
        num = sum(1 for p in paragraphs if p.strip())
        nth = kw["nth_paragraph"]
        if nth > num:
            return False
        p = paragraphs[nth - 1].strip()
        if not p:
            return False
        word = p.split()[0].strip().lstrip("'").lstrip('"')
        first = ""
        for ch in word:
            if ch in ".,?!'\"":
                break
            first += ch.lower()
        return num == kw["num_paragraphs"] and first == kw["first_word"].lower()
    if iid == "length_constraints:number_paragraphs":
        paragraphs = re.split(r"\s?\*\*\*\s?", r)
        num = len(paragraphs)
        for i, p in enumerate(paragraphs):
            if not p.strip():
                if i in (0, len(paragraphs) - 1):
                    num -= 1
                else:
                    return False
        return num == kw["num_paragraphs"]
    if iid == "length_constraints:number_sentences":
        return relation_ok(count_sentences(r), kw["relation"], kw["num_sentences"])
    if iid == "length_constraints:number_words":
        return relation_ok(count_words(r), kw["relation"], kw["num_words"])
    if iid == "punctuation:no_comma":
        return "," not in r
    if iid == "startend:end_checker":
        return r.strip().strip('"').lower().endswith(kw["end_phrase"].strip().lower())
    if iid == "startend:quotation":
        v = r.strip()
        return len(v) > 1 and v[0] == '"' and v[-1] == '"'
    raise ValueError(f"unknown instruction {iid}")


def check(iid: str, kwargs: dict, prompt: str, response: str) -> bool:
    """One instruction, strict. An empty response never follows an instruction (as in the reference)."""
    kw = {k: v for k, v in (kwargs or {}).items() if v is not None}
    return bool(response.strip()) and _check(iid, kw, prompt, response)


def loose_variants(r: str) -> list:
    """The reference's loose variants: as written, first line removed, last line removed, both; each also without '*'."""
    lines = r.split("\n")
    base = [r, "\n".join(lines[1:]).strip(), "\n".join(lines[:-1]).strip(), "\n".join(lines[1:-1]).strip()]
    return base + [v.replace("*", "") for v in base]


def follows(item: dict, response: str) -> tuple:
    """(strict, loose, per-instruction strict list) for one IFEval item."""
    ids, kws, prompt = item["instruction_id_list"], item["kwargs"], item["prompt"]
    strict = [check(i, k, prompt, response) for i, k in zip(ids, kws)]
    variants = loose_variants(response)
    loose = [any(check(i, k, prompt, v) for v in variants if v.strip()) for i, k in zip(ids, kws)]
    return all(strict), all(loose), strict
