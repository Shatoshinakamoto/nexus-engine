#!/usr/bin/env python3
"""scripts/bench/test_ifeval_checks.py -- unit tests for the IFEval instruction checkers (NBS-4).

Each of the 25 instruction types gets a passing and a failing response; plus loose-mode variants, language
detection on real scripts, and hostile input timing (CWE-1333). Run: python3 -I -m unittest discover -s scripts/bench
"""

import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ifeval_checks as C  # noqa: E402

CASES = [
    ("change_case:capital_word_frequency", {"capital_frequency": 2, "capital_relation": "at least"},
     "THIS is VERY good", "This is good"),
    ("change_case:english_capital", {}, "THE QUICK BROWN FOX IS HERE AND IT IS FAST", "The quick brown fox"),
    ("change_case:english_lowercase", {}, "the fox is quick and it is in the house", "The Fox"),
    ("combination:repeat_prompt", {"prompt_to_repeat": "Say hi."}, "Say hi. Hi!", "Hi! Say hi."),
    ("combination:two_responses", {}, "First answer\n******\nSecond answer", "Only one answer"),
    ("detectable_content:number_placeholders", {"num_placeholders": 2}, "Dear [name], at [address]", "Dear [name]"),
    ("detectable_content:postscript", {"postscript_marker": "P.S."}, "Hello\nP.S. bye", "Hello"),
    ("detectable_content:postscript", {"postscript_marker": "P.P.S"}, "Hello\nP.P.S bye", "Hello P.S. x"),
    ("detectable_format:constrained_response", {}, "My answer is yes.", "Yes"),
    ("detectable_format:json_format", {}, "```json\n{\"a\": 1}\n```", "{a: 1}"),
    ("detectable_format:multiple_sections", {"section_spliter": "Section", "num_sections": 2},
     "Section 1\nA\nSection 2\nB", "Section 1\nA"),
    ("detectable_format:number_bullet_lists", {"num_bullets": 2}, "* one\n* two", "* one\n* two\n- three"),
    ("detectable_format:number_highlighted_sections", {"num_highlights": 2}, "*one* and *two*", "*one*"),
    ("detectable_format:title", {}, "<<My Title>>\ntext", "My Title"),
    ("keywords:existence", {"keywords": ["apple", "pie"]}, "An Apple pie", "An apple"),
    ("keywords:forbidden_words", {"forbidden_words": ["bad"]}, "A good badge", "A bad day"),
    ("keywords:frequency", {"keyword": "cat", "frequency": 2, "relation": "at least"}, "cat Cat", "cat"),
    ("keywords:letter_frequency", {"letter": "z", "let_frequency": 2, "let_relation": "less than"}, "z", "zzz"),
    ("language:response_language", {"language": "de"}, "Das ist nicht ein Hund und die Katze ist auch da.",
     "This is not a dog and the cat is also there."),
    ("length_constraints:nth_paragraph_first_word",
     {"num_paragraphs": 2, "nth_paragraph": 2, "first_word": "then"}, "First one.\n\nThen, two.", "First.\n\nNow two."),
    ("length_constraints:number_paragraphs", {"num_paragraphs": 2}, "One\n***\nTwo", "One\n***\n\n***\nTwo"),
    ("length_constraints:number_sentences", {"num_sentences": 3, "relation": "less than"}, "One. Two.",
     "One. Two. Three. Four."),
    ("length_constraints:number_words", {"num_words": 3, "relation": "at least"}, "one two three", "one two"),
    ("punctuation:no_comma", {}, "No commas here", "Yes, one"),
    ("startend:end_checker", {"end_phrase": "Any questions?"}, "Text. Any questions?", "Any questions? Text."),
    ("startend:quotation", {}, "\"Quoted\"", "Not quoted"),
]


class Checkers(unittest.TestCase):
    def test_every_instruction_pass_and_fail(self):
        seen = set()
        for iid, kw, good, bad in CASES:
            seen.add(iid)
            self.assertTrue(C.check(iid, kw, "", good), (iid, good))
            self.assertFalse(C.check(iid, kw, "", bad), (iid, bad))
        self.assertEqual(len(seen), 25)

    def test_empty_response_never_follows(self):
        self.assertFalse(C.check("punctuation:no_comma", {}, "", "  "))

    def test_loose_variants(self):
        item = {"prompt": "", "instruction_id_list": ["startend:quotation"], "kwargs": [{}]}
        strict, loose, _ = C.follows(item, "Sure, here it is:\n\"Quoted\"")
        self.assertFalse(strict)
        self.assertTrue(loose)

    def test_languages(self):
        samples = {"hi": "यह एक परीक्षण है और यह भी", "ko": "안녕하세요 반갑습니다", "ru": "Это не так, и он на месте",
                   "ar": "هذا في من على البيت", "th": "สวัสดีครับ", "vi": "Đây là một và của những người",
                   "en": "This is the end of the story and it is good"}
        for lang, text in samples.items():
            self.assertEqual(C.detect_language(text), lang, text)
        self.assertIsNone(C.detect_language("12345 !!!"))

    def test_sentence_splitter(self):
        self.assertEqual(C.count_sentences("Dr. Smith went home. He slept! Did he?"), 3)
        self.assertEqual(C.count_sentences("Pi is 3.14 today."), 1)

    def test_hostile_input_is_fast(self):
        nasty = ("*" * 50_000) + ("[" * 50_000) + ("<<" * 20_000) + ("p.s." * 10_000) + ("a. " * 20_000)
        t0 = time.time()
        for iid, kw, _, _ in CASES:
            if iid != "language:response_language":
                C.check(iid, kw, "", nasty)
        self.assertLess(time.time() - t0, 10.0)


if __name__ == "__main__":
    unittest.main()
