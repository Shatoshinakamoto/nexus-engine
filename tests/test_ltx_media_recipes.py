# File: tests/test_ltx_media_recipes.py
# Purpose: LTX-E12: registry/media-recipes.json agrees with the files it leans on. The runtime's own tests
#          (crates/nexus-runtime/src/media_recipes.rs) check the parser; this one checks what only a look at several
#          files can show: every model is one of the pinned test models at the same commit, every licence id exists,
#          and the schema knows the same engines and fields as the Rust types.
# Inputs: files of this repository only. Output: unittest results.
# Security: CWE-829 (a recipe can only point at a pinned commit of a known repository), CWE-863 (no invented licence
#          id), NIST CM-3 (one change in one place is noticed in the others).
# Dependencies: Python standard library; `jsonschema` is used when it is installed.
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUST = (ROOT / "crates/nexus-runtime/src/media_recipes.rs").read_text(encoding="utf-8")


def load(name):
    """The parsed JSON file `name` of this repository."""
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


RECIPES = load("registry/media-recipes.json")
SCHEMA = load("registry/schemas/media-recipes.schema.json")
LICENCES = {f["id"] for f in load("registry/unx-license-flags.json")["licenses"]}


def rust_fields(name):
    """The field names of the Rust struct `name`."""
    body = re.search(rf"pub struct {name} \{{(.*?)\n\}}", RUST, re.S).group(1)
    return set(re.findall(r"^    pub (\w+):", body, re.M))


class TestMediaRecipes(unittest.TestCase):
    def test_every_model_is_a_pinned_test_model(self):
        # SECURITY: a branch name or another commit would let the files change under the recipe (CWE-829, CWE-494).
        pinned = {(m["repo"], m["revision"]) for m in load("scripts/real/models.lock.json")["models"].values()}
        for r in RECIPES["recipes"]:
            self.assertIn((r["source"]["repo"], r["source"]["revision"]), pinned, r["id"])

    def test_every_licence_id_exists(self):
        for r in RECIPES["recipes"]:
            self.assertTrue(r["licences"], r["id"])
            self.assertLessEqual(set(r["licences"]), LICENCES, r["id"])

    def test_the_schema_has_the_fields_and_engines_of_the_code(self):
        d = SCHEMA["definitions"]
        for name, fields in [("Recipe", d["recipe"]), ("Settings", d["settings"]), ("Source", d["source"]),
                             ("RecipeAdapter", d["adapter"]), ("Strength", d["adapter"]["properties"]["strength"])]:
            self.assertEqual(set(fields["properties"]), rust_fields(name), name)
            self.assertIs(fields["additionalProperties"], False, name)
        variants = re.findall(r"^    (\w+),", re.search(r"pub enum Engine \{(.*?)\n\}", RUST, re.S).group(1), re.M)
        kebab = {re.sub(r"(?<!^)([A-Z])", r"-\1", v).lower() for v in variants}
        self.assertEqual(set(d["recipe"]["properties"]["engine"]["enum"]), kebab)
        self.assertEqual(SCHEMA["properties"]["schema"]["const"], RECIPES["schema"])

    def test_the_file_follows_the_schema_and_wrong_ones_do_not(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema is not installed")
        jsonschema.Draft7Validator.check_schema(SCHEMA)
        v = jsonschema.Draft7Validator(SCHEMA)
        self.assertEqual([e.message for e in v.iter_errors(RECIPES)], [])
        good = RECIPES["recipes"][0]
        adapter = {"name": "style", "strength": {"min": 0.2, "default": 0.8, "max": 1.2}, "licence": "mit"}
        v.validate({"schema": RECIPES["schema"], "recipes": [good | {"engine": "sd2", "adapter": adapter}]})
        for wrong in [{"id": "../up"}, {"engine": "other"}, {"devices": ["gpu"]}, {"licences": []}, {"run": "x"},
                      {"title": "two\nlines"}, {"source": {"repo": "a/b", "revision": "main"}},
                      {"source": {"repo": "https://x/y", "revision": "0" * 40}}, {"adapter": adapter},
                      {"engine": "instruct-pix2pix"}, {"engine": "sana", "needs_picture": True}]:
            self.assertFalse(v.is_valid({"schema": RECIPES["schema"], "recipes": [good | wrong]}), wrong)


if __name__ == "__main__":
    unittest.main()
