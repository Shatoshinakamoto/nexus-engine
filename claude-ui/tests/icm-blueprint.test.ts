/**
 * File: claude-ui/tests/icm-blueprint.test.ts
 * Purpose: Unit tests for ICM-03 folder blueprint validation and generated links/sequences.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { buildIcmBlueprint } from "../src/lib/icmBlueprint";

test("buildIcmBlueprint rejects traversal, uppercase, and control characters", () => {
  for (const slug of ["", "../evil", "a/b", "MyProj", "a\\b", "-bad"]) {
    const r = buildIcmBlueprint({ slug, title: "Test", goal: "g" });
    assert.equal(r.ok, false, `expected reject for slug ${slug}`);
  }
  assert.equal(buildIcmBlueprint({ slug: "demo", title: "Bad\nTitle", goal: "" }).ok, false);
  assert.equal(buildIcmBlueprint({ slug: "demo", title: "Ok", goal: "bad\u0000goal" }).ok, false);
});

test("buildIcmBlueprint emits AGENTS.md, CATALOG.md, and numbered sequence READMEs", () => {
  const r = buildIcmBlueprint({ slug: "nexus-audit", title: "Nexus Audit", goal: "Run bounded verification." });
  assert.equal(r.ok, true);
  if (!r.ok) return;
  const paths = r.files.map((f) => f.relPath);
  assert.deepEqual(paths, [
    "AGENTS.md",
    "CATALOG.md",
    "01_intake/README.md",
    "02_research/README.md",
    "03_build/README.md",
    "04_verify/README.md",
  ]);
  const catalog = r.files[1].content;
  for (const p of paths.slice(2)) assert.ok(catalog.includes(`(${p})`), `CATALOG missing link to ${p}`);
  assert.ok(r.files[0].content.includes("Never store API keys"));
});
