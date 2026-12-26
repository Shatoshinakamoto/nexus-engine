/**
 * File: claude-ui/tests/open-knowledge-ui.test.ts
 * Purpose: Verifies KNOW-04 Open-Knowledge UI helpers stay 100% in sync with
 *          registry/open-knowledge-sources-v1.json and enforce fail-closed license rules.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  BUNDLED_OPEN_KNOWLEDGE_CATALOG,
  buildKnowledgeIngestPlan,
  checkKnowledgeLicense,
  defaultLicensePolicy,
  exportKnowledgeManifestJsonl,
  searchKnowledgeSources,
  type KnowledgeSource,
} from "../src/lib/openKnowledge";

test("BUNDLED_OPEN_KNOWLEDGE_CATALOG matches registry/open-knowledge-sources-v1.json exactly", () => {
  const disk = JSON.parse(readFileSync(new URL("../../registry/open-knowledge-sources-v1.json", import.meta.url), "utf8"));
  assert.deepEqual(BUNDLED_OPEN_KNOWLEDGE_CATALOG, disk);
  assert.ok(BUNDLED_OPEN_KNOWLEDGE_CATALOG.sources.length >= 20);
});

test("search, license gates, NoDerivs refusal, and JSONL export work end to end", () => {
  const hits = searchKnowledgeSources(BUNDLED_OPEN_KNOWLEDGE_CATALOG, "physics", "natural-sciences");
  assert.ok(hits.some((s) => s.id === "openstax-university-physics-bundle"));

  const ndBook: KnowledgeSource = {
    id: "nd-test",
    title: "Strict ND Book",
    url: "https://example.org/nd.pdf",
    format: "pdf",
    category: "academic-textbooks",
    keywords: ["nd"],
    license: "CC-BY-ND-4.0",
    license_verified: true,
    commercial_ok: true,
    notes: "No derivatives",
  };
  assert.equal(checkKnowledgeLicense(ndBook, { allowNonCommercial: true, requireVerifiedLicense: true }, "prepare_training_jsonl"), "no_derivatives");

  const plan = buildKnowledgeIngestPlan(
    BUNDLED_OPEN_KNOWLEDGE_CATALOG,
    ["openstax-calculus-bundle", "umn-computer-org-asm-1e", "justinhartman-ui-ux-design-library"],
    "prepare_training_jsonl",
    defaultLicensePolicy(),
    false,
  );
  assert.equal(plan.requireConfirmation, true);
  assert.deepEqual(plan.acceptedIds, ["openstax-calculus-bundle"]);
  assert.equal(plan.refused.length, 2);

  const jsonl = exportKnowledgeManifestJsonl(BUNDLED_OPEN_KNOWLEDGE_CATALOG, plan);
  assert.equal(jsonl.split("\n").length, 1);
  assert.ok(jsonl.includes('"id":"openstax-calculus-bundle"'));
  assert.ok(!jsonl.includes("justinhartman-ui-ux-design-library"));
});
