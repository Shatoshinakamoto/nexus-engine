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
  describeCatalogLicences,
  licenceBadgeText,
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
  // OpenStax repositories are CC BY-NC-SA 4.0 (LICENSE read 2026-12-26): refused without the non-commercial switch.
  assert.deepEqual(plan.acceptedIds, []);
  assert.equal(plan.refused.length, 3);
  assert.ok(plan.refused.some((r) => r.id === "openstax-calculus-bundle" && r.reason === "non_commercial_only"));

  const ncPlan = buildKnowledgeIngestPlan(
    BUNDLED_OPEN_KNOWLEDGE_CATALOG,
    ["openstax-calculus-bundle", "justinhartman-ui-ux-design-library"],
    "prepare_training_jsonl",
    { allowNonCommercial: true, requireVerifiedLicense: true },
    false,
  );
  assert.deepEqual(ncPlan.acceptedIds, ["openstax-calculus-bundle"]);
  const jsonl = exportKnowledgeManifestJsonl(BUNDLED_OPEN_KNOWLEDGE_CATALOG, ncPlan);
  assert.equal(jsonl.split("\n").length, 1);
  assert.ok(jsonl.includes('"id":"openstax-calculus-bundle"'));
  assert.ok(jsonl.includes('"licence_recorded":"2026-12-26"'));
  assert.ok(!jsonl.includes("justinhartman-ui-ux-design-library"));
});

test("catalogue wording never calls unchecked licences verified (KNOW-14)", () => {
  const text = describeCatalogLicences(BUNDLED_OPEN_KNOWLEDGE_CATALOG);
  assert.match(text, /^35 sources, \d+ with a licence recorded, \d+ to check per file$/);
  assert.ok(!/verified/i.test(text));
  const fpb = BUNDLED_OPEN_KNOWLEDGE_CATALOG.sources.find((s) => s.id === "ebookfoundation-free-programming-books")!;
  assert.match(licenceBadgeText(fpb), /list only/);
  for (const id of ["s2orc-semantic-scholar", "redpajama-open-corpus", "allenai-dolma-toolkit", "huggingface-fineweb-2"]) {
    const s = BUNDLED_OPEN_KNOWLEDGE_CATALOG.sources.find((x) => x.id === id)!;
    assert.equal(s.license, "verify-per-file", id);
    assert.equal(s.commercial_ok, false, id);
  }
});

test("open-knowledge runtime endpoint builders match server routes", async () => {
  const { RUNTIME_ENDPOINTS } = await import("../src/shared/endpoints");
  assert.deepEqual(RUNTIME_ENDPOINTS.openKnowledgeSources(undefined), {
    method: "GET",
    path: "/v1/nexus/open-knowledge/sources",
  });
  assert.deepEqual(
    RUNTIME_ENDPOINTS.openKnowledgeSearch({ query: "rust", extra: "dropped" }),
    {
      method: "POST",
      path: "/v1/nexus/open-knowledge/search",
      body: { query: "rust" },
    },
  );
  assert.deepEqual(
    RUNTIME_ENDPOINTS.openKnowledgeSqlCheck({ query: "SELECT 1 LIMIT 1", drop: true }),
    {
      method: "POST",
      path: "/v1/nexus/open-knowledge/sql-check",
      body: { query: "SELECT 1 LIMIT 1" },
    },
  );
});
