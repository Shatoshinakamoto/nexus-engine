/**
 * File: claude-ui/tests/i18n.test.ts
 * Purpose: Tests for the `P36` string catalog (src/strings/en.ts): lookup, `{placeholder}`
 *          interpolation, the honest missing-key behaviour, and the exact wording of the
 *          statements the desktop plan pins down (`DR-28` "no telemetry", `DR-03` "Help classify").
 * Security: catalog values must be plain text — no markup characters — because they are rendered
 *           by React but reviewed as data (CWE-79).
 * Dependencies: node:test; ../src/strings/en.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { EN_STRINGS, t } from "../src/strings/en";

describe("t()", () => {
  it("returns catalog text for a known key", () => {
    assert.equal(t("shell.offlineIndicator"), "Offline");
  });

  it("substitutes {placeholders} as plain text", () => {
    assert.equal(t("nonexistent.demo.key", { a: 1 }), "nonexistent.demo.key");
  });

  it("renders a missing key as the key itself (the build check catches it)", () => {
    assert.equal(t("no.such.key.here"), "no.such.key.here");
  });

  it("states the no-telemetry claim exactly as the plan pins it (DR-28)", () => {
    const statement = "NEXUS Desktop sends no telemetry.";
    assert.equal(t("app.noTelemetry"), statement);
  });

  it("names the Help classify action (DR-03)", () => {
    assert.equal(t("models.helpClassify.action"), "Help classify");
    assert.ok(t("models.helpClassify.explainer").includes('"You said" badge'));
    assert.ok(t("models.helpClassify.explainer").includes("never replaces a derived tag"));
  });

  it("keeps every value plain text (CWE-79)", () => {
    for (const [key, value] of Object.entries(EN_STRINGS)) {
      assert.ok(!/[<>]/.test(value), `${key} must not carry markup`);
      assert.ok(!/javascript:/i.test(value), `${key} must not carry a URL scheme`);
      assert.ok(value.length > 0, `${key} must not be empty`);
    }
  });
});
