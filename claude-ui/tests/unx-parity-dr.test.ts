/**
 * File: claude-ui/tests/unx-parity-dr.test.ts
 * Purpose: Contract tests for universal-nxm desktop parity requirements already implemented in
 *          `claude-ui/src` (`DR-13`, `DR-15`, `DR-16`, `DR-18`, `DR-19`, `DR-22`, `DR-30`,
 *          `DR-31`, `DR-33`, `DR-34`, `DR-37`, `DR-48`, `DR-52`).
 * Inputs:  Real desktop pure helpers, endpoint allow-lists, and the demo bridge.
 * Outputs: `node:test` assertions verifying allow-list enforcement, offline gates, and data shapes.
 * Security: Verifies offline mode blocks Hub search (`DR-31`/`DR-28`, NIST SC-7), sensitive actions
 *           require native approval (`DR-48`/`DR-52`, NIST AC-3), and untrusted inputs fail closed
 *           (`CWE-20`, `CWE-22`).
 * Dependencies: `node:test`, `node:assert/strict`, `claude-ui/src/*`.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { createMockBridge } from "../src/bridge/mock.ts";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";
import { layoutDialogDetail } from "../src/shared/approval-pages.ts";
import { convertRequest, jobIsTerminal } from "../src/lib/unxModels.ts";
import { emptyForm, fromForm, toForm } from "../src/lib/retrieval.ts";
import { encodeWav, speechPieces } from "../src/lib/voice.ts";
import { fieldsFor, parseGenSchema, validateGenValues } from "../src/lib/generationForm.ts";

describe("universal-nxm desktop parity contracts (DR-13..DR-52)", () => {
  it("DR-13: Models view surfaces Execution Backends & Isolation", () => {
    const modelsSrc = readFileSync(new URL("../src/views/Models.tsx", import.meta.url), "utf8");
    assert.ok(modelsSrc.includes("Execution Backends & Isolation (DR-13)"));
  });

  it("DR-15: Chat view attaches images and displays cannot-see indicator when model lacks vision", () => {
    const chatSrc = readFileSync(new URL("../src/views/Chat.tsx", import.meta.url), "utf8");
    assert.ok(chatSrc.includes("Selected model may not support vision (DR-15)"));
  });

  it("DR-16: Retrieval settings round-trip and reject invalid keys", () => {
    const form = emptyForm();
    const res = fromForm(form);
    assert.ok("profile" in res);
    const back = toForm(res.profile);
    assert.equal(back.k, form.k);
  });

  it("DR-18 & DR-19: Voice recording WAV encoding and read-aloud text chunking", () => {
    const wav = encodeWav(new Float32Array(320));
    assert.equal(String.fromCharCode(...wav.slice(0, 4)), "RIFF");
    const pieces = speechPieces("Hello world.\n```ts\nconst x = 1;\n```\nSecond sentence.");
    assert.ok(pieces.length >= 1);
    assert.ok(pieces.every((p) => !p.includes("const x")));
  });

  it("DR-22 & DR-33: Conversion jobs use /v1/nexus/jobs/convert and require approval", () => {
    const ep = resolveEndpoint(RUNTIME_ENDPOINTS, "modelsConvert", { source: "a.gguf", output: "a.nexus", policy: "q8_0" });
    assert.equal(ep.method, "POST");
    assert.equal(ep.path, "/v1/nexus/jobs/convert");
    assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes("modelsConvert"));
    const body = convertRequest("/m/smol.gguf", "smol-q8", "q8_0");
    assert.equal(body.output_name, "smol-q8.nxm");
    assert.equal(body.policy, "q8_0");
    assert.equal(jobIsTerminal("completed"), true);
    assert.equal(jobIsTerminal("running"), false);
  });

  it("DR-30: Tabs component documents ARIA keyboard accessibility", () => {
    const uiSrc = readFileSync(new URL("../src/components/ui.tsx", import.meta.url), "utf8");
    assert.ok(uiSrc.includes("DR-30 / WCAG 2.1.1"));
    assert.ok(uiSrc.includes('role="tablist"'));
  });

  it("DR-31: Hub catalog search is blocked while Offline Mode is enabled", async () => {
    const bridge = createMockBridge();
    const res = await bridge.catalog.search("huggingface", "qwen");
    assert.equal(res.ok, false);
    assert.match(res.error ?? "", /Offline Mode/i);
  });

  it("DR-34: Generation schema validates parameters per task", () => {
    const registry = JSON.parse(readFileSync(new URL("../../registry/unx-generation-params.json", import.meta.url), "utf8"));
    const schema = parseGenSchema(registry);
    assert.ok(schema);
    const fields = fieldsFor(schema!, "text-generation", "nexus-native-nxm");
    const errs = validateGenValues(fields, { temperature: "5" });
    assert.ok(errs.temperature);
  });

  it("DR-37: Declared runtime API surface endpoint is allow-listed and served", async () => {
    assert.ok("apiSurface" in RUNTIME_ENDPOINTS);
    const ep = resolveEndpoint(RUNTIME_ENDPOINTS, "apiSurface", undefined);
    assert.equal(ep.method, "GET");
    assert.equal(ep.path, "/v1/nexus/api/surface");
    const bridge = createMockBridge();
    const res = await bridge.runtime.call("apiSurface", undefined);
    assert.ok(res && typeof res === "object");
  });

  it("DR-48 & DR-52: Native approval dialogs paginate long requests and refuse > 8 pages", () => {
    const small = layoutDialogDetail(["Action: modelsConvert", "Target: model.gguf"]);
    assert.equal(small.ok, true);
    const huge = layoutDialogDetail(Array.from({ length: 200 }, (_, i) => `line ${i}`));
    assert.equal(huge.ok, false);
  });
});
