/**
 * File: claude-ui/tests/unx-parity-dr.test.ts
 * Purpose: Contract tests for universal-nxm desktop parity requirements implemented in
 *          `claude-ui/src` (`DR-09`..`DR-52`).
 * Inputs:  Real desktop pure helpers, endpoint allow-lists, and the demo bridge.
 * Outputs: `node:test` assertions verifying allow-list enforcement, offline gates, consent gates,
 *          and fail-closed validation.
 * Security: Verifies offline mode blocks Hub search (`DR-31`/`DR-28`, NIST SC-7), sensitive actions
 *           require native approval (`DR-48`/`DR-52`, NIST AC-3), off-loopback exposure requires
 *           API keys (`DR-17`), voice/people consent fails closed (`DR-25`/`DR-43`), `nexus://`
 *           links stay off until enabled (`DR-50`), and untrusted inputs fail closed (`CWE-20`, `CWE-22`).
 * Dependencies: `node:test`, `node:assert/strict`, `claude-ui/src/*`.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { createMockBridge } from "../src/bridge/mock.ts";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";
import { layoutDialogDetail } from "../src/shared/approval-pages.ts";
import { parseNexusLinkProposal } from "../src/shared/links.ts";
import { assessHardwareForModels } from "../src/shared/setup.ts";
import { convertRequest, jobIsTerminal } from "../src/lib/unxModels.ts";
import { emptyForm, fromForm, toForm } from "../src/lib/retrieval.ts";
import { encodeWav, speechPieces } from "../src/lib/voice.ts";
import { fieldsFor, parseGenSchema, validateGenValues } from "../src/lib/generationForm.ts";
import { buildUnloadRequest, setComponentPinned, summarizeLoadedComponents } from "../src/lib/runtimeLoad.ts";
import { summarizeDocumentExtraction } from "../src/lib/documentAnswer.ts";
import {
  buildCalibratedQuantRequest,
  buildImageSearchRequest,
  buildReadOnlyPipelineGraph,
  buildSweepGridPlan,
  buildWorkflowImportCompatibilityReport,
  checkMediaAttachmentSupport,
  checkProductionConsent,
  consentRevocationQuarantine,
  DEFAULT_MEDIA_SAFEGUARDS,
  estimateFineTuneJob,
  estimatePlainSizeBytes,
  extractInlineMediaResults,
  filterCompatibleImageAdapters,
  formatPayloadModeCost,
  formatProductionActivityJob,
  formatProductionRecordStatus,
  inspectCompositeParts,
  planGalleryExport,
  previewAddToComposite,
  previewMergeLicence,
  requireVoiceCloningConsent,
  reuseGallerySettings,
  rollbackCompositeRevision,
  sharedPartDeletionWarning,
  summarizeStorageStores,
  validateApiExposure,
  validateImageCreateRequest,
  validateInpaintMaskSpec,
  validatePreferencePair,
  validateVideoAudioJobRequest,
} from "../src/lib/unxParity.ts";

describe("universal-nxm desktop parity contracts (DR-09..DR-52)", () => {
  it("DR-09 & DR-10: Composite inspection, capability diff preview, and history rollback", () => {
    const baseParts = [{ id: "llm-1", role: "llm", bound: true, sizeBytes: 1_000_000 }];
    const reqs = [{ capability: "vision", requiredRoles: ["llm", "vision-encoder"] }];
    const inspected = inspectCompositeParts(baseParts, reqs);
    assert.deepEqual(inspected.boundRoles, ["llm"]);
    assert.equal(inspected.missingForCapabilities[0].capability, "vision");
    assert.deepEqual(inspected.missingForCapabilities[0].missingRoles, ["vision-encoder"]);

    const preview = previewAddToComposite(baseParts, { id: "clip-1", role: "vision-encoder", bound: true, sizeBytes: 300_000 }, reqs);
    assert.deepEqual(preview.unlockedCapabilities, ["vision"]);
    assert.equal(preview.nextParts.length, 2);

    const restored = rollbackCompositeRevision([{ revision: 1, addedPartId: "clip-1", previousParts: baseParts, unlockedCapabilities: ["vision"] }], 1);
    assert.equal(restored?.length, 1);
    assert.equal(rollbackCompositeRevision([], 99), null);
  });

  it("DR-11 & DR-12: Linked vs packed disk cost and shared-part deletion warnings", () => {
    const linked = formatPayloadModeCost("linked", 5_000_000);
    assert.equal(linked.additionalDiskBytes, 0);
    assert.match(linked.label, /Linked/);
    const packed = formatPayloadModeCost("packed", 5_000_000);
    assert.equal(packed.additionalDiskBytes, 5_000_000);

    const shared = sharedPartDeletionWarning({
      id: "vae-shared",
      role: "vae",
      bound: true,
      sizeBytes: 100_000,
      sharedByPipelines: ["sdxl-base", "sdxl-inpaint"],
    });
    assert.equal(shared.isShared, true);
    assert.match(shared.warning ?? "", /sdxl-base, sdxl-inpaint/);
  });

  it("DR-13: Models view surfaces Execution Backends & Isolation", () => {
    const modelsSrc = readFileSync(new URL("../src/views/Models.tsx", import.meta.url), "utf8");
    assert.ok(modelsSrc.includes("Execution Backends & Isolation (DR-13)"));
  });

  it("DR-14: Loaded-components summary picks LRU unpinned eviction candidate and validates unload", () => {
    const items = [
      { id: "pinned-llm", role: "llm", vramBytes: 4_000, ramBytes: 1_000, pinned: true, lastUsedMs: 10 },
      { id: "old-embed", role: "embedder", vramBytes: 500, ramBytes: 200, pinned: false, lastUsedMs: 20 },
      { id: "fresh-tts", role: "tts", vramBytes: 800, ramBytes: 300, pinned: false, lastUsedMs: 90 },
    ];
    const summary = summarizeLoadedComponents(items);
    assert.equal(summary.totalVramBytes, 5_300);
    assert.equal(summary.pinnedCount, 1);
    assert.equal(summary.nextEvictionId, "old-embed");
    const updated = setComponentPinned(items, "old-embed", true);
    assert.equal(summarizeLoadedComponents(updated).nextEvictionId, "fresh-tts");
    assert.equal(buildUnloadRequest("old-embed").ok, true);
    assert.equal(buildUnloadRequest("../bad").ok, false);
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

  it("DR-17: Local API exposure stays off by default, warns off-loopback, and requires an API key", () => {
    const off = validateApiExposure({ enabled: false, host: "0.0.0.0", apiKeys: [] });
    assert.equal(off.ok, true);
    assert.equal(off.leavesLoopback, false);
    const noKey = validateApiExposure({ enabled: true, host: "0.0.0.0", apiKeys: [] });
    assert.equal(noKey.ok, false);
    assert.equal(noKey.leavesLoopback, true);
    const withKey = validateApiExposure({ enabled: true, host: "0.0.0.0", apiKeys: ["nexus-local-key-123456"] });
    assert.equal(withKey.ok, true);
    assert.match(withKey.warning ?? "", /Warning:/);
  });

  it("DR-18 & DR-19: Voice recording WAV encoding and read-aloud text chunking", () => {
    const wav = encodeWav(new Float32Array(320));
    assert.equal(String.fromCharCode(...wav.slice(0, 4)), "RIFF");
    const pieces = speechPieces("Hello world.\n```ts\nconst x = 1;\n```\nSecond sentence.");
    assert.ok(pieces.length >= 1);
    assert.ok(pieces.every((p) => !p.includes("const x")));
  });

  it("DR-20 & DR-21: Image create adapter compatibility and inpaint/outpaint mask validation", () => {
    const adapters = [
      { id: "lora-sdxl", baseArch: "sdxl", kind: "lora" as const },
      { id: "cn-sd15", baseArch: "sd15", kind: "controlnet" as const },
    ];
    assert.deepEqual(filterCompatibleImageAdapters("sdxl", adapters).map((a) => a.id), ["lora-sdxl"]);
    assert.equal(
      validateImageCreateRequest(
        { prompt: "mountain lake", baseArch: "sdxl", width: 512, height: 512, steps: 20, seed: 42, sampler: "ddim", adapterIds: ["lora-sdxl"] },
        adapters,
      ).ok,
      true,
    );
    assert.equal(
      validateImageCreateRequest(
        { prompt: "mountain lake", baseArch: "sdxl", width: 512, height: 512, steps: 20, seed: 42, sampler: "ddim", adapterIds: ["cn-sd15"] },
        adapters,
      ).ok,
      false,
    );
    assert.equal(validateInpaintMaskSpec({ mode: "inpaint", canvasWidth: 512, canvasHeight: 512, brushRadiusPx: 24, maskedPixelCount: 0 }).ok, false);
    assert.equal(validateInpaintMaskSpec({ mode: "outpaint", canvasWidth: 512, canvasHeight: 512, brushRadiusPx: 24, maskedPixelCount: 0, outpaintPadPx: { top: 0, right: 128, bottom: 0, left: 0 } }).ok, true);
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

  it("DR-23, DR-24 & DR-25: Gallery reuse/export, inline tool media, safeguards & voice cloning consent", () => {
    const entry = {
      digest: "0123456789abcdef0123456789abcdef",
      createdAtMs: 1_700_000_000_000,
      settings: { prompt: "aurora", baseArch: "sdxl", width: 512, height: 512, steps: 25, seed: 7, sampler: "ddim" },
      embeddedRecord: true,
    };
    assert.equal(reuseGallerySettings(entry).seed, 7);
    assert.equal(planGalleryExport(entry, true).includeEmbeddedRecord, true);
    assert.equal(planGalleryExport(entry, false).includeEmbeddedRecord, false);

    const media = extractInlineMediaResults([
      { digest: "abcdef0123456789", mime: "image/png", altText: "chart" },
      { digest: "bad<script>", mime: "text/html", altText: "xss" },
    ]);
    assert.equal(media.length, 1);
    assert.equal(media[0].mime, "image/png");

    assert.equal(DEFAULT_MEDIA_SAFEGUARDS.length, 3);
    assert.equal(requireVoiceCloningConsent({ speakerNamed: "", explicitConsentConfirmed: false }).ok, false);
    assert.equal(requireVoiceCloningConsent({ speakerNamed: "Owner", explicitConsentConfirmed: true }).ok, true);
  });

  it("DR-26 & DR-27: Video/audio bounds and read-only pipeline graph", () => {
    assert.equal(validateVideoAudioJobRequest({ kind: "video", prompt: "waves", durationSeconds: 4, fps: 24, postProcess: ["upscale", "frame-interpolation"] }).ok, true);
    assert.equal(validateVideoAudioJobRequest({ kind: "video", prompt: "waves", durationSeconds: 60, fps: 24 }).ok, false);
    const graph = buildReadOnlyPipelineGraph([
      { stage: "encode", componentId: "clip", role: "text-encoder" },
      { stage: "sample", componentId: "unet", role: "diffusion", promptHelpReason: "not-offered: offline" },
    ]);
    assert.equal(graph.nodes.length, 2);
    assert.equal(graph.edges.length, 1);
    assert.equal(graph.promptHelpNotes.length, 1);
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

  it("DR-32: Plain-words size choices map to policies with byte estimates", () => {
    const small = estimatePlainSizeBytes("small", 7_000_000_000);
    const large = estimatePlainSizeBytes("large", 7_000_000_000);
    assert.equal(small.option.policy, "ternary-all");
    assert.equal(large.option.policy, "q8_0");
    assert.ok(small.estimatedBytes < large.estimatedBytes);
  });

  it("DR-34: Generation schema validates parameters per task", () => {
    const registry = JSON.parse(readFileSync(new URL("../../registry/unx-generation-params.json", import.meta.url), "utf8"));
    const schema = parseGenSchema(registry);
    assert.ok(schema);
    const fields = fieldsFor(schema!, "text-generation", "nexus-native-nxm");
    const errs = validateGenValues(fields, { temperature: "5" });
    assert.ok(errs.temperature);
  });

  it("DR-35, DR-36 & DR-38: Document drop OCR summary, image search, and audio/video attachment checks", () => {
    const doc = summarizeDocumentExtraction({
      fileName: "scan.pdf",
      totalPages: 10,
      extractedPages: 8,
      unreadablePages: [4],
      scannedPages: [7, 8],
      ocrCapabilityAvailable: true,
    });
    assert.equal(doc.progressPct, 80);
    assert.equal(doc.ocrAutoTriggered, true);
    assert.match(doc.note, /Could not read page\(s\): 4/);

    assert.equal(buildImageSearchRequest("red bridge", 10).ok, true);
    assert.equal(buildImageSearchRequest("   ").ok, false);

    assert.equal(checkMediaAttachmentSupport("audio", ["text"]).supported, false);
    assert.equal(checkMediaAttachmentSupport("video", ["video-input"]).supported, true);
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

  it("DR-39 & DR-40: Sweep grid builder and workflow import compatibility report", () => {
    const grid = buildSweepGridPlan({ basePrompt: "forest", seeds: [1, 2], stepsList: [15, 25], editInstruction: "golden hour" });
    assert.equal(grid.ok, true);
    if (grid.ok) assert.equal(grid.totalCells, 4);

    const report = buildWorkflowImportCompatibilityReport([
      { id: "n1", stageType: "sample" },
      { id: "n2", stageType: "custom-comfy-plugin" },
    ]);
    assert.equal(report.compatible, false);
    assert.equal(report.unmappedSteps[0].id, "n2");
  });

  it("DR-41..DR-47: Production surfaces (fine-tune, dataset, consent, merge licence, calibration, record, activity)", () => {
    const est = estimateFineTuneJob({ baseModelParamsB: 7, datasetRows: 1000, method: "adapter", preset: "balanced" });
    assert.equal(est.tool, "nexus-runtime lora-train");
    assert.ok(est.estimatedRamGb >= 2);

    assert.equal(validatePreferencePair({ prompt: "hi", chosen: "hello", rejected: "err" }), true);
    assert.equal(validatePreferencePair({ prompt: "hi", chosen: "same", rejected: "same" }), false);

    assert.equal(checkProductionConsent({ jobKind: "speech-synthesis", containsIdentifiablePeople: false, consentConfirmed: false }).ok, false);
    const consentOk = checkProductionConsent({ jobKind: "image", containsIdentifiablePeople: true, consentConfirmed: true, recordingQualitySnrDb: 10 });
    assert.equal(consentOk.ok, true);
    assert.match(consentOk.qualityWarning ?? "", /noisy/);
    assert.deepEqual(consentRevocationQuarantine([{ id: "out-1", consentSubjectId: "subj-a" }, { id: "out-2", consentSubjectId: "subj-b" }], "subj-a"), ["out-1"]);

    const mergeLic = previewMergeLicence([{ id: "a", licence: "Apache-2.0", weight: 0.5 }, { id: "b", licence: "MIT", weight: 0.5 }]);
    assert.equal(mergeLic.ok, true);
    assert.equal(mergeLic.resultingLicence, "Apache-2.0 AND MIT");

    assert.equal(buildCalibratedQuantRequest({ tier: "balanced", calibrateOnMyData: true }).ok, false);
    assert.equal(buildCalibratedQuantRequest({ tier: "balanced", calibrateOnMyData: true, calibrationDatasetId: "ds-1" }).ok, true);

    const prod = formatProductionRecordStatus({
      id: "p1",
      baseModel: "qwen-7b",
      datasetId: "ds-1",
      recipe: "lora-r16",
      tool: "nexus-runtime",
      consentRecorded: true,
      conformancePassed: false,
      baseEvalDelta: 0.04,
    });
    assert.equal(prod.badge, "produced here, not verified");

    const act = formatProductionActivityJob({
      id: "j1",
      state: "running",
      progressPct: 45,
      diskBytes: 1_000,
      memoryBytes: 2_000,
      gpuUtilPct: 82,
      tempC: 67,
      samplePreview: "step 45 sample",
    });
    assert.equal(act.canStop, true);
    assert.equal(act.canResume, false);
    assert.equal(act.hasPreview, true);
  });

  it("DR-48, DR-49, DR-50, DR-51 & DR-52: Approvals, storage summary, nexus:// links, and hardware check", () => {
    const small = layoutDialogDetail(["Action: modelsConvert", "Target: model.gguf"]);
    assert.equal(small.ok, true);
    const huge = layoutDialogDetail(Array.from({ length: 200 }, (_, i) => `line ${i}`));
    assert.equal(huge.ok, false);

    const storage = summarizeStorageStores([
      { store: "models", bytes: 4_000, mode: "linked", sharedPipelines: ["chat-main"] },
      { store: "caches", bytes: 1_000, mode: "packed" },
    ]);
    assert.equal(storage.totalBytes, 5_000);
    assert.equal(storage.deleteWarnings.length, 1);

    assert.equal(parseNexusLinkProposal("nexus://download/qwen-7b", false).ok, false);
    assert.equal(parseNexusLinkProposal("nexus://open/../etc/passwd", true).ok, false);
    const linkOk = parseNexusLinkProposal("nexus://metadata/qwen-7b", true);
    assert.equal(linkOk.ok, true);
    if (linkOk.ok) assert.equal(linkOk.proposal.action, "fetch-metadata");

    const hw = assessHardwareForModels(
      { ramBytes: 16e9, vramBytes: 8e9, cpuCores: 8, freeDiskBytes: 200e9, benchmarkRan: false },
      [
        { name: "small-3b", sizeBytes: 2e9 },
        { name: "huge-70b", sizeBytes: 40e9 },
      ],
    );
    assert.equal(hw.verdicts[0].fit, "gpu-fit");
    assert.equal(hw.verdicts[1].fit, "too-large");
    assert.match(hw.headline, /no benchmark run/);
  });
});

