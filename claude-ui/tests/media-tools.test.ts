/**
 * File: claude-ui/tests/media-tools.test.ts
 * Purpose: Studio's media tools logic (DSV-50..57): the tool list is shape-checked, one tool becomes a flow the runtime
 *          accepts in form, settings are parsed or refused by name, job answers are read defensively, and the bridge
 *          passes only documented keys and one shape of job id (CWE-22, CWE-915).
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildRun, filePorts, readJob, readJobId, readSettings, readTools, toBase64 } from "../src/lib/mediaTools.ts";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints.ts";

const answer = {
  tools: [
    {
      id: "speech.edit",
      label: "Edit by text",
      ready: true,
      in: [{ name: "sound", kind: "sound" }, { name: "words", kind: "words" }],
      out: [{ name: "sound", kind: "sound" }, { name: "words", kind: "words" }, { name: "cuts", kind: "cut-list" }],
      settings: [{ name: "remove_words", type: "numbers", usual: [] }, { name: "keep_words", type: "runs", usual: null }, { name: "lines", type: "lines" }],
    },
    { id: "speech.captions", label: "Captions", ready: true, in: [{ name: "words", kind: "words" }], out: [{ name: "text", kind: "text" }], settings: [] },
    { id: "speech.cutlist", label: "Cut list", in: [], out: [], settings: [] },
    { id: "../x", label: "no" },
  ],
};
const [edit, captions] = readTools(answer);

describe("media tools", () => {
  it("keeps only usable tools and settings", () => {
    assert.deepEqual(readTools("garbage"), []);
    assert.deepEqual(readTools(answer).map((t) => t.id), ["speech.edit", "speech.captions"]);
    assert.deepEqual(edit.settings.map((s) => s.name), ["remove_words", "keep_words"]);
  });

  it("writes the words down first and asks only for a sound", () => {
    assert.deepEqual(filePorts(captions), [{ name: "sound", kind: "sound", optional: false }]);
    const run = buildRun(captions, { sound: "AA==" }, {}) as { flow: { steps: { tool: string; in: unknown }[]; outputs: string[]; inputs: unknown }; inputs: unknown; keep: boolean };
    assert.deepEqual(run.flow.steps.map((s) => s.tool), ["speech.words", "speech.captions"]);
    assert.deepEqual(run.flow.steps[1].in, { words: "words" });
    assert.deepEqual(run.flow.inputs, { sound: "sound" });
    assert.deepEqual(run.inputs, { sound: { inline: "AA==" } });
    assert.deepEqual(run.flow.outputs, ["it"]);
  });

  it("gives the cut list with an edit by text", () => {
    const run = buildRun(edit, { sound: "AA==" }, {}) as { flow: { outputs: string[]; steps: { id: string }[] } };
    assert.deepEqual(run.flow.steps.map((s) => s.id), ["words", "it", "edl"]);
    assert.deepEqual(run.flow.outputs, ["it.sound", "it.words", "edl"]);
  });

  it("parses settings or names the wrong one", () => {
    assert.deepEqual(readSettings(edit, { remove_words: "0, 4 7", keep_words: "0-12; 20 31;" }), { remove_words: [0, 4, 7], keep_words: [[0, 12], [20, 31]] });
    assert.deepEqual(readSettings(edit, {}), {});
    assert.match(String(readSettings(edit, { remove_words: "four" })), /remove_words/);
    assert.match(String(readSettings(edit, { keep_words: "1-2-3" })), /keep_words/);
  });

  it("reads a job defensively", () => {
    assert.notEqual(readJobId({ job: "flow_" + "a".repeat(32) }), null);
    assert.equal(readJobId({ job: "flow_../x" }), null);
    assert.equal(readJob({ state: "melted" }), null);
    const job = readJob({ state: "done", results: [{ name: "w", value: { words: [{ text: "Hi." }] } }, { name: "s", output: { file_name: "a.wav" }, ai_generated: true }] });
    assert.deepEqual(job?.results, [{ name: "w", text: "0 Hi.", file: "", ai: false }, { name: "s", text: "", file: "a.wav", ai: true }]);
    assert.equal(toBase64(new Uint8Array([0, 1, 2])), "AAEC");
  });

  it("passes only documented keys and one shape of job id", () => {
    assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "mediaFlowRun", { flow: {}, inputs: {}, keep: true, extra: 1 }).body, { flow: {}, inputs: {}, keep: true });
    assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "mediaFlowJob", { job: "flow_/../x" }));
  });
});
