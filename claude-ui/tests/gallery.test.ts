/**
 * File: claude-ui/tests/gallery.test.ts
 * Purpose: UIX-13, 14, 15 and 18 without a screen: the picture form and its request, gallery answers, remembered
 *          settings, the list of background work, and the words of scheduled tasks.
 * Security: hostile answers and stored values: markup instead of a picture, path-like ids, wrong types, inherited names,
 *           oversize lists (CWE-20, CWE-22, CWE-79, CWE-400, CWE-1321).
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";
import { workRows, workTitle } from "../src/lib/background.ts";
import { MAX_MADE, MAX_MARK_BYTES, fileOrigin, markFileProblem, NEW_PICTURE, forgetMade, isOutputId, madeWith, needsDetailed, originText, pictureBody, pictureProblem, readGallery, readItem, readOptions, rememberMade, type PictureForm } from "../src/lib/gallery.ts";
import { dueWords, everySeconds, everyWords, runWords, scheduleProblem } from "../src/lib/schedules.ts";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";

const ID = "out_0123456789abcdef";
const all = readOptions({ models: { turbo: true, preview: true, multistep: true, instruct: true, safety_check: true }, samplers: ["DDIM"], adapters: [{ name: "ink", bytes: 5 }] });
const form = (p: Partial<PictureForm>): PictureForm => ({ ...NEW_PICTURE, prompt: "a", ...p });

test("a picture request holds only what the chosen task can use", () => {
  assert.deepEqual(pictureBody(form({}), all, 7), { prompt: "a", width: 512, height: 512, decode: "preview", seed: 7 });
  // Left-overs of another task stay out.
  const mixed = { from: ID, strength: "0.3", avoid: "text", guidance: "7", keep: "2", sampler: "DDIM", adapters: [{ name: "ink", weight: "0.8" }] };
  assert.deepEqual(pictureBody(form({ ...mixed, task: "change", steps: "4" }), all), { prompt: "a", width: 512, height: 512, decode: "preview", steps: 4, task: "change", init_output_id: ID, strength: 0.3 });
  assert.deepEqual(pictureBody(form({ ...mixed, task: "instruct" }), all), { prompt: "a", width: 512, height: 512, decode: "full", task: "instruct", init_output_id: ID, negative_prompt: "text", guidance: 7, picture_guidance: 2 });
  assert.deepEqual(pictureBody(form({ ...mixed }), all), { prompt: "a", width: 512, height: 512, decode: "full", sampler: "DDIM", adapters: [{ name: "ink", weight: 0.8 }], negative_prompt: "text", guidance: 7 });
  const call = resolveEndpoint(RUNTIME_ENDPOINTS, "imageStart", { ...pictureBody(form({}), all), consent_id: "c", init_image_base64: "x" });
  assert.equal(call.path, "/v1/nexus/tasks/image");
  assert.deepEqual(Object.keys(call.body as object).sort(), ["consent_id", "decode", "height", "init_image_base64", "prompt", "width"], "a photo passes together with its consent");
});

test("the picture form says what is wrong, and what is not installed", () => {
  assert.equal(pictureProblem(form({}), all), null);
  for (const bad of [{ prompt: "" }, { prompt: "x".repeat(2001) }, { steps: "0" }, { steps: "101" }, { steps: "1.5" }, { seed: "-1" }, { guidance: "99" }, { adapters: [{ name: "ink", weight: "9" }] }, { task: "change" as const }, { task: "change" as const, from: ID, steps: "9" }, { task: "change" as const, from: ID, strength: "0" }, { task: "instruct" as const, from: ID, keep: "9" }, { task: "change" as const, from: "../x" }]) assert.ok(pictureProblem(form(bad), all), JSON.stringify(bad));
  const fast = readOptions({ models: { turbo: true } });
  assert.equal(pictureProblem(form({ steps: "8" }), fast), null);
  for (const need of [{ steps: "9" }, { avoid: "text" }, { guidance: "7" }]) {
    assert.ok(needsDetailed(form(need), 8));
    assert.match(pictureProblem(form(need), fast) ?? "", /not installed/);
  }
  assert.match(pictureProblem(form({ task: "instruct", from: ID }), fast) ?? "", /not installed/);
});

test("gallery answers: hostile entries are dropped and only real pictures are drawn", () => {
  const g = readGallery({ outputs: [{ id: ID, media: "image", signed: "yes" }, { id: "../../etc" }, null, 5], total: 9, quarantined: 2 });
  assert.deepEqual([g.outputs.map((o) => o.id), g.outputs[0].signed, g.total, g.locked], [[ID], false, 9, 2]);
  assert.deepEqual(readGallery(null), { outputs: [], total: 0, locked: 0 });
  assert.equal(readGallery({ outputs: Array.from({ length: 999 }, () => ({ id: ID })) }).outputs.length, 200);
  assert.equal(readItem({ mime: "image/png", base64: "PHN2Zz4=" }), null, "markup is not a picture");
  assert.equal(readItem({ mime: "image/svg+xml", base64: "iVBORw0KGgo=" }), null);
  assert.equal(readItem({ mime: "image/png", base64: 'iVBORw0KGgo"onerror=' }), null);
  assert.deepEqual(readItem({ mime: "image/png", base64: "iVBORw0KGgo=" }), { kind: "picture", src: "data:image/png;base64,iVBORw0KGgo=" });
  assert.deepEqual(readItem({ mime: "text/plain", base64: btoa("<b>hi</b>") }), { kind: "text", text: "<b>hi</b>" });
  for (const id of ["out_0123456789ABCDEF", "out_1", "", null, "__proto__"]) assert.equal(isOutputId(id), false);
  assert.equal(originText({ signature: "valid", content_matches_mark: true, made_by_this_installation: true }).tone, "ok");
  for (const bad of [{ signature: "invalid:x" }, {}, null, { signature: "file-changed-after-storage" }]) assert.equal(originText(bad).tone, "danger");
});

test("gallery routes take one well-formed id, and deleting asks first", () => {
  assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS, "galleryItem", { id: ID }).path, `/v1/nexus/gallery/${ID}`);
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "galleryRemove", { id: ID, path: "/etc" }).body, { id: ID });
  for (const a of ["galleryItem", "galleryVerify", "galleryRemove"] as const) for (const id of ["out_../../x", "", 4]) assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, a, { id }));
  assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "jobResume", { job_id: "job_x/../scan" }));
  assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes("galleryRemove"));
});

test("settings are remembered per output, capped, checked when read, and can be forgotten", () => {
  const m = new Map<string, string>();
  const store = { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k) };
  rememberMade(ID, { prompt: "a", picture: form({ seed: "7" }) }, store);
  assert.deepEqual(madeWith(ID, store), { prompt: "a", picture: form({ seed: "7" }) });
  rememberMade("../x", { prompt: "b" }, store);
  for (let i = 0; i < MAX_MADE + 5; i++) rememberMade(`out_${i.toString(16).padStart(16, "0")}`, { prompt: String(i) }, store);
  const [slot] = m.keys();
  assert.equal(JSON.parse(m.get(slot) ?? "[]").length, MAX_MADE);
  assert.equal(madeWith(ID, store), null, "the oldest goes first");
  m.set(slot, JSON.stringify([[ID, { prompt: 5, picture: { task: "create", side: 9999, from: "../x", adapters: "x", steps: {} } }], "junk", ["bad", {}]]));
  assert.deepEqual(madeWith(ID, store), { prompt: "", picture: { ...form({}), prompt: "", strength: "", keep: "", decode: "preview" } });
  m.set(slot, "{not json");
  assert.equal(madeWith(ID, store), null);
  forgetMade(undefined, store);
  assert.equal(m.size, 0);
  // A full or blocked store never breaks the screen.
  rememberMade(ID, { prompt: "a" }, { ...store, setItem: () => { throw new Error("full"); } });
});

test("background work: one list, what runs first, and only offers what can be done", () => {
  const j = (n: number, state: string, more = {}) => ({ id: `job_${String(n).padStart(24, "0")}`, kind: "convert", state, updated_at: `2026-12-26T10:0${n}:00Z`, ...more });
  const rows = workRows({ jobs: [j(1, "completed", { output_id: ID }), j(2, "failed"), j(3, "queued"), j(4, "constructor"), { id: "job_../x", state: "running" }] }, { tasks: [{ id: `task_${"a".repeat(24)}`, kind: "image", state: "running", elapsed_ms: 5 }] });
  assert.deepEqual(rows.map((r) => [r.title, r.state, r.canStop, r.canRetry]), [
    ["Picture", "running", true, false],
    ["Convert a model", "waiting", true, false],
    ["Convert a model", "waiting", true, false],
    ["Convert a model", "failed", false, true],
    ["Convert a model", "done", false, false],
  ]);
  assert.equal(rows[4].outputId, ID);
  assert.deepEqual(workRows(null, "x"), []);
  assert.equal(workTitle("slice-run"), "Slice run");
  assert.equal(workTitle("__proto__"), "Proto");
});

test("scheduled tasks: intervals, due times and how a run ended in words", () => {
  for (const [t, s] of [["30m", 1800], ["6h", 21600], ["7d", 604800], ["1m", null], ["31d", null], ["6", null], ["", null]] as const) assert.equal(everySeconds(t), s, t);
  assert.deepEqual([everyWords(86400), everyWords(5400), dueWords(100, 100), dueWords(400, 100), dueWords(90100, 100)], ["every day", "every 90 minutes", "due now", "in 5 min", "in 1 day"]);
  const ok = { task: "x", folder: "/p", every: "1d", mode: "plan" as const };
  assert.equal(scheduleProblem(ok), null);
  for (const bad of [{ task: " " }, { folder: "" }, { every: "soon" }, { maxSteps: 61 }]) assert.ok(scheduleProblem({ ...ok, ...bad }));
  const run = { at: 1, session: null, finished: true, steps: 2, unanswered: [], error: null };
  assert.deepEqual([runWords(run).tone, runWords({ ...run, unanswered: ["Run ls?"] }).text, runWords({ ...run, finished: false }).tone, runWords({ ...run, error: "no model" })], ["ok", "Done, but 1 question was answered no.", "warn", { tone: "danger", text: "no model" }]);
});

test("UIX-38: the mark of a file from outside is read honestly", () => {
  const head = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0));
  for (const good of ["\x89PNG\r\n", "GIF89a", "RIFF...."]) assert.equal(markFileProblem(head(good), 100), null, good);
  // The kind comes from the bytes: a JPEG would otherwise look like a file without a mark.
  assert.match(markFileProblem(head("\xff\xd8\xff\xe0"), 100) ?? "", /JPEG/);
  assert.match(markFileProblem(head("\x89PNG"), MAX_MARK_BYTES + 1) ?? "", /4 MB/);
  assert.match(markFileProblem(head(""), 0) ?? "", /empty/);
  assert.match(originText({ signature: "valid", content_matches_mark: false, made_by_this_installation: true }).text, /does not belong to this content/);
  assert.equal(originText({ signature: "valid", made_by_this_installation: true }).tone, "warn", "an older runtime does not compare");
  assert.match(fileOrigin({ signature: "no-mark" }).text, /does not say that a person made/);
  assert.deepEqual(fileOrigin({ signature: "valid", content_matches_mark: true, made_by_this_installation: true, media: "image", model: "sd-turbo", created_utc: 5 }).facts, "image · sd-turbo");
  assert.equal(fileOrigin({ signature: "valid", model: "x".repeat(999) }).facts?.length, 120);
  for (const bad of [null, {}, { signature: ["no-mark"] }]) assert.equal(fileOrigin(bad).tone, "danger");
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "verifyFile", { data: "AAAA", path: "/etc/passwd" }), { method: "POST", path: "/v1/nexus/production/verify-file", body: { data: "AAAA" } });
});
