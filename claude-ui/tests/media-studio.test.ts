/**
 * File: claude-ui/tests/media-studio.test.ts
 * Purpose: Tests of Studio's recipe gallery logic (LTX-D1) and memory plan (LTX-E7): lib/mediaStudio.ts and its five
 *          runtime actions. The answers used here have the runtime's shape (crates/nexus-runtime/tests/ltx_media_studio.rs
 *          checks that side).
 * Security: hostile links, turn ids, files and recipe lists are refused (CWE-20, CWE-74, CWE-79, CWE-352), extra keys
 *           never reach the runtime (CWE-915), and the browser preview invents no result (NIST SA-11).
 * Dependencies: node:test, tsx.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  aboutSeconds,
  engineLoaded,
  newTurn,
  planBody,
  planWords,
  readFile,
  readJob,
  readPlan,
  readRecipes,
  recipeProblem,
  recipeSides,
  searchRecipes,
  studioLinkRecipe,
  turnBody,
  type RecipeForm,
} from "../src/lib/mediaStudio.ts";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints.ts";
import { createMockBridge } from "../src/bridge/mock.ts";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";

const entry = (id: string, engine: string, media: string, settings: object, more: object = {}, outer: object = {}) => ({
  recipe: { id, title: `Title ${id}`, about: `About ${id}`, engine, devices: ["cpu"], settings, licences: ["x"], ...more },
  media,
  own: false,
  ready: true,
  missing: [],
  licences: [{ id: "stabilityai-ai-community", accepted: true, notice: "Free below a revenue limit." }],
  ...outer,
});
const LIST = {
  schema: "nexus-media-recipes/1",
  recipes: [
    entry("quick-picture", "sd-turbo", "image", { width: 512, height: 512, steps: 2 }),
    entry("large-picture", "sana", "image", { width: 1024, height: 1024, steps: 2 }, {}, { ready: false, missing: [{ code: "engine-off", text: "Set NEXUS_SANA=1." }] }),
    entry("repaint-picture", "sd-turbo", "image", { width: 512, height: 512, steps: 4 }, { needs_picture: true }),
    entry("music-clip", "musicgen", "audio", { seconds: 10 }),
  ],
};
const [quick, large, repaint, music] = readRecipes(LIST);
const form = (f: Partial<RecipeForm> = {}): RecipeForm => ({ prompt: " a red apple ", avoid: "", seed: "", side: 512, picture: null, ...f });

test("the recipe list is read field by field, and what the window does not know is left out", () => {
  assert.equal(readRecipes(LIST).length, 4);
  assert.deepEqual([quick.side, quick.steps, quick.ready, quick.needsPicture], [512, 2, true, false]);
  assert.deepEqual(large.missing, ["Set NEXUS_SANA=1."]);
  assert.equal(quick.licences[0].notice, "Free below a revenue limit.");
  assert.equal(music.side, null);
  for (const bad of [null, 5, {}, { recipes: "x" }, { recipes: [null, 1, {}] }]) assert.deepEqual(readRecipes(bad), []);
  const odd = [entry("../x", "sd-turbo", "image", {}), entry("a", "sd-turbo", "html", {}), entry("b", "e", "image", {}, { title: "" })];
  assert.deepEqual(readRecipes({ recipes: odd }), []);
});

test("search finds every typed word in name, sentence, engine or licence", () => {
  const ids = (q: string) => searchRecipes(readRecipes(LIST), q).map((r) => r.id);
  assert.equal(ids("").length, 4);
  assert.deepEqual(ids("MUSIC"), ["music-clip"]);
  assert.deepEqual(ids("picture sana"), ["large-picture"]);
  assert.deepEqual(ids("picture nothing"), []);
});

test("a form is checked, and only what differs from the recipe is sent", () => {
  assert.equal(recipeProblem(quick, form()), null);
  for (const bad of [{ prompt: " " }, { prompt: "x".repeat(2001) }, { seed: "-1" }, { seed: "1e3" }]) assert.ok(recipeProblem(quick, form(bad)), JSON.stringify(bad));
  assert.ok(recipeProblem(repaint, form()));
  assert.equal(recipeProblem(repaint, form({ picture: "out_00000000000000aa" })), null);
  assert.deepEqual(turnBody("t", "k", quick, form({ avoid: "fog", seed: "7" })), { turn: "t", key: "k", recipe: "quick-picture", ask: { prompt: "a red apple", seed: 7 } });
  assert.deepEqual(turnBody("t", "k", quick, form({ side: 256 })).ask, { prompt: "a red apple", settings: { width: 256, height: 256 } });
  assert.deepEqual(turnBody("t", "k", repaint, form({ picture: "out_00000000000000aa" })).from, { output: "out_00000000000000aa" });
  assert.deepEqual([recipeSides(quick), recipeSides(large), recipeSides(repaint), recipeSides(music)], [[256, 384, 512, 768], [512, 768, 1024], [], []]);
  assert.match(newTurn(), /^studio-[0-9a-f]{16}$/);
  assert.notEqual(newTurn(), newTurn());
});

test("a plan becomes one sentence with its numbers", () => {
  const G = 1024 ** 3;
  const plan = (verdict: string, more: object = {}) => readPlan({ verdict, need_bytes: 7.8 * G, available_bytes: 11.2 * G, eta: { total_s: 26, low_s: 20, high_s: 40 }, change: null, ...more });
  const words = (verdict: string, more?: object) => {
    const p = plan(verdict, more);
    assert.ok(p);
    return planWords(p);
  };
  assert.equal(words("fits").line, "Fits: needs 7.8 GiB of memory, 11.2 GiB are free, about 26 seconds.");
  assert.deepEqual([words("fits").blocked, words("fits").ask], [false, false]);
  assert.deepEqual([words("over_budget").blocked, words("over_budget").ask], [false, true]);
  assert.deepEqual([words("wont_fit").blocked, words("wont_fit").ask], [true, false]);
  // LTX-E6: with something idle loaded and the runtime's own guard on, it may be tried. Only `true` counts.
  assert.equal(words("wont_fit", { may_make_room: true }).blocked, false);
  assert.match(words("wont_fit", { may_make_room: true }).line, /beside what is loaded.*refuses/);
  assert.equal(words("wont_fit", { may_make_room: "yes" }).blocked, true);
  assert.match(words("fits_with_change", { change: "banded decoder" }).line, /banded decoder/);
  assert.match(words("unmeasured", { need_bytes: null, eta: null }).line, /Not measured/);
  for (const bad of [null, {}, { verdict: "yes", available_bytes: 1 }, { verdict: "fits" }]) assert.equal(readPlan(bad), null);
  assert.equal(aboutSeconds(240), "about 4 minutes");
  assert.deepEqual(planBody("sana", 1024, 2, true), { job: { engine: "sana-sprint", width: 1024, height: 1024, steps: 2 }, resident: true, allow_preview: false });
  assert.deepEqual(planBody("sd-turbo", 512, 1, false, true)?.job, { engine: "sd-turbo", width: 512, height: 512, steps: 1, decode: "tiny" });
  assert.equal(planBody("sdxl", 1024, 25, false), null, "no question about an engine without measurements");
  const gen = { generators: [{ kind: "image-sd-turbo", loaded: true }, { kind: "image-sana-sprint", loaded: false }] };
  assert.deepEqual([engineLoaded(gen, "sd-turbo"), engineLoaded(gen, "sana"), engineLoaded(null, "sana"), engineLoaded(gen, "x")], [true, false, false, false]);
});

test("a queue answer gives a state and, once done, a file of a known kind only", () => {
  assert.deepEqual(readJob({ number: 2, state: "completed", output: "out_00000000000000aa", error: null }), { number: 2, state: "completed", output: "out_00000000000000aa", error: null });
  assert.equal(readJob({ number: 2, state: "completed", output: "../etc" })?.output, null);
  for (const bad of [null, {}, { number: 1.5, state: "queued" }, { number: 1, state: "gone" }]) assert.equal(readJob(bad), null);
  const file = (media_type: string, base64: string) => readFile({ result: { media_type, base64 } });
  assert.deepEqual(file("image/png", "iVBORw0KGgoAAAA="), { kind: "picture", src: "data:image/png;base64,iVBORw0KGgoAAAA=" });
  assert.equal(file("image/gif", "R0lGODlh")?.kind, "picture");
  assert.equal(file("audio/wav", "UklGRgAAAABXQVZF")?.kind, "sound");
  // SVG and HTML, a wrong start, characters outside the alphabet, a prototype name, no file yet.
  assert.equal(file("image/svg+xml", "PHN2Zz4="), null);
  assert.equal(file("text/html", "PGI+"), null);
  assert.equal(file("image/png", "PHN2Zz4="), null);
  assert.equal(file("image/png", 'iVBORw0KGgo" onerror="x'), null);
  assert.equal(file("constructor", "iVBORw0KGgo"), null);
  assert.equal(readFile({ result: null }), null);
  assert.equal(readFile({ result: { error: "result-too-large" } }), null);
});

test("a studio link names a recipe and nothing else", () => {
  assert.equal(studioLinkRecipe("studio", "nexus://studio/quick-picture"), "quick-picture");
  assert.equal(studioLinkRecipe("studio", "nexus://studio/quick-picture/"), "quick-picture");
  for (const bad of ["nexus://studio", "nexus://studio/", "nexus://studio/a?prompt=x", "nexus://studio/a#b", "nexus://studio/a/b", "nexus://studio/..", "nexus://studio/A", "https://studio/a", " nexus://studio/a", 5, null])
    assert.equal(studioLinkRecipe("studio", bad), null, String(bad));
  assert.equal(studioLinkRecipe("addMcp", "nexus://studio/quick-picture"), null);
});

test("the runtime actions pass documented keys only, and the preview invents nothing", async () => {
  const call = (a: string, b?: unknown) => resolveEndpoint(RUNTIME_ENDPOINTS, a, b);
  assert.deepEqual(call("mediaTurnQueue", { turn: "t", key: "k", recipe: "r", ask: { prompt: "a", consent_id: "c" }, details: {}, path: "/x" }), {
    method: "POST",
    path: "/v1/nexus/jobs/media-turn",
    body: { turn: "t", key: "k", recipe: "r", ask: { prompt: "a" } },
  });
  assert.deepEqual(call("mediaPlan", { job: { engine: "sd-turbo", width: 512, height: 512, steps: 1, x: 1 }, mode: "brave", confirmed: true, resident: true }).body, {
    job: { engine: "sd-turbo", width: 512, height: 512, steps: 1 },
    resident: true,
  });
  assert.equal(call("mediaTurnGet", { turn: "studio-1", number: 3 }).path, "/v1/nexus/jobs/media-turn?turn=studio-1&number=3");
  assert.equal(call("mediaTurnGet", { turn: "studio-1" }).path, "/v1/nexus/jobs/media-turn?turn=studio-1");
  for (const bad of [{}, { turn: "a&number=2" }, { turn: "" }, { turn: "x", number: 0 }, { turn: "x", number: "1" }, { turn: "x", number: 1.5 }]) assert.throws(() => call("mediaTurnGet", bad), JSON.stringify(bad));
  // Making something is the person's click on a button, like the other Studio cards, so none of these asks natively.
  for (const a of ["mediaRecipes", "mediaTurnQueue", "mediaTurnGet", "mediaPlan", "generatorsGet"]) assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes(a), a);
  const r = await createMockBridge().runtime.call("mediaRecipes");
  assert.equal(r.ok, false);
});
