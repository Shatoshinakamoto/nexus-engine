/**
 * File: claude-ui/tests/studio-models.test.ts
 * Purpose: Studio's own model list (roadmap UIX-25): matching downloads to models, the demo shell's licence rule, and that
 *          no screen names a script any more.
 * Inputs: made-up jobs, the demo bridge, the app's own source. Outputs: node:test results.
 * Security: a licence with terms is refused without the tick, in the demo as in the shell (hub_bridge.rs has its own test).
 */

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";
import { createMockHub } from "../src/bridge/mockHub.ts";
import type { HubJob, StudioModel } from "../src/bridge/hub-types.ts";
import { studioJobs, studioState, taskErrorText } from "../src/lib/studioModels.ts";

const voice = { id: "vits-ljs", title: "Fast voice", repos: ["org/voice", "org/words"], installed: false } as StudioModel;
const job = (over: Partial<HubJob>): HubJob => ({ id: "1", repo: "org/voice", revision: "main", label: "Fast voice", state: "running", doneBytes: 0, totalBytes: 1, files: [], error: null, mismatch: false, resumes: 0, restarts: 0, ...over });

test("a model is there, on its way or missing", () => {
  assert.equal(studioState(voice, []), "missing");
  assert.equal(studioState(voice, [job({}), job({ id: "2", repo: "org/words", state: "queued" })]), "busy");
  assert.equal(studioJobs(voice, [job({}), job({ id: "2", repo: "org/words", state: "queued" })]).length, 2);
  // A failed download stays in sight, so it can be tried again.
  assert.equal(studioState(voice, [job({ state: "failed" })]), "busy");
  assert.equal(studioState(voice, [job({ state: "cancelled" })]), "missing");
  // The same repository from Models › Discover is another download.
  assert.equal(studioState(voice, [job({ label: "Q4_K_M" })]), "missing");
  assert.equal(studioState({ ...voice, installed: true }, [job({})]), "there");
});

test("a licence that asks something needs the tick", async () => {
  const { hub } = createMockHub(() => undefined);
  const shelf = await hub.shelf();
  assert.ok(shelf.ok && shelf.studio);
  const asks = shelf.studio.find((m) => m.terms)!;
  const free = shelf.studio.find((m) => !m.terms && !m.installed)!;
  assert.equal((await hub.download({ studio: asks.id, acceptLicence: false })).ok, false);
  assert.equal((await hub.download({ studio: asks.id, acceptLicence: true })).ok, true);
  assert.equal((await hub.download({ studio: free.id, acceptLicence: false })).ok, true);
});

test("the demo rows match the list that ships with the app", async () => {
  const list = JSON.parse(readFileSync(new URL("../../claude-rust/core/model-shelf/studio-models.json", import.meta.url), "utf8")) as { entries: { id: string; title: string; why: string; license: string; terms: string | null; folder: string }[] };
  const shelf = await createMockHub(() => undefined).hub.shelf();
  assert.ok(shelf.ok && shelf.studio);
  for (const m of shelf.studio) {
    const real = list.entries.find((e) => e.id === m.id);
    assert.ok(real, m.id);
    for (const k of ["title", "why", "license", "terms", "folder"] as const) assert.equal(m[k], real[k], `${m.id} ${k}`);
  }
});

test("no screen tells a person to run a script to get a model", () => {
  const src = new URL("../src/", import.meta.url);
  const named = (readdirSync(src, { recursive: true }) as string[]).filter((f) => /\.tsx?$/.test(f) && readFileSync(new URL(f, src), "utf8").includes("fetch_models"));
  assert.deepEqual(named.filter((f) => !f.endsWith("studioModels.ts")), []);
  assert.match(taskErrorText("backend-unavailable:install vits-ljs with scripts/real/fetch_models.py"), /Models for Studio/);
  assert.match(taskErrorText("backend-unavailable:install a Piper voice and set NEXUS_PIPER_BIN"), /Piper/);
  assert.equal(taskErrorText("prompt-length-invalid"), "prompt-length-invalid");
});
