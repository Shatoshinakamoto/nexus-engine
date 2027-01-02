/**
 * File: claude-ui/tests/media-assets.test.ts
 * Purpose: Tests of Studio's list of stored files (LTX-D2): lib/mediaAssets.ts and its two runtime actions. The records used
 *          here have the shape of the runtime's `OutputRecord` (crates/nexus-runtime/src/media_output_registry.rs).
 * Security: ids that could leave the route are refused (CWE-22), file names never reach the page (CWE-200), files that
 *           are not what they say give no URL (CWE-79), and the browser preview invents no file (NIST SA-11).
 * Dependencies: node:test, tsx.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { pictureFile, readAssetFile, readAssets, searchAssets } from "../src/lib/mediaAssets.ts";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints.ts";
import { createMockBridge } from "../src/bridge/mock.ts";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";

const ID = "out_0123456789abcdef";
const record = (more: object = {}) => ({
  id: ID,
  media: "image",
  file_name: "output.png",
  output_sha256: "ab".repeat(32),
  model: "sd-turbo",
  backend: "candle-sd-turbo",
  created_utc: "2026-12-26T16:49:25Z",
  consent_id: null,
  provenance: "marked",
  mark_embedded: true,
  quarantined_date: "",
  signed: true,
  ...more,
});
const PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

test("stored files are read newest first, without file names, and odd records are left out", () => {
  const got = readAssets({
    outputs: [
      record(),
      record({ id: "out_00000000000000aa", media: "audio", created_utc: "2026-12-26T18:00:00Z", signed: "yes" }),
      record({ id: "out_00000000000000bb", media: "video", output_sha256: "short" }),
      record({ id: "../../etc/passwd" }),
      record({ id: "out_0123456789ABCDEF" }),
      record({ id: "out_00000000000000cc", media: "weights" }),
      record({ id: "out_00000000000000dd", created_utc: "soon" }),
      null,
    ],
    quarantined: [record({ id: "out_00000000000000ee" })],
  });
  assert.deepEqual(got?.assets.map((a) => [a.id, a.kind]), [["out_00000000000000aa", "sound"], ["out_00000000000000bb", "clip"], [ID, "picture"]]);
  assert.equal(got?.setAside, 1);
  assert.equal(got?.assets[0].signed, false, "only a real true counts as signed");
  assert.equal(got?.assets[1].sha256, "");
  assert.ok(!JSON.stringify(got).includes("output.png"), "no file name reaches the page");
  assert.equal(readAssets({}), null);
  assert.equal(readAssets("<html>"), null);
  assert.deepEqual(readAssets({ outputs: [] }), { assets: [], setAside: 0 });
});

test("the search takes every word and the filter one kind", () => {
  const all = readAssets({ outputs: [record(), record({ id: "out_00000000000000aa", media: "speech", model: "vits-ljs", backend: "native-vits" })] })!.assets;
  assert.equal(searchAssets(all, "all", "").length, 2);
  assert.deepEqual(searchAssets(all, "sound", "").map((a) => a.model), ["vits-ljs"]);
  assert.deepEqual(searchAssets(all, "all", "TURBO picture").map((a) => a.id), [ID]);
  assert.equal(searchAssets(all, "picture", "vits").length, 0);
});

test("a stored file becomes a picture, a sound or plain text, and nothing else", () => {
  assert.deepEqual(readAssetFile({ media_type: "image/png", base64: PNG }), { kind: "picture", src: `data:image/png;base64,${PNG}` });
  assert.equal(readAssetFile({ media_type: "audio/wav", base64: "UklGRiQAAABXQVZF" })?.kind, "sound");
  const html = Buffer.from("<script>1</script> grüße").toString("base64");
  assert.deepEqual(readAssetFile({ media_type: "text/plain", base64: html }), { kind: "text", text: "<script>1</script> grüße" });
  const long = readAssetFile({ media_type: "text/plain", base64: Buffer.from("x".repeat(30_000)).toString("base64") });
  assert.equal(long?.kind === "text" && long.text.length, 20_001);
  for (const bad of [
    { media_type: "image/png", base64: html },
    { media_type: "image/svg+xml", base64: html },
    { media_type: "text/html", base64: html },
    { media_type: "text/plain", base64: "not base64!" },
    { media_type: "text/plain", base64: "A" },
    { media_type: "text/plain" },
    null,
  ])
    assert.equal(readAssetFile(bad), null, JSON.stringify(bad));
});

test("a picture for Chat is named by its record", async () => {
  const f = pictureFile(ID, `data:image/png;base64,${PNG}`);
  assert.deepEqual([f.name, f.type], [`${ID}.png`, "image/png"]);
  assert.equal(Buffer.from(await f.arrayBuffer()).toString("base64"), PNG);
  assert.throws(() => pictureFile(ID, "data:audio/wav;base64,UklGRiQAAABXQVZF"));
  assert.throws(() => pictureFile("../x", `data:image/png;base64,${PNG}`));
});

test("the two actions name one route each, and an id can't leave it", async () => {
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "outputsList", { q: "x" }), { method: "GET", path: "/v1/nexus/production/outputs" });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "outputGet", { output: ID }), { method: "GET", path: `/v1/nexus/production/outputs/${ID}` });
  for (const output of ["", "out_", `${ID}0`, `${ID}/c2pa`, "out_../../../x", "OUT_0123456789abcdef", 7, null, undefined, [ID]])
    assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "outputGet", { output }), /Invalid output/, String(output));
  for (const a of ["outputsList", "outputGet"]) assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes(a), a);
  const r = await createMockBridge().runtime.call("outputsList");
  assert.equal(r.ok, false, "the browser preview has no files and says so");
});
