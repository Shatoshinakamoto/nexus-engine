import assert from "node:assert/strict";
import { test } from "node:test";
import {
  REGISTERED_ENGINES_FLAG,
  registeredEnginesFromArgs,
  validateRegisteredEngine,
  withRegisteredEngines,
} from "../src/lib/proxyEngines.ts";

test("ALR-2 proxy registered-engines helper round-trips and keeps unrelated args", () => {
  const res = withRegisteredEngines(["--verbose"], [
    { label: "llama-cpp", url: "http://127.0.0.1:8080", models: ["qwen2.5:7b", "qwen2.5:7b"] },
  ]);
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.equal(res.args[0], "--verbose");
  assert.equal(res.args[1], REGISTERED_ENGINES_FLAG);
  const parsed = registeredEnginesFromArgs(res.args);
  assert.equal(parsed.error, undefined);
  assert.deepEqual(parsed.entries, [
    { label: "llama-cpp", url: "http://127.0.0.1:8080", models: ["qwen2.5:7b"] },
  ]);

  const cleared = withRegisteredEngines(res.args, []);
  assert.equal(cleared.ok, true);
  if (cleared.ok) assert.deepEqual(cleared.args, ["--verbose"]);
});

test("ALR-2 refuses SSRF remote URLs, credentials, duplicates and oversized JSON", () => {
  assert.equal(validateRegisteredEngine({ label: "ok", url: "http://169.254.169.254/latest", models: [] }).ok, false);
  assert.equal(validateRegisteredEngine({ label: "ok", url: "http://user:pw@127.0.0.1:8080", models: [] }).ok, false);
  assert.equal(validateRegisteredEngine({ label: "ok", url: "http://127.0.0.1:8080?x=1", models: [] }).ok, false);
  assert.equal(validateRegisteredEngine({ label: "bad label!", url: "http://127.0.0.1:8080", models: [] }).ok, false);

  const dup = withRegisteredEngines([], [
    { label: "a", url: "http://127.0.0.1:8080", models: [] },
    { label: "a", url: "http://localhost:8081", models: [] },
  ]);
  assert.equal(dup.ok, false);

  const many = Array.from({ length: 15 }, (_, i) => ({
    label: `engine-${i}`,
    url: `http://127.0.0.1:${9000 + i}`,
    models: [`model-${i}-alpha`, `model-${i}-beta`],
  }));
  const tooBig = withRegisteredEngines([], many);
  assert.equal(tooBig.ok, false);
  // The desktop removes every NEXUS_* variable from the proxy it starts, so the message must not advise one.
  if (!tooBig.ok) {
    assert.match(tooBig.error, /too long: \d+ of at most 512 characters/);
    assert.doesNotMatch(tooBig.error, /NEXUS_/);
  }
});
