import assert from "node:assert/strict";
import test from "node:test";
import { findStaleInstalls, matchesBuildId } from "./install-windows.mjs";

test("findStaleInstalls detects backup and pctest folders while ignoring active install", () => {
  const dirs = [
    "NEXUS Desktop",
    "NEXUS Desktop backup 2026-12-13",
    "dev.nexusengine.ide-pctest",
    "Microsoft",
    "Ollama",
  ];
  assert.deepEqual(findStaleInstalls(dirs), [
    "NEXUS Desktop backup 2026-12-13",
    "dev.nexusengine.ide-pctest",
  ]);
});

test("matchesBuildId checks 12-char commit prefix in --version output", () => {
  assert.equal(
    matchesBuildId("nexus-runtime 0.1.0 (bfac9bcc8771)", "bfac9bcc87713212b33fa6f348d2df0315cfeaf3"),
    true
  );
  assert.equal(
    matchesBuildId("nexus-runtime 0.1.0", "bfac9bcc87713212b33fa6f348d2df0315cfeaf3"),
    false
  );
});
