import assert from "node:assert/strict";
import test from "node:test";
import { validateExternalModelRoots } from "../src/shared/externalModelRoots.ts";

test("accepts valid local cross-drive roots and warns on Ollama/LM Studio overlap", () => {
  const res = validateExternalModelRoots(
    {
      enabled: true,
      transcode: "q8_0",
      maxTranscodedMb: 4096,
      ollama: true,
      lmstudio: true,
      extraDirs: [
        "A:\\OllamaModels",
        "c:\\users\\john1\\.lmstudio\\models\\",
        "D:\\Models\\GGUF",
      ],
    },
    {
      ollamaDir: "A:\\OllamaModels",
      lmstudioDir: "C:\\Users\\john1\\.lmstudio\\models",
    },
  );
  assert.equal(res.ok, true);
  assert.equal(res.errors.length, 0);
  assert.equal(res.warnings.length, 2);
});

test("rejects UNC, device paths, traversal, relative paths, NUL bytes, bad policy, and > 8 roots", () => {
  for (const bad of [
    "\\\\server\\share\\models",
    "//server/share/models",
    "\\\\?\\C:\\models",
    "relative/models",
    "C:\\models\\..\\escape",
    "C:\\models\\bad\0dir",
    "",
  ]) {
    const r = validateExternalModelRoots({
      enabled: true,
      transcode: "q8_0",
      maxTranscodedMb: null,
      ollama: true,
      lmstudio: true,
      extraDirs: [bad],
    });
    assert.equal(r.ok, false, `expected refusal for ${JSON.stringify(bad)}`);
  }

  const badCap = validateExternalModelRoots({
    enabled: true,
    transcode: "f16",
    maxTranscodedMb: 0,
    ollama: true,
    lmstudio: true,
    extraDirs: [],
  });
  assert.equal(badCap.ok, false);

  const tooMany = validateExternalModelRoots({
    enabled: true,
    transcode: "q4_0",
    maxTranscodedMb: null,
    ollama: true,
    lmstudio: true,
    extraDirs: Array.from({ length: 9 }, (_, i) => `/data/models-${i}`),
  });
  assert.equal(tooMany.ok, false);

  const badPolicy = validateExternalModelRoots({
    enabled: true,
    transcode: "int2" as "q8_0",
    maxTranscodedMb: null,
    ollama: true,
    lmstudio: true,
    extraDirs: [],
  });
  assert.equal(badPolicy.ok, false);
});
