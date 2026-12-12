#!/usr/bin/env node
// =============================================================================
// File: scripts/research/nti79_sdk_examples.mjs
// Purpose: NTI-79 gate check (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Runs the examples from the
//          `@lmstudio/sdk` README and from LM Studio's TypeScript docs (lmstudio.ai/docs/typescript: quick start,
//          chat completion, cancelling, tokenization, list downloaded/loaded, loading, model info, context length,
//          embedding; read 2026-12-12) with the REAL SDK against a NEXUS runtime started with NEXUS_LMSTUDIO_API=1.
//          The only changes to each documented example are `baseUrl` (the runtime's loopback address) and the
//          model keys (models in the local models folder). Each check records pass/fail and a short reason.
//          Two documented features are EXPECTED to be refused, and a refusal passes: a second instance of a
//          loaded model under a custom `identifier` (NEXUS keeps one instance per model) and a client that does
//          not know the management token.
// Inputs:  --base ws://127.0.0.1:PORT (loopback only), --sdk-dir DIR (a throwaway folder where the SDK was
//          installed with `npm install --ignore-scripts`), --model KEY, --embedding KEY,
//          optional --out FILE (created new, mode 0600). The management token, when the runtime has one, comes
//          from the LM_API_TOKEN environment variable, which the SDK itself reads (never printed or written).
// Outputs: a JSON report (stdout or --out): SDK version, one row per check, totals. Model replies are cut to
//          200 characters.
// Security controls:
//   - CWE-918: refuses a base URL that is not ws://127.0.0.1, ws://[::1] or ws://localhost.
//   - CWE-532 / NIST AU-9: the token stays in the environment; the report holds no tokens or headers.
//   - CWE-829: the SDK is loaded from the folder given (installed with lifecycle scripts off), never from the repo.
// Dependencies: Node.js 18+ standard library; @lmstudio/sdk (MIT) from --sdk-dir.
// =============================================================================

import { createRequire } from "node:module";
import { closeSync, openSync, readFileSync, writeSync } from "node:fs";
import path from "node:path";

/**
 * Reads `--name value` pairs.
 * @param {string[]} argv command-line words after the script name
 * @returns {Record<string, string>} the options
 */
function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) {
    const k = argv[i];
    if (!k.startsWith("--") || i + 1 >= argv.length) {
      throw new Error(`bad argument ${k}`);
    }
    out[k.slice(2)] = argv[i + 1];
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
for (const k of ["base", "sdk-dir", "model", "embedding"]) {
  if (!args[k]) {
    console.error(`usage: node nti79_sdk_examples.mjs --base ws://127.0.0.1:PORT --sdk-dir DIR --model KEY --embedding KEY [--out FILE]`);
    process.exit(2);
  }
}
// SECURITY: CWE-918 — the SDK (and the token it sends) talks only to this machine.
const base = new URL(args.base);
if (base.protocol !== "ws:" || !["127.0.0.1", "[::1]", "localhost"].includes(base.hostname) || base.pathname !== "/") {
  console.error("--base must be ws://127.0.0.1:PORT, ws://[::1]:PORT or ws://localhost:PORT");
  process.exit(2);
}
const baseUrl = `ws://${base.host}`;
const MODEL = args.model;
const EMBED = args.embedding;

// SECURITY: CWE-829 — resolve the SDK from the throwaway install folder only.
const sdkDir = path.resolve(args["sdk-dir"]);
const require = createRequire(path.join(sdkDir, "package.json"));
const { LMStudioClient, Chat } = require("@lmstudio/sdk");
const sdkVersion = JSON.parse(
  readFileSync(path.join(sdkDir, "node_modules", "@lmstudio", "sdk", "package.json"), "utf8"),
).version;

const rows = [];
const cut = s => (typeof s === "string" ? s.slice(0, 200) : s);

/**
 * Runs one check with a time limit and records the result.
 * @param {string} id short id
 * @param {string} doc the docs page or README section the example comes from
 * @param {() => Promise<object>} fn returns `{pass, ...detail}`; a throw is a failure unless `expectRefusal`
 * @param {{expectRefusal?: boolean, seconds?: number}} opts
 */
async function check(id, doc, fn, opts = {}) {
  const started = Date.now();
  const limit = (opts.seconds ?? 300) * 1000;
  let row;
  try {
    const detail = await Promise.race([
      fn(),
      new Promise((_, rej) => setTimeout(() => rej(new Error("timed out")), limit)),
    ]);
    row = opts.expectRefusal
      ? { pass: false, reason: "expected a refusal, got an answer", ...detail }
      : { ...detail, pass: detail.pass === null ? null : detail.pass === true };
  } catch (e) {
    const msg = String(e?.message ?? e).split("\n")[0].slice(0, 300);
    row = opts.expectRefusal ? { pass: true, refused: msg } : { pass: false, error: msg };
  }
  row = { id, doc, seconds: (Date.now() - started) / 1000, ...row };
  rows.push(row);
  const word = row.pass === null ? "EXCLUDED" : row.pass ? "PASS" : "FAIL";
  console.error(`${word} ${id} (${row.seconds.toFixed(1)} s)`);
}

const client = new LMStudioClient({ baseUrl });

// README: the one example on the package page.
await check("readme", "@lmstudio/sdk README", async () => {
  const model = await client.llm.model(MODEL);
  const result = await model.respond("What is the meaning of life?");
  return { pass: typeof result.content === "string" && result.content.length > 0, content: cut(result.content) };
});

// Chat completion page.
await check("chat-quick", "llm-prediction/chat-completion#quick-example", async () => {
  const model = await client.llm.model();
  let text = "";
  for await (const fragment of model.respond("What is the meaning of life?")) {
    text += fragment.content;
  }
  return { pass: text.length > 0, content: cut(text) };
});

await check("chat-context", "llm-prediction/chat-completion#manage-chat-context", async () => {
  const model = await client.llm.model(MODEL);
  const chat = Chat.from([
    { role: "system", content: "You are a resident AI philosopher." },
    { role: "user", content: "What is the meaning of life?" },
  ]);
  const prediction = model.respond(chat);
  let text = "";
  for await (const { content } of prediction) {
    text += content;
  }
  return { pass: text.length > 0, content: cut(text) };
});

await check("chat-params-and-stats", "llm-prediction/chat-completion#customize-inferencing-parameters", async () => {
  const model = await client.llm.model(MODEL);
  const chat = Chat.from([{ role: "user", content: "What is the meaning of life?" }]);
  const prediction = model.respond(chat, { temperature: 0.6, maxTokens: 50 });
  for await (const _ of prediction) {
    // streamed and dropped, as in the docs (they write to stdout)
  }
  const result = await prediction.result();
  const s = result.stats;
  return {
    pass:
      typeof result.modelInfo.displayName === "string" &&
      s.predictedTokensCount > 0 &&
      s.predictedTokensCount <= 50 &&
      s.timeToFirstTokenSec >= 0 &&
      ["eosFound", "maxPredictedTokensReached"].includes(s.stopReason),
    displayName: result.modelInfo.displayName,
    predictedTokensCount: s.predictedTokensCount,
    timeToFirstTokenSec: s.timeToFirstTokenSec,
    stopReason: s.stopReason,
  };
});

await check("chat-multi-turn", "llm-prediction/chat-completion#example-multi-turn-chat", async () => {
  const model = await client.llm.model(MODEL);
  const chat = Chat.empty();
  for (const input of ["My favorite color is blue.", "What color did I just mention?"]) {
    chat.append("user", input);
    const prediction = model.respond(chat, { onMessage: message => chat.append(message), maxTokens: 60 });
    for await (const _ of prediction) {
      // streamed
    }
    await prediction.result();
  }
  const last = chat.at(-1).getText();
  return { pass: chat.getLength() === 4, turns: chat.getLength(), recalledBlue: /blue/i.test(last), content: cut(last) };
});

// Cancelling page.
await check("cancel", "llm-prediction/cancelling-predictions#cancel", async () => {
  const model = await client.llm.model(MODEL);
  const prediction = model.respond("What is the meaning of life?", { maxTokens: 50 });
  setTimeout(() => prediction.cancel(), 1_000);
  const result = await prediction.result();
  return { pass: result.stats.stopReason === "userStopped", stopReason: result.stats.stopReason };
});

await check("abort-controller", "llm-prediction/cancelling-predictions#abortcontroller", async () => {
  const model = await client.llm.model(MODEL);
  const controller = new AbortController();
  const prediction = model.respond("What is the meaning of life?", { maxTokens: 50, signal: controller.signal });
  setTimeout(() => controller.abort(), 1_000);
  const result = await prediction.result();
  return { pass: result.stats.stopReason === "userStopped", stopReason: result.stats.stopReason };
});

// Tokenization page.
await check("tokenize", "tokenization#tokenize", async () => {
  const model = await client.llm.model();
  const tokens = await model.tokenize("Hello, world!");
  const count = await model.countTokens("Hello, world!");
  return {
    pass: Array.isArray(tokens) && tokens.length > 0 && tokens.every(Number.isInteger) && count === tokens.length,
    tokens: tokens.length,
    count,
  };
});

await check("count-context", "tokenization#example-count-context", async () => {
  async function doesChatFitInContext(model, chat) {
    const formatted = await model.applyPromptTemplate(chat);
    const tokenCount = await model.countTokens(formatted);
    const contextLength = await model.getContextLength();
    return tokenCount < contextLength;
  }
  const model = await client.llm.model();
  const chat = Chat.from([
    { role: "user", content: "What is the meaning of life." },
    { role: "assistant", content: "The meaning of life is..." },
  ]);
  const fits = await doesChatFitInContext(model, chat);
  return { pass: fits === true, fits };
});

// Model info pages.
// The page's example calls `model.getInfo()` and reads `model.contextLength`; @lmstudio/sdk 2.1.0 has neither on an
// LLM handle (it has `getModelInfo()`, and `contextLength` is on the info object), so the example fails inside the
// SDK before any request, against any server. It is run as written and reported as excluded (not counted); the
// same example with the SDK's real method names is the counted check.
await check("get-model-info-as-documented", "model-info/get-model-info (as written)", async () => {
  const model = await client.llm.model();
  try {
    const modelInfo = await model.getInfo();
    return { pass: modelInfo.modelKey === MODEL, modelKey: modelInfo.modelKey };
  } catch (e) {
    if (e instanceof TypeError && /getInfo is not a function/.test(e.message)) {
      return { pass: null, excluded: "docs/SDK mismatch: model.getInfo is not a function in @lmstudio/sdk " + sdkVersion };
    }
    throw e;
  }
});

await check("get-model-info", "model-info/get-model-info (SDK method names)", async () => {
  const model = await client.llm.model();
  const modelInfo = await model.getModelInfo();
  return {
    pass: modelInfo.modelKey === MODEL && modelInfo.contextLength > 0 && modelInfo.trainedForToolUse === false,
    modelKey: modelInfo.modelKey,
    contextLength: modelInfo.contextLength,
    trainedForToolUse: modelInfo.trainedForToolUse,
  };
});

await check("get-context-length", "model-info/get-context-length", async () => {
  const model = await client.llm.model();
  const contextLength = await model.getContextLength();
  return { pass: Number.isInteger(contextLength) && contextLength > 0, contextLength };
});

// Manage models pages.
await check("list-downloaded", "manage-models/list-downloaded", async () => {
  const models = await client.system.listDownloadedModels();
  const keys = models.map(m => m.modelKey);
  const emb = models.find(m => m.modelKey === EMBED);
  return { pass: keys.includes(MODEL) && emb?.type === "embedding", keys };
});

await check("list-loaded", "manage-models/list-loaded", async () => {
  const llmOnly = await client.llm.listLoaded();
  const embeddingOnly = await client.embedding.listLoaded();
  return {
    pass: llmOnly.some(m => m.modelKey === MODEL) && Array.isArray(embeddingOnly),
    llm: llmOnly.map(m => m.identifier),
    embedding: embeddingOnly.map(m => m.identifier),
  };
});

await check("load", "manage-models/loading#load-a-new-instance", async () => {
  const llama = await client.llm.load(MODEL);
  return { pass: llama.identifier === MODEL, identifier: llama.identifier };
});

await check(
  "load-second-instance",
  "manage-models/loading#load-a-new-instance (identifier: second-llama)",
  async () => {
    const second = await client.llm.load(MODEL, { identifier: "second-llama" });
    return { identifier: second.identifier };
  },
  { expectRefusal: true },
);

await check("load-ttl", "manage-models/loading#set-an-auto-unload-timer", async () => {
  const model = await client.llm.load(MODEL, { ttl: 300 });
  return { pass: model.identifier === MODEL, identifier: model.identifier, note: "ttl accepted and ignored (documented)" };
});

await check("unload", "manage-models/loading#unload-a-model", async () => {
  const model = await client.llm.model();
  await model.unload();
  const left = await client.llm.listLoaded();
  return { pass: !left.some(m => m.identifier === MODEL), loadedAfter: left.map(m => m.identifier) };
});

// Embedding page.
await check("embedding", "embedding", async () => {
  const model = await client.embedding.model(EMBED);
  const { embedding } = await model.embed("Hello, world!");
  return {
    pass: Array.isArray(embedding) && embedding.length > 0 && embedding.every(Number.isFinite),
    dims: embedding.length,
  };
});

await check("embedding-tokenize", "tokenization (embedding model)", async () => {
  const model = await client.embedding.model(EMBED);
  const tokens = await model.tokenize("Hello, world!");
  return { pass: tokens.length > 0, tokens: tokens.length };
});

await check("version", "system.getLMStudioVersion", async () => {
  const v = await client.system.getLMStudioVersion();
  return { pass: typeof v.version === "string" && v.version.length > 0, version: v.version, build: v.build };
});

// SECURITY (CWE-306): a client that does not know the management token is refused. Only run when the runtime has
// a token (the SDK sends a random guest passkey when no token is configured).
if (process.env.LM_API_TOKEN) {
  await check(
    "wrong-token-refused",
    "security (NEXUS)",
    async () => {
      const intruder = new LMStudioClient({
        baseUrl,
        clientIdentifier: "intruder",
        clientPasskey: "not-the-token",
        verboseErrorMessages: false,
      });
      const models = await intruder.system.listDownloadedModels();
      return { got: models.length };
    },
    { expectRefusal: true, seconds: 30 },
  );
}

const report = {
  sdk: "@lmstudio/sdk",
  sdkVersion,
  node: process.version,
  model: MODEL,
  embedding: EMBED,
  tokenUsed: Boolean(process.env.LM_API_TOKEN),
  passed: rows.filter(r => r.pass === true).length,
  total: rows.filter(r => r.pass !== null).length,
  excluded: rows.filter(r => r.pass === null).map(r => ({ id: r.id, why: r.excluded })),
  rows,
};
const text = JSON.stringify(report, null, 2) + "\n";
if (args.out) {
  // SECURITY: create new only (no clobbering), owner-only permissions.
  const fd = openSync(args.out, "wx", 0o600);
  writeSync(fd, text);
  closeSync(fd);
} else {
  process.stdout.write(text);
}
process.exit(report.passed === report.total ? 0 : 1);
