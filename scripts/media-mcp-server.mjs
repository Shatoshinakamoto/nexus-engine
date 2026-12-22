#!/usr/bin/env node
/**
 * File: scripts/media-mcp-server.mjs
 * Purpose: The media capability MCP server (`UNX-API-11`): exposes the runtime's media
 *          capabilities as MCP tools so an agent can request an image under gateway policy.
 *          The desktop apps configure it as one stdio MCP server named `media` next to the
 *          bundled gateway (plan section 4.9); the gateway's allow-list and per-tool
 *          side-effect policies (`readonly` | `write` | `destructive`) are the policy layer.
 * Tools:
 *          - `image-contract` (readonly): the runtime's image backend contract (UNX-RUN-09):
 *            the G1-G4 task table, the bounded request fields, the samplers, the worker dialect.
 *          - `image-generate` (write): starts an image generation or edit JOB
 *            (`POST /v1/nexus/jobs/image`, UNX-API-08) - long work that reports progress and
 *            can be cancelled; the render refuses honestly until a backend serves it (UNX-D6).
 *          - `job-status` (readonly): one job record (state, progress, error) by id.
 *          - `job-cancel` (destructive): requests a cancel (POST .../cancel, UNX-RUN-20/08;
 *            cascades to array children).
 * Protocol: newline-delimited JSON-RPC 2.0 on stdin and stdout, the MCP stdio transport.
 *           It answers `initialize` (echoing the client's protocol version), `ping`,
 *           `tools/list` and `tools/call`; notifications get no answer; any other request
 *           gets the JSON-RPC "method not found" error (-32601).
 * Inputs: JSON-RPC messages on stdin (from the MCP gateway). Environment:
 *         `NEXUS_RUNTIME_URL` (default `http://127.0.0.1:11436` - nexus-runtime's port),
 *         `NEXUS_MEDIA_ALLOW_REMOTE` (= `true` to allow a non-loopback runtime URL).
 *         Outputs: answers on stdout; nothing on disk.
 * Security:
 *  - Loopback-only by default: a runtime URL whose host is not `localhost`, `::1` or a
 *    127.x.x.x address is refused at every call unless `NEXUS_MEDIA_ALLOW_REMOTE=true`
 *    (the same rule the gateway applies to SSE servers; CWE-918, SSRF).
 *  - The `job_id` argument must match `[A-Za-z0-9-]{1,64}` before it touches a URL path
 *    (CWE-78, no path traversal); string arguments are bounded by the tool input schemas,
 *    which the MCP gateway enforces again (ajv/RE2) before dispatch.
 *  - Every HTTP hop is a `fetch` with a 10 s timeout and a 1 MiB response cap (CWE-400);
 *    argument lists only, no shell; no file access; nothing executed from the answers.
 *  - Runtime refusals arrive as the tool's `isError` content - the honest refusal text
 *    (the named refusal, the UNX-D6 render note), never a fake success (CWE-703).
 *  - Lines longer than 1 MiB are dropped and malformed JSON is ignored, so a broken
 *    client cannot exhaust the memory (CWE-400).
 * Dependencies: node:readline and the gateway's local-fetch.js, a file without dependencies (Node.js 22 or newer).
 */

import { createInterface } from "node:readline";
import { isIP } from "node:net";
import { routedFetch } from "../packages/mcp-gateway/src/host/local-fetch.js";

/** The runtime base URL and the loopback rule. */
const RAW_RUNTIME_URL = process.env.NEXUS_RUNTIME_URL?.trim() || "http://127.0.0.1:11436";
const ALLOW_REMOTE = process.env.NEXUS_MEDIA_ALLOW_REMOTE === "true";
/** One runtime URL check, done once: the answer is honest and cheap. */
function runtimeUrlRefusal() {
  let url;
  try {
    url = new URL(RAW_RUNTIME_URL);
  } catch {
    return "NEXUS_RUNTIME_URL is not a valid URL";
  }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) {
    return "NEXUS_RUNTIME_URL must use HTTP(S) without URL credentials";
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const loopback = host === "localhost" || host === "::1" || (isIP(host) === 4 && host.startsWith("127."));
  if (!loopback && !ALLOW_REMOTE) {
    return "NEXUS_RUNTIME_URL must target a loopback host unless NEXUS_MEDIA_ALLOW_REMOTE=true";
  }
  return null;
}
const URL_REFUSAL = runtimeUrlRefusal();

const MAX_RESPONSE_BYTES = 1024 * 1024;
const FETCH_TIMEOUT_MS = 10_000;
const JOB_ID_PATTERN = /^[A-Za-z0-9-]{1,64}$/;
const SAMPLERS = [
  "Euler a", "Euler", "LMS", "LMS Karras", "Heun", "DPM2", "DPM2 a", "DPM2 Karras",
  "DPM2 a Karras", "DPM++ 2S a", "DPM++ 2S a Karras", "DPM++ 2M", "DPM++ 2M Karras",
  "DPM++ SDE", "DPM++ 2M SDE Karras", "DPM++ SDE Karras", "DDIM", "PLMS", "UniPC",
];

/** The four tools; the schemas mirror the runtime's bounded fields (UNX-RUN-09). */
const TOOLS = [
  {
    name: "image-contract",
    description: "Read the runtime's image backend contract: the tasks (text-to-image, image-to-image, instruction-editing, image-adapters), the bounded request fields, the samplers and the worker dialect (UNX-RUN-09).",
    annotations: { readOnlyHint: true },
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "image-generate",
    description: "Start an image generation or edit job on the runtime's queue (UNX-API-08). Returns the job record; the job reports progress and can be cancelled; the render refuses honestly until a backend serves it (UNX-D6).",
    annotations: {},
    inputSchema: {
      type: "object",
      properties: {
        task: { type: "string", enum: ["text-to-image", "image-to-image", "instruction-editing", "image-adapters"], description: "The declared task id." },
        prompt: { type: "string", minLength: 1, maxLength: 4096 },
        negative_prompt: { type: "string", maxLength: 4096 },
        width: { type: "integer", minimum: 64, maximum: 2048, multipleOf: 64 },
        height: { type: "integer", minimum: 64, maximum: 2048, multipleOf: 64 },
        steps: { type: "integer", minimum: 1, maximum: 150 },
        cfg_scale: { type: "number", minimum: 1, maximum: 30 },
        seed: { type: "integer", minimum: 0, maximum: 4294967295 },
        sampler_name: { type: "string", enum: SAMPLERS },
        denoising_strength: { type: "number", minimum: 0, maximum: 1 },
        model: { type: "string", minLength: 1, maxLength: 128 },
        device: { type: "string", pattern: "^(cpu|gpu:[0-9]{1,3})$", maxLength: 64, description: "The device lease (default cpu)." },
      },
      required: ["task", "prompt"],
      additionalProperties: false,
    },
  },
  {
    name: "job-status",
    description: "Read one job record (state, progress, error) by id - the image job reports progress per stage and can be cancelled (UNX-API-08).",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      properties: { job_id: { type: "string", pattern: "^[A-Za-z0-9-]{1,64}$" } },
      required: ["job_id"],
      additionalProperties: false,
    },
  },
  {
    name: "job-cancel",
    description: "Request a cancel for one job (UNX-RUN-20); cancelling an array parent cascades to its children (UNX-RUN-08). Destructive: it stops work.",
    annotations: { destructiveHint: true },
    inputSchema: {
      type: "object",
      properties: { job_id: { type: "string", pattern: "^[A-Za-z0-9-]{1,64}$" } },
      required: ["job_id"],
      additionalProperties: false,
    },
  },
];

/**
 * Performs one bounded fetch against the runtime.
 * @param {string} path the path starting with a slash.
 * @param {string} method the HTTP method.
 * @param {object|undefined} body the JSON body.
 * @returns {Promise<{ok: boolean, status: number, text: string, refusal?: string}>}
 */
async function runtimeFetch(path, method, body) {
  if (URL_REFUSAL) return { ok: false, status: 0, text: "", refusal: URL_REFUSAL };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    // SECURITY: a runtime on this computer gets no proxy and no redirect (CWE-200, CWE-601).
    const response = await routedFetch(new URL(path, RAW_RUNTIME_URL), {
      method,
      headers: body === undefined ? {} : { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    });
    const text = await response.text();
    if (text.length > MAX_RESPONSE_BYTES) {
      return { ok: false, status: response.status, text: "", refusal: `the runtime answer exceeded ${MAX_RESPONSE_BYTES} bytes and was dropped` };
    }
    return { ok: response.ok, status: response.status, text };
  } catch (error) {
    return { ok: false, status: 0, text: "", refusal: `the runtime is unreachable: ${error instanceof Error ? error.message : String(error)}` };
  } finally {
    clearTimeout(timer);
  }
}

/** The media tool body. The id is validated before it touches a URL path. */
function validJobId(jobId) {
  return typeof jobId === "string" && JOB_ID_PATTERN.test(jobId);
}

/**
 * Answers one tools/call.
 * @param {string} name the tool name.
 * @param {object|undefined} args the call arguments (schema-checked by the gateway first).
 * @returns {Promise<{result?: object, error?: {code: number, message: string}}>}
 */
async function callTool(name, args) {
  switch (name) {
    case "image-contract": {
      const r = await runtimeFetch("/v1/nexus/image/contract", "GET");
      if (r.refusal) return { result: { content: [{ type: "text", text: r.refusal }], isError: true } };
      return { result: { content: [{ type: "text", text: r.ok ? r.text : `the runtime answered ${r.status}: ${r.text.slice(0, 400)}` }], isError: !r.ok } };
    }
    case "image-generate": {
      const body = {};
      for (const field of ["task", "prompt", "negative_prompt", "width", "height", "steps", "cfg_scale", "seed", "sampler_name", "denoising_strength", "model", "device"]) {
        if (args?.[field] !== undefined) body[field] = args[field];
      }
      const r = await runtimeFetch("/v1/nexus/jobs/image", "POST", body);
      if (r.refusal) return { result: { content: [{ type: "text", text: r.refusal }], isError: true } };
      // The runtime's named refusals (400) ride to the agent as the tool's
      // error content - never a fake success (CWE-703).
      return { result: { content: [{ type: "text", text: r.text }], isError: !r.ok } };
    }
    case "job-status": {
      const jobId = args?.job_id;
      if (!validJobId(jobId)) return { result: { content: [{ type: "text", text: "job_id must be 1..64 letters, digits or hyphens" }], isError: true } };
      const r = await runtimeFetch(`/v1/nexus/jobs/${encodeURIComponent(jobId)}`, "GET");
      if (r.refusal) return { result: { content: [{ type: "text", text: r.refusal }], isError: true } };
      return { result: { content: [{ type: "text", text: r.ok ? r.text : `the runtime answered ${r.status}: ${r.text.slice(0, 400)}` }], isError: !r.ok } };
    }
    case "job-cancel": {
      const jobId = args?.job_id;
      if (!validJobId(jobId)) return { result: { content: [{ type: "text", text: "job_id must be 1..64 letters, digits or hyphens" }], isError: true } };
      const r = await runtimeFetch(`/v1/nexus/jobs/${encodeURIComponent(jobId)}/cancel`, "POST");
      if (r.refusal) return { result: { content: [{ type: "text", text: r.refusal }], isError: true } };
      return { result: { content: [{ type: "text", text: r.ok ? r.text : `the runtime answered ${r.status}: ${r.text.slice(0, 400)}` }], isError: !r.ok } };
    }
    default:
      return { error: { code: -32602, message: "Unknown tool" } };
  }
}

/**
 * Answers one request.
 * @param {string} method the JSON-RPC method name.
 * @param {any} params its parameters (unvalidated input from the client).
 * @returns {Promise<{result?: object, error?: {code: number, message: string}}>}
 */
async function answer(method, params) {
  switch (method) {
    case "initialize":
      return {
        result: {
          protocolVersion: typeof params?.protocolVersion === "string" ? params.protocolVersion : "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: { name: "nexus-media-capabilities", version: "1.0.0" },
        },
      };
    case "ping":
      return { result: {} };
    case "tools/list":
      return { result: { tools: TOOLS } };
    case "tools/call":
      return callTool(params?.name, params?.arguments);
    default:
      return { error: { code: -32601, message: "Method not found" } };
  }
}

/** Writes one JSON-RPC message as a line on stdout. */
function send(message) {
  process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`);
}

const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
lines.on("line", (line) => {
  // SECURITY: bounded input; malformed messages are ignored instead of crashing the server (CWE-400).
  if (line.length > 1024 * 1024) return;
  let message;
  try {
    message = JSON.parse(line);
  } catch {
    return;
  }
  if (!message || typeof message !== "object" || typeof message.method !== "string") return;
  // Notifications carry no id and get no answer.
  if (message.id === undefined || message.id === null) return;
  answer(message.method, message.params).then((reply) => send({ id: message.id, ...reply }));
});
lines.on("close", () => process.exit(0));
