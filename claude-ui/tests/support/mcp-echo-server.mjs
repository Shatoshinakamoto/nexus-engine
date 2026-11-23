#!/usr/bin/env node
/**
 * File: claude-ui/tests/support/mcp-echo-server.mjs
 * Purpose: A minimal MCP server over stdio for the desktop smoke tests (claude-electron `test/electron-smoke.mjs`,
 *          claude-rust `tests/e2e/tauri-smoke.mjs`) and the gateway bundle test. It offers one read-only tool,
 *          `echo`, so the bundled MCP gateway has a server to connect to and a tool to allow. Test code only: it is
 *          never bundled into an app.
 * Protocol: newline-delimited JSON-RPC 2.0 on stdin and stdout, the MCP stdio transport. It answers `initialize`
 *           (echoing the client's protocol version), `ping`, `tools/list` and `tools/call`; notifications get no
 *           answer; any other request gets the JSON-RPC "method not found" error (-32601).
 * Inputs: JSON-RPC messages on stdin (from the gateway under test). Outputs: answers on stdout; nothing on disk.
 * Security:
 *  - No dependencies, no network, no file access, no shell: it only echoes a string it was given (bounded to
 *    200 characters by its input schema and cut again here), so a test cannot be turned into anything else.
 *  - Lines longer than 1 MiB are dropped and malformed JSON is ignored, so a broken client cannot exhaust its
 *    memory (CWE-400).
 * Dependencies: node:readline only (Node.js 22 or newer).
 */

import { createInterface } from "node:readline";

/** The one tool: echoes `value` back as text. */
const TOOLS = [
  {
    name: "echo",
    description: "Echo a short text back (test fixture).",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      properties: { value: { type: "string", maxLength: 200 } },
      required: ["value"],
      additionalProperties: false,
    },
  },
];

/**
 * Writes one JSON-RPC message as a line on stdout.
 * @param {object} message The message to send.
 */
function send(message) {
  process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`);
}

/**
 * Answers one request.
 * @param {string} method JSON-RPC method name.
 * @param {any} params Its parameters (unvalidated input from the client).
 * @returns {{result?: object, error?: {code: number, message: string}}}
 */
function answer(method, params) {
  switch (method) {
    case "initialize":
      return {
        result: {
          protocolVersion: typeof params?.protocolVersion === "string" ? params.protocolVersion : "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: { name: "nexus-desktop-echo-fixture", version: "1.0.0" },
        },
      };
    case "ping":
      return { result: {} };
    case "tools/list":
      return { result: { tools: TOOLS } };
    case "tools/call": {
      if (params?.name !== "echo") return { error: { code: -32602, message: "Unknown tool" } };
      const value = typeof params?.arguments?.value === "string" ? params.arguments.value.slice(0, 200) : "";
      return { result: { content: [{ type: "text", text: `echo: ${value}` }], isError: false } };
    }
    default:
      return { error: { code: -32601, message: "Method not found" } };
  }
}

const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
lines.on("line", (line) => {
  // SECURITY: bounded input; malformed messages are ignored instead of crashing the fixture (CWE-400).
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
  send({ id: message.id, ...answer(message.method, message.params) });
});
lines.on("close", () => process.exit(0));
