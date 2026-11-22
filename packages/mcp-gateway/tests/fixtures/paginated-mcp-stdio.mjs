// Local MCP fixture; pagination and writes are test data, not model inference.
import { appendFileSync, readFileSync } from 'node:fs';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const server = new Server({ name: 'paged-fixture', version: '1' }, { capabilities: { tools: { listChanged: true } } });
const configuredMode = process.env.NEXUS_PAGED_MODE ?? 'valid';
const marker = process.env.NEXUS_PAGED_MARKER;
const pageLog = process.env.NEXUS_PAGED_PAGES;
if (process.env.NEXUS_PAGED_STDERR_MARKER) process.stderr.write(`${process.env.NEXUS_PAGED_STDERR_MARKER}\n`);
const first = { name: 'echo_read', inputSchema: { type: 'object', properties: { value: { type: 'string' } }, required: ['value'], additionalProperties: false } };
const second = { name: 'write_large', inputSchema: { type: 'object', properties: { id: { type: 'string', pattern: '^[a-z-]+$' } }, required: ['id'], additionalProperties: false } };

server.setRequestHandler(ListToolsRequestSchema, async request => {
  const mode = process.env.NEXUS_PAGED_CONTROL ? readFileSync(process.env.NEXUS_PAGED_CONTROL, 'utf8') : configuredMode;
  const cursor = request.params?.cursor;
  if (pageLog) appendFileSync(pageLog, `${cursor ?? 'start'}\n`);
  if (mode === 'limit') {
    const n = cursor === undefined ? 0 : Number(cursor);
    return { tools: [{ name: `unused_${n}`, inputSchema: { type: 'object' } }], nextCursor: String(n + 1) };
  }
  if (mode === 'too-many') {
    return { tools: Array.from({ length: 2049 }, (_, i) => ({ name: `unused_${i}`, inputSchema: { type: 'object' } })) };
  }
  if (mode === 'too-large') {
    return { tools: [{ name: 'unused', description: 'x'.repeat(2 * 1024 * 1024), inputSchema: { type: 'object' } }] };
  }
  if (mode === 'single-output') return { tools: [{ ...first, outputSchema: { type: 'object' } }] };
  if (cursor === undefined) {
    if (mode === 'output-first') first.outputSchema = { type: 'object' };
    if (mode === 'task-first') first.execution = { taskSupport: 'required' };
    return { tools: [first], nextCursor: mode === 'large-cursor' ? 'x'.repeat(1025) : 'page-2' };
  }
  if (mode === 'drift') await server.sendToolListChanged();
  if (mode === 'duplicate') return { tools: [{ ...first, name: 'ECHO_READ' }] };
  if (mode === 'loop') return { tools: [second], nextCursor: 'page-2' };
  if (mode === 'output-last') second.outputSchema = { type: 'object' };
  if (mode === 'task-last') second.execution = { taskSupport: 'required' };
  return { tools: [second] };
});
server.setRequestHandler(CallToolRequestSchema, async request => {
  if (request.params.name === 'write_large' && marker) appendFileSync(marker, `${request.params.arguments?.id}\n`);
  const value = request.params.arguments?.value;
  if (value === 'large-response') return { content: [{ type: 'text', text: 'x'.repeat(2 * 1024 * 1024) }] };
  if (value === 'environment') return { content: [{ type: 'text', text: JSON.stringify({
    sdkDefault: process.env[process.env.NEXUS_ENV_KEY ?? ''],
    ordinary: process.env.NEXUS_PARENT_PRIVATE,
    explicit: process.env.NEXUS_EXPLICIT_MARKER,
  }) }] };
  return { content: [{ type: 'text', text: String(value ?? request.params.arguments?.id ?? '') }] };
});
await server.connect(new StdioServerTransport());
