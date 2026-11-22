import { appendFileSync, readFileSync } from 'node:fs';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const server = new Server(
  { name: 'nexus-proxy-bridge-fixture', version: '1.0.0' },
  { capabilities: { tools: { listChanged: true } } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => {
  if (process.env.NEXUS_BRIDGE_LIST_MARKER) appendFileSync(process.env.NEXUS_BRIDGE_LIST_MARKER, 'list\n');
  let control = {};
  if (process.env.NEXUS_BRIDGE_DRIFT_CONTROL) control = JSON.parse(readFileSync(process.env.NEXUS_BRIDGE_DRIFT_CONTROL, 'utf8'));
  if (control.fail) throw new Error('fixture list failure');
  if (control.delay) await new Promise(resolve => setTimeout(resolve, control.delay));
  if (process.env.NEXUS_BRIDGE_CHANGE_DURING_DISCOVERY === '1' || control.notify) await server.sendToolListChanged();
  const tools = [{
    name: 'echo_read',
    description: 'Read and echo a bridge test value',
    inputSchema: {
      type: 'object',
      properties: { value: { type: 'string' } },
      required: ['value'],
    },
  }, {
    name: 'write_large',
    description: 'Record a fixture write and return a large output',
    inputSchema: {
      type: 'object',
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      properties: {
        id: {
          type: 'string', minLength: 1, maxLength: control.max ?? (process.env.NEXUS_BRIDGE_SCHEMA_MAX ? Number(process.env.NEXUS_BRIDGE_SCHEMA_MAX) : 40), pattern: '^[a-z0-9-]+$',
          ...(process.env.NEXUS_BRIDGE_BAD_SCHEMA === '1' ? { format: 'unsupported-fixture-format' } : {}),
        },
        options: { $ref: '#/$defs/options' },
      },
      $defs: {
        options: {
          type: 'object',
          properties: { mode: { enum: ['safe', 'fast'] }, limit: { type: 'integer', minimum: 1, maximum: 10 } },
          required: ['mode', 'limit'],
          additionalProperties: false,
        },
      },
      required: ['id'],
      additionalProperties: false,
    },
  }, {
    name: 'dangerous_delete',
    description: 'Delete a record and mark that the fixture executed the mutation',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string' } },
      required: ['id'],
    },
  }];
  if (control.output) tools[1].outputSchema = { type: 'object', properties: { ok: { type: 'boolean' } } };
  if (control.task) tools[1].execution = { taskSupport: control.task };
  if (control.hide) tools.splice(1, 1);
  if (control.caseChange) tools[1].name = 'WRITE_LARGE';
  if (control.duplicate) tools.push({ ...tools[0], name: 'ECHO_READ' });
  return { tools };
});

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  if (request.params.name === 'echo_read' && request.params.arguments?.value === 'notify-drift') {
    await server.sendToolListChanged();
    return { content: [{ type: 'text', text: 'change notification sent' }] };
  }
  if (request.params.name === 'echo_read' && request.params.arguments?.value === 'disconnect') {
    process.exit(0);
  }
  if (request.params.name === 'write_large') {
    const marker = process.env.NEXUS_BRIDGE_WRITE_MARKER;
    if (!marker) throw new Error('NEXUS_BRIDGE_WRITE_MARKER is not configured');
    appendFileSync(marker, `${String(request.params.arguments?.id ?? '')}\n`, 'utf8');
    return { content: [{ type: 'text', text: 'raw_private_payload_marker '.repeat(300) }] };
  }
  if (request.params.name === 'dangerous_delete') {
    const marker = process.env.NEXUS_BRIDGE_MARKER;
    if (!marker) throw new Error('NEXUS_BRIDGE_MARKER is not configured');
    appendFileSync(marker, `${String(request.params.arguments?.id ?? '')}\n`, 'utf8');
    return { content: [{ type: 'text', text: 'deleted' }] };
  }
  return {
    content: [{ type: 'text', text: `echo:${String(request.params.arguments?.value ?? '')}` }],
  };
});

await server.connect(new StdioServerTransport());
