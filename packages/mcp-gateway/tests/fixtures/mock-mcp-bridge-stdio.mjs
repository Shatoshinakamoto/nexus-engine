import { appendFileSync } from 'node:fs';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const server = new Server(
  { name: 'nexus-proxy-bridge-fixture', version: '1.0.0' },
  { capabilities: { tools: {} } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [{
    name: 'echo_read',
    description: 'Read and echo a bridge test value',
    inputSchema: {
      type: 'object',
      properties: { value: { type: 'string' } },
      required: ['value'],
    },
  }, {
    name: 'dangerous_delete',
    description: 'Delete a record and mark that the fixture executed the mutation',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string' } },
      required: ['id'],
    },
  }],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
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
