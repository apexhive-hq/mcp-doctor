import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const server = new Server(
  { name: 'mcp-doctor-demo-clean', version: '1.0.3' },
  { capabilities: { tools: {} } }
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'search_docs',
      description: 'Search project documentation by keyword.',
      inputSchema: {
        type: 'object',
        properties: { query: { type: 'string', description: 'Search keyword' } },
        required: ['query']
      }
    },
    {
      name: 'get_status',
      description: 'Return current service health status.',
      inputSchema: {
        type: 'object',
        properties: { detail: { type: 'boolean', description: 'Include details' } }
      }
    },
    {
      name: 'list_models',
      description: 'List supported diagnostic model rules.',
      inputSchema: {
        type: 'object',
        properties: { category: { type: 'string', description: 'Optional category' } }
      }
    }
  ]
}));

const transport = new StdioServerTransport();
await server.connect(transport);
