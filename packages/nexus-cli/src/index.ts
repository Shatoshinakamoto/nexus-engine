#!/usr/bin/env node
// =============================================================================
// File: packages/nexus-cli/src/index.ts
// Purpose: Developer CLI for NEXUS Engine runtime, MCP tools, state, and benchmarks (`F-16`).
// Inputs: CLI arguments and flags.
// Outputs: Terminal logs, tables, JSON exports.
// Security Controls:
//   - CWE-20, NIST SP 800-53, OWASP ASVS L2: Strict argument validation and parsing with Commander.
//   - Parameterized SQLite access and loopback protection.
// =============================================================================

import { Command } from 'commander';
import { executeStatus } from './commands/status.js';
import { executeToolsRegister, executeToolsRoute } from './commands/tools.js';
import {
  executeRegistryGenerate,
  executeToolsAdd,
  executeToolsCatalog,
} from './commands/toolkits.js';
import { executeGraphInspect } from './commands/graph.js';
import { executeAirlockQuery } from './commands/airlock.js';
import { executeBenchmark } from './commands/benchmark.js';

const program = new Command();

program
  .name('nexus-cli')
  .description('NEXUS Engine Developer CLI: inspect state, manage MCP tools, query airlock, run benchmarks')
  .version('0.1.0');

// 1. Status
program
  .command('status')
  .description('Inspect persistent SQLite database counts and proxy health')
  .option('--db <path>', 'Path to SQLite database file')
  .option('--proxy-url <url>', 'URL of nexus-proxy service')
  .action(async (options) => {
    await executeStatus(options);
  });

// 2. Tools
const toolsCmd = program.command('tools').description('Manage and route MCP ToolCards');

toolsCmd
  .command('register')
  .description('Register MCP tool definitions from a JSON file into SQLite tool_cards')
  .requiredOption('-f, --file <file>', 'JSON file containing MCP tool definitions')
  .option('-s, --server <name>', 'Originating MCP server name', 'custom-server')
  .option('--db <path>', 'Path to SQLite database file')
  .action(async (options) => {
    await executeToolsRegister(options);
  });

toolsCmd
  .command('route')
  .description('Route tools via hybrid FTS5 BM25 + vector cosine similarity search')
  .requiredOption('-q, --query <text>', 'Natural language routing query')
  .option('-k, --top-k <n>', 'Number of top tools to retrieve', '5')
  .option('--db <path>', 'Path to SQLite database file')
  .action(async (options) => {
    await executeToolsRoute(options);
  });

toolsCmd
  .command('catalog')
  .description('Browse popular npx/uvx/npm/python/docker/binary MCP toolkits in the public registry')
  .option('-r, --runtime <runtime>', 'Filter by runtime (npx, uvx, npm, python, docker, binary)')
  .option('-q, --query <text>', 'Filter catalog by keyword or category')
  .option('--registry <path>', 'Path to mcp-toolkits.json manifest')
  .option('--json', 'Output JSON instead of formatted table')
  .action(async (options) => {
    await executeToolsCatalog(options);
  });

toolsCmd
  .command('add')
  .description('Add a popular preset or custom multi-runtime MCP toolkit (npx/uvx/npm/python/docker/binary)')
  .option('--preset <id>', 'Public catalog toolkit ID (e.g. filesystem, fetch-uvx, github-docker)')
  .option('-n, --name <server>', 'Safe MCP server name (letters, digits, _, -)')
  .option('-r, --runtime <runtime>', 'Runtime kind (npx, uvx, uv, npm, python, node, docker, binary)')
  .option('-c, --command <cmd>', 'Executable or launcher binary')
  .option('-a, --args <csv>', 'Comma-separated command arguments')
  .option('-e, --env <csv>', 'Comma-separated KEY=VALUE runtime environment variables')
  .option('--side-effect <level>', 'Default side-effect level (readonly, write, destructive)')
  .option('--register-sqlite', 'Also compile & register starter ToolCards in local SQLite store')
  .option('--db <path>', 'Path to SQLite database file')
  .option('--out-gateway <file>', 'Write NEXUS Gateway env JSON config to file')
  .option('--export-public <file>', 'Export PR-ready public registry entry JSON (env values stripped)')
  .option('--registry <path>', 'Path to mcp-toolkits.json manifest')
  .action(async (options) => {
    await executeToolsAdd(options);
  });

// 2b. Public Registry
const registryCmd = program.command('registry').description('Validate & generate public GitHub MCP/Quorum registry files');

registryCmd
  .command('generate')
  .description('Validate schemas and regenerate registry/README.md for GitHub browsing')
  .option('--check', 'Validate registry consistency without writing files')
  .option('--merge <file>', 'Merge custom toolkit or quorum JSON snippet before generating')
  .action(async (options) => {
    await executeRegistryGenerate(options);
  });

// 3. Graph
const graphCmd = program.command('graph').description('Inspect Task State Graph');

graphCmd
  .command('inspect')
  .description('Inspect task nodes, subgoals, facts, and directed edges')
  .option('-s, --session <id>', 'Filter by session ID')
  .option('--db <path>', 'Path to SQLite database file')
  .action(async (options) => {
    await executeGraphInspect(options);
  });

// 4. Airlock
const airlockCmd = program.command('airlock').description('Query Data Airlock raw artifacts');

airlockCmd
  .command('query')
  .description('Execute structural slice queries (lines:A-B, jsonpath:$.path, section:hdr, regex:pat)')
  .requiredOption('-a, --artifact-id <id>', 'Deterministic artifact SHA-256 ID')
  .requiredOption('-q, --query <q>', 'Query expression (lines:A-B, jsonpath:$.key, section:h, regex:p)')
  .option('--db <path>', 'Path to SQLite database file')
  .action(async (options) => {
    await executeAirlockQuery(options);
  });

// 5. Benchmark
program
  .command('benchmark')
  .description('Measure local HTTP inference endpoints, or explicitly run a synthetic demo')
  .option('-m, --mode <mode>', 'live (default) or mock (synthetic demo)', 'live')
  .option('-o, --output <file>', 'JSON report path (required for live mode)')
  .option('--endpoint <name,origin,model>', 'local endpoint; repeat for up to eight', (value: string, prior: string[]) => [...prior, value], [])
  .option('--prompt <text>', 'fixed user prompt (visible in command-line history)')
  .option('--prompt-stdin', 'read prompt from stdin instead of process arguments')
  .option('--expected <text>', 'optional exact-output check')
  .option('--tokens <n>', 'requested output token limit, 1–4096')
  .option('--seed <n>', 'requested generation seed')
  .option('--warmups <n>', 'warmups per endpoint, 0–5')
  .option('--repetitions <n>', 'measured requests per endpoint, 1–10')
  .option('--timeout <seconds>', 'socket operation timeout, not overall deadline')
  .option('--request-deadline <seconds>', 'optional wall-clock deadline per HTTP request')
  .option('--include-text', 'include prompt and generated outputs in report')
  .option('--require-stable-catalog', 'require matching server-reported catalog before/after; not identity proof')
  .option('--require-response-model', 'require response model names to match the request; not identity proof')
  .option('--overwrite', 'allow replacing an existing live report')
  .action(async (options) => {
    await executeBenchmark(options);
  });

program.parseAsync(process.argv).catch((err) => {
  console.error('Fatal CLI Error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
