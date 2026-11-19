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
  .description('Run comparative baseline benchmark (Vanilla vs NEXUS-CT vs Track 2)')
  .option('-m, --mode <mode>', 'Benchmark mode: mock or live', 'mock')
  .option('-o, --output <file>', 'Path to write structured JSON benchmark report')
  .action(async (options) => {
    await executeBenchmark(options);
  });

program.parseAsync(process.argv).catch((err) => {
  console.error('Fatal CLI Error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
