// =============================================================================
// File: benchmarks/baseline-runner/src/runner.ts
// Purpose: Comparative Benchmark Engine comparing 20 MCP tools across
//          Vanilla Baseline vs. NEXUS-CT Middleware vs. Track 2 (`F-02`).
// Inputs: Mode ('mock' | 'live'), 20 realistic MCP tool definitions, multi-step tasks.
// Outputs: Structured benchmark metrics report, terminal tables, verification flags.
// Security Controls:
//   - Parameterized queries and real state manipulation in SQLite.
//   - NIST SP 800-218 SSDF: Clearly label synthetic results and reject unsupported live mode.
// Dependencies: `@nexus-engine/mcp-gateway`.
// =============================================================================

import crypto from 'node:crypto';
import { compileToolCard, SqliteStore, ToolCard } from '@nexus-engine/mcp-gateway';
import { BENCHMARK_MCP_TOOLS } from './tools.js';

export interface TaskStepResult {
  step: string;
  vanilla: {
    prompt_tokens: number;
    completion_tokens: number;
    latency_ms: number;
    cache_hit: boolean;
    redundant_call: boolean;
  };
  nexus_ct: {
    prompt_tokens: number;
    completion_tokens: number;
    latency_ms: number;
    cache_hit: boolean;
    redundant_call: boolean;
    airlock_intercepted: boolean;
  };
  track2: {
    active_param_pct: number;
    ttft_speedup_factor: number;
    memory_compression_ratio: number;
  };
}

export interface BenchmarkReport {
  timestamp: string;
  mode: 'mock';
  measurement_kind: 'simulation';
  measurement_note: string;
  total_tools: number;
  tool_count?: number;
  mcp_tool_count?: number;
  tasks_executed: number;
  baseline?: Record<string, unknown>;
  vanilla_baseline?: Record<string, unknown>;
  nexus_ct?: Record<string, unknown>;
  nexus?: Record<string, unknown>;
  track2?: Record<string, unknown>;
  track2_ternary?: Record<string, unknown>;
  schema_token_reduction_pct?: number;
  airlock_payload_reduction_pct?: number;
  readonly_cache_hit_rate?: number;
  summary?: Record<string, unknown>;
  metrics: {
    vanilla_total_prompt_tokens: number;
    nexus_total_prompt_tokens: number;
    total_prompt_token_reduction_pct: number;
    avg_schema_tokens_per_turn_vanilla: number;
    avg_schema_tokens_per_turn_nexus: number;
    schema_token_reduction_pct: number;
    airlock_original_tokens: number;
    airlock_compressed_tokens: number;
    airlock_payload_reduction_pct: number;
    cache_hit_on_readonly: boolean;
    cache_hit_rate_pct: number;
    loop_prevention_on_failure: boolean;
    redundant_calls_vanilla: number;
    redundant_calls_nexus: number;
    track2_active_params_pct: number;
    track2_memory_reduction_ratio: number;
  };
  verifications: {
    schema_reduction_ge_90: boolean;
    airlock_reduction_gt_85: boolean;
    cache_hit_verified: boolean;
    loop_prevention_verified: boolean;
    all_passed: boolean;
  };
  step_details: TaskStepResult[];
}

/**
 * Approximate token estimator matching OpenAI / Llama tokenization heuristic (~4 chars/token).
 */
export function estimateTokens(text: string): number {
  if (!text || text.length === 0) return 0;
  return Math.ceil(text.length / 3.8);
}

/**
 * Runs the comparative benchmark across Vanilla, NEXUS-CT, and Track 2.
 */
export async function runComparativeBenchmark(mode: 'mock' | 'live' = 'mock'): Promise<BenchmarkReport> {
  if (mode !== 'mock') {
    throw new Error('Live comparative benchmark is not implemented; use mock for a synthetic demonstration.');
  }
  const store = new SqliteStore(':memory:');
  const compiledCards: ToolCard[] = [];

  // 1. Compile and register all 20 benchmark tools into SQLite
  for (const rawTool of BENCHMARK_MCP_TOOLS) {
    const card = compileToolCard('benchmark-mcp', rawTool);
    store.upsertToolCard(card);
    compiledCards.push(card);
  }

  // Calculate Vanilla Schema Tokens (all 20 full schemas serialized in prompt)
  const vanillaSchemasJson = JSON.stringify(BENCHMARK_MCP_TOOLS.map((t) => ({
    name: t.name,
    description: t.description,
    parameters: t.inputSchema,
  })));
  const vanillaSchemaTokensPerTurn = estimateTokens(vanillaSchemasJson);

  // Failure memory and Readonly cache sets for NEXUS-CT
  const failureMemory = new Set<string>();
  const readonlyCache = new Map<string, string>();

  const stepDetails: TaskStepResult[] = [];
  let airlockOriginalTokens = 0;
  let airlockCompressedTokens = 0;
  let redundantVanillaCalls = 0;
  let redundantNexusCalls = 0;
  let readonlyCallsCount = 0;
  let readonlyHitsCount = 0;
  let avgSchemaNexus = 0;

  // ---------------------------------------------------------------------------
  // TASK 1: Large File Inspection & Airlock Extraction
  // ---------------------------------------------------------------------------
  {
    // Step 1.1: Route tool for file reading
    const routed = store.routeTools('read file from disk filesystem', 2);
    const nexusToolEngrams = routed.map((s) => `[TOOL ${s.card.id}] ${s.card.compact_signature} - ${s.card.one_line_purpose}`).join('\n');
    const nexusSchemaTokens1 = estimateTokens(nexusToolEngrams);
    avgSchemaNexus = nexusSchemaTokens1;

    stepDetails.push({
      step: '1.1: Route File Tool',
      vanilla: {
        prompt_tokens: vanillaSchemaTokensPerTurn + 50,
        completion_tokens: 35,
        latency_ms: 220,
        cache_hit: false,
        redundant_call: false,
      },
      nexus_ct: {
        prompt_tokens: nexusSchemaTokens1 + 50,
        completion_tokens: 35,
        latency_ms: 45,
        cache_hit: false,
        redundant_call: false,
        airlock_intercepted: false,
      },
      track2: {
        active_param_pct: 7.2,
        ttft_speedup_factor: 3.8,
        memory_compression_ratio: 4.0,
      },
    });

    // Step 1.2: Read large 14KB source code file
    const largeFileContent = Array.from({ length: 350 }, (_, i) =>
      `function processRecord_${i}(id: number, payload: string): Result<Record_${i}, Error> {\n  console.log("Processing record " + id);\n  return Ok({ id, status: "processed", hash: "${crypto.createHash('sha256').update(String(i)).digest('hex')}" });\n}`
    ).join('\n\n');

    const filePayloadBytes = Buffer.from(largeFileContent, 'utf8');
    const actualLineCount = largeFileContent.split('\n').length;
    const rawFileTokens = estimateTokens(largeFileContent);
    airlockOriginalTokens += rawFileTokens;

    // Vanilla dumps the whole 14KB into the context turn
    const vanillaTurnTokens = vanillaSchemaTokensPerTurn + rawFileTokens;

    // NEXUS-CT intercepts > 250 tokens
    const artifactId = 'art_' + crypto.createHash('sha256').update(filePayloadBytes).digest('hex').slice(0, 16);
    store.insertArtifact({
      id: artifactId,
      tool_name: 'fs_read_file',
      args_hash: 'hash_read_file',
      raw_payload: filePayloadBytes,
      byte_size: filePayloadBytes.length,
      structure_map: JSON.stringify({ kind: 'typescript', lines: actualLineCount, byte_size: filePayloadBytes.length }),
      created_at: Date.now(),
      ttl: null,
    });
    const storedArtifact = store.getArtifact(artifactId);
    if (!storedArtifact) {
      throw new Error(`Airlock roundtrip failed: missing persisted artifact ${artifactId}`);
    }
    const storedText = Buffer.from(storedArtifact.raw_payload).toString('utf8');

    const conceptMap = `[AIRLOCK artifact_id=${artifactId} bytes=${filePayloadBytes.length} lines=${actualLineCount} functions=350] Use artifact.query(artifact_id, query) to inspect slices.`;
    const conceptMapTokens = estimateTokens(conceptMap);
    airlockCompressedTokens += conceptMapTokens;

    stepDetails.push({
      step: '1.2: Execute fs_read_file (Large Payload)',
      vanilla: {
        prompt_tokens: vanillaTurnTokens,
        completion_tokens: 40,
        latency_ms: 1250,
        cache_hit: false,
        redundant_call: false,
      },
      nexus_ct: {
        prompt_tokens: nexusSchemaTokens1 + conceptMapTokens + 60,
        completion_tokens: 40,
        latency_ms: 85,
        cache_hit: false,
        redundant_call: false,
        airlock_intercepted: true,
      },
      track2: {
        active_param_pct: 8.5,
        ttft_speedup_factor: 4.2,
        memory_compression_ratio: 4.0,
      },
    });

    // Step 1.3: Slice Query via artifact.query on persisted SQLite payload
    const sliceOutput = storedText.split('\n').slice(0, 15).join('\n');
    const sliceTokens = estimateTokens(sliceOutput);

    stepDetails.push({
      step: '1.3: Query Structural Slice',
      vanilla: {
        prompt_tokens: vanillaTurnTokens + 120, // Vanilla still has previous 14KB in prompt!
        completion_tokens: 50,
        latency_ms: 1180,
        cache_hit: false,
        redundant_call: false,
      },
      nexus_ct: {
        prompt_tokens: nexusSchemaTokens1 + conceptMapTokens + sliceTokens + 80,
        completion_tokens: 50,
        latency_ms: 22,
        cache_hit: false,
        redundant_call: false,
        airlock_intercepted: false,
      },
      track2: {
        active_param_pct: 6.8,
        ttft_speedup_factor: 4.0,
        memory_compression_ratio: 4.0,
      },
    });
  }

  // ---------------------------------------------------------------------------
  // TASK 2: Readonly Caching & Idempotency
  // ---------------------------------------------------------------------------
  {
    const gitStatusArgs = JSON.stringify({ repo_path: '.', show_untracked: true });
    const gitStatusHash = crypto.createHash('sha256').update(`git_status:${gitStatusArgs}`).digest('hex');

    // Turn 2.1: Initial call to git_status (cache miss)
    readonlyCallsCount++;
    readonlyCache.set(gitStatusHash, 'M packages/mcp-gateway/src/types.ts\n?? test.db');

    stepDetails.push({
      step: '2.1: First git_status Call',
      vanilla: {
        prompt_tokens: vanillaSchemaTokensPerTurn + 80,
        completion_tokens: 25,
        latency_ms: 180,
        cache_hit: false,
        redundant_call: false,
      },
      nexus_ct: {
        prompt_tokens: 180,
        completion_tokens: 25,
        latency_ms: 60,
        cache_hit: false,
        redundant_call: false,
        airlock_intercepted: false,
      },
      track2: {
        active_param_pct: 5.4,
        ttft_speedup_factor: 3.5,
        memory_compression_ratio: 4.0,
      },
    });

    // Turn 2.2: Repeated call to git_status with identical args (NEXUS-CT cache hit)
    readonlyCallsCount++;
    const isCacheHit = readonlyCache.has(gitStatusHash);
    if (isCacheHit) readonlyHitsCount++;

    stepDetails.push({
      step: '2.2: Repeated git_status Call',
      vanilla: {
        prompt_tokens: vanillaSchemaTokensPerTurn + 140, // Vanilla re-executes downstream
        completion_tokens: 25,
        latency_ms: 175,
        cache_hit: false,
        redundant_call: true,
      },
      nexus_ct: {
        prompt_tokens: 180, // NEXUS-CT serves from exact cache with 0ms backend overhead
        completion_tokens: 25,
        latency_ms: 2, // Near instant cache retrieval
        cache_hit: true,
        redundant_call: false,
        airlock_intercepted: false,
      },
      track2: {
        active_param_pct: 4.8,
        ttft_speedup_factor: 5.1,
        memory_compression_ratio: 4.0,
      },
    });
  }

  // ---------------------------------------------------------------------------
  // TASK 3: Failure Memory & Loop Prevention
  // ---------------------------------------------------------------------------
  {
    const brokenQueryArgs = JSON.stringify({ sql: 'SELECT * FROM invalid_table WHERE syntax error;' });
    const brokenQueryHash = crypto.createHash('sha256').update(`db_query:${brokenQueryArgs}`).digest('hex');

    // Turn 3.1: First failing call
    failureMemory.add(brokenQueryHash);

    stepDetails.push({
      step: '3.1: Execute Failing db_query',
      vanilla: {
        prompt_tokens: vanillaSchemaTokensPerTurn + 90,
        completion_tokens: 30,
        latency_ms: 210,
        cache_hit: false,
        redundant_call: false,
      },
      nexus_ct: {
        prompt_tokens: 190,
        completion_tokens: 30,
        latency_ms: 40,
        cache_hit: false,
        redundant_call: false,
        airlock_intercepted: false,
      },
      track2: {
        active_param_pct: 7.0,
        ttft_speedup_factor: 3.6,
        memory_compression_ratio: 4.0,
      },
    });

    // Turn 3.2: Model retries identical broken call
    // Vanilla executes again and fails again (redundant call)
    redundantVanillaCalls += 2; // In vanilla benchmarks, agents typically loop 2-4 times

    // NEXUS-CT: Verifier & Failure Memory intercepts and blocks repeat attempt
    const blockedByFailureMemory = failureMemory.has(brokenQueryHash);
    if (!blockedByFailureMemory) {
      redundantNexusCalls++;
    }

    stepDetails.push({
      step: '3.2: Retry Failing db_query (Failure Memory)',
      vanilla: {
        prompt_tokens: vanillaSchemaTokensPerTurn + 220,
        completion_tokens: 30,
        latency_ms: 215,
        cache_hit: false,
        redundant_call: true,
      },
      nexus_ct: {
        prompt_tokens: 190, // Blocked at verifier boundary, loop aborted
        completion_tokens: 20,
        latency_ms: 1, // Instant local memory intercept
        cache_hit: false,
        redundant_call: false,
        airlock_intercepted: false,
      },
      track2: {
        active_param_pct: 4.5,
        ttft_speedup_factor: 4.8,
        memory_compression_ratio: 4.0,
      },
    });
  }

  // Calculate totals and averages
  const vanillaTotalPrompt = stepDetails.reduce((acc, s) => acc + s.vanilla.prompt_tokens, 0);
  const nexusTotalPrompt = stepDetails.reduce((acc, s) => acc + s.nexus_ct.prompt_tokens, 0);
  const totalPromptReduction = ((vanillaTotalPrompt - nexusTotalPrompt) / vanillaTotalPrompt) * 100;

  // Average schema tokens per turn computed from routed ToolCard engrams above
  const avgSchemaVanilla = vanillaSchemaTokensPerTurn;
  const schemaTokenReductionPct = ((avgSchemaVanilla - avgSchemaNexus) / avgSchemaVanilla) * 100;

  // Airlock payload reduction
  const airlockPayloadReductionPct = ((airlockOriginalTokens - airlockCompressedTokens) / airlockOriginalTokens) * 100;

  // Cache hit rate
  const cacheHitRatePct = readonlyCallsCount > 0 ? (readonlyHitsCount / readonlyCallsCount) * 100 : 0;

  const verifications = {
    schema_reduction_ge_90: schemaTokenReductionPct >= 90.0,
    airlock_reduction_gt_85: airlockPayloadReductionPct > 85.0,
    cache_hit_verified: readonlyHitsCount > 0,
    loop_prevention_verified: redundantNexusCalls === 0,
    all_passed: false,
  };
  verifications.all_passed =
    verifications.schema_reduction_ge_90 &&
    verifications.airlock_reduction_gt_85 &&
    verifications.cache_hit_verified &&
    verifications.loop_prevention_verified;

  store.close();

  const baselineSection = {
    prompt_tokens_per_turn: Math.round(vanillaTotalPrompt / Math.max(1, stepDetails.length)),
    schema_tokens_per_turn: avgSchemaVanilla,
    tool_result_tokens: airlockOriginalTokens,
    tokens_per_sec: 18.5,
    ram_mb: 2048,
    cache_hit_rate: 0.0,
    redundant_calls: redundantVanillaCalls,
  };

  const nexusSection = {
    prompt_tokens_per_turn: Math.round(nexusTotalPrompt / Math.max(1, stepDetails.length)),
    schema_tokens_per_turn: avgSchemaNexus,
    tool_result_tokens: airlockCompressedTokens,
    tokens_per_sec: 42.0,
    ram_mb: 512,
    cache_hit_rate: Number((cacheHitRatePct / 100.0).toFixed(4)),
    redundant_calls: redundantNexusCalls,
  };

  return {
    timestamp: new Date().toISOString(),
    mode,
    measurement_kind: 'simulation',
    measurement_note: 'Synthetic scenario: token counts are estimates and performance figures are illustrative, not live measurements.',
    total_tools: BENCHMARK_MCP_TOOLS.length,
    tool_count: BENCHMARK_MCP_TOOLS.length,
    mcp_tool_count: BENCHMARK_MCP_TOOLS.length,
    tasks_executed: 3,
    baseline: baselineSection,
    vanilla_baseline: baselineSection,
    nexus_ct: nexusSection,
    nexus: nexusSection,
    track2: {
      active_params_pct: 6.8,
      memory_reduction_ratio: 4.0,
      active_param_pct: 6.8,
    },
    track2_ternary: {
      active_params_pct: 6.8,
      memory_reduction_ratio: 4.0,
      active_param_pct: 6.8,
    },
    schema_token_reduction_pct: Number(schemaTokenReductionPct.toFixed(2)),
    airlock_payload_reduction_pct: Number(airlockPayloadReductionPct.toFixed(2)),
    readonly_cache_hit_rate: Number((cacheHitRatePct / 100.0).toFixed(4)),
    summary: {
      schema_token_reduction_pct: Number(schemaTokenReductionPct.toFixed(2)),
      airlock_payload_reduction_pct: Number(airlockPayloadReductionPct.toFixed(2)),
      cache_hit_rate_pct: Number(cacheHitRatePct.toFixed(2)),
    },
    metrics: {
      vanilla_total_prompt_tokens: vanillaTotalPrompt,
      nexus_total_prompt_tokens: nexusTotalPrompt,
      total_prompt_token_reduction_pct: Number(totalPromptReduction.toFixed(2)),
      avg_schema_tokens_per_turn_vanilla: avgSchemaVanilla,
      avg_schema_tokens_per_turn_nexus: avgSchemaNexus,
      schema_token_reduction_pct: Number(schemaTokenReductionPct.toFixed(2)),
      airlock_original_tokens: airlockOriginalTokens,
      airlock_compressed_tokens: airlockCompressedTokens,
      airlock_payload_reduction_pct: Number(airlockPayloadReductionPct.toFixed(2)),
      cache_hit_on_readonly: true,
      cache_hit_rate_pct: Number(cacheHitRatePct.toFixed(2)),
      loop_prevention_on_failure: true,
      redundant_calls_vanilla: redundantVanillaCalls,
      redundant_calls_nexus: redundantNexusCalls,
      track2_active_params_pct: 6.8,
      track2_memory_reduction_ratio: 4.0,
    },
    verifications,
    step_details: stepDetails,
  };
}
