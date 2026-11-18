// =============================================================================
// File: packages/mcp-gateway/src/security/rate-limiter.ts
// Purpose: Sliding-window rate limiter for MCP server and tool executions (`F-11`).
// Inputs: Key identifiers (e.g. server_name or server_name:tool_name).
// Outputs: Boolean decision (allowed / blocked) and retry metadata.
// Trust Boundaries:
//   - High-frequency tool call loops or denial-of-service attempts.
// Security Controls:
//   - CWE-400 (Uncontrolled Resource Consumption) & CWE-770:
//     Enforces configurable throughput ceilings per server and tool.
//   - NIST SP 800-53 SC-5: Denial-of-service protection.
// Dependencies: None (pure in-memory sliding window queue).
// =============================================================================

export interface RateLimitStatus {
  allowed: boolean;
  remaining: number;
  resetMs: number;
}

/**
 * Sliding-window in-memory rate limiter.
 */
export class RateLimiter {
  private readonly windowMs: number;
  private readonly maxRequests: number;
  private readonly timestamps: Map<string, number[]>;

  /**
   * Constructs a RateLimiter.
   *
   * @param maxRequests Maximum requests allowed within the window.
   * @param windowMs Window duration in milliseconds (default: 60,000ms = 1 minute).
   */
  constructor(maxRequests: number = 60, windowMs: number = 60_000) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.timestamps = new Map<string, number[]>();
  }

  /**
   * Checks and consumes a token for the given key.
   *
   * @param key Identifier for the rate-limiting bucket (e.g. server or tool id).
   * @param now Optional timestamp for testing.
   * @returns RateLimitStatus indicating if request is permitted.
   *
   * @security Enforces resource consumption boundaries (CWE-400).
   */
  public checkLimit(key: string, now: number = Date.now()): RateLimitStatus {
    if (this.maxRequests <= 0) {
      // 0 or negative means rate limiting is disabled
      return { allowed: true, remaining: Infinity, resetMs: 0 };
    }

    const windowStart = now - this.windowMs;
    let list = this.timestamps.get(key);

    if (!list) {
      list = [];
      this.timestamps.set(key, list);
    }

    // Prune entries outside the sliding window
    while (list.length > 0 && list[0]! <= windowStart) {
      list.shift();
    }

    if (list.length >= this.maxRequests) {
      // SECURITY: Ceiling exceeded, reject to protect downstream systems (CWE-400)
      const oldest = list[0] ?? now;
      const resetMs = Math.max(0, oldest + this.windowMs - now);
      return {
        allowed: false,
        remaining: 0,
        resetMs,
      };
    }

    // Record request timestamp
    list.push(now);

    return {
      allowed: true,
      remaining: this.maxRequests - list.length,
      resetMs: this.windowMs,
    };
  }

  /**
   * Clears state for testing or memory management.
   */
  public reset(): void {
    this.timestamps.clear();
  }
}
