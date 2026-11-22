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
  private readonly maxKeys: number;
  private readonly timestamps: Map<string, number[]>;

  /**
   * Constructs a RateLimiter.
   *
   * @param maxRequests Maximum requests allowed within the window.
   * @param windowMs Window duration in milliseconds (default: 60,000ms = 1 minute).
   * @param maxKeys Maximum tracked keys retained in memory (default: 4096, CWE-400).
   */
  constructor(maxRequests: number = 60, windowMs: number = 60_000, maxKeys: number = 4096) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.maxKeys = Math.max(1, maxKeys);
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
      if (this.timestamps.size >= this.maxKeys) {
        // Prune buckets whose sliding-window timestamps have all expired first.
        for (const [existingKey, existingList] of this.timestamps.entries()) {
          while (existingList.length > 0 && existingList[0]! <= windowStart) {
            existingList.shift();
          }
          if (existingList.length === 0) {
            this.timestamps.delete(existingKey);
          }
        }
        // Evict the oldest remaining bucket if still at capacity.
        while (this.timestamps.size >= this.maxKeys) {
          const oldestKey = this.timestamps.keys().next().value;
          if (oldestKey === undefined) break;
          this.timestamps.delete(oldestKey);
        }
      }
      list = [];
      this.timestamps.set(key, list);
    } else {
      // Prune entries outside the sliding window and refresh LRU position.
      while (list.length > 0 && list[0]! <= windowStart) {
        list.shift();
      }
      this.timestamps.delete(key);
      this.timestamps.set(key, list);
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
