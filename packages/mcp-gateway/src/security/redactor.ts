// =============================================================================
// File: packages/mcp-gateway/src/security/redactor.ts
// Purpose: High-assurance secret and credential redaction engine for MCP tool calls,
//          arguments, and outputs (`F-11`, `F-20`).
// Inputs: Strings, arbitrary JSON structures, or tool parameter maps.
// Outputs: Sanitized data with secrets replaced by secure audit placeholders.
// Trust Boundaries:
//   - Untrusted model prompts, third-party MCP payloads, and tool logs.
// Security Controls:
//   - CWE-532 (Information Exposure Through Log Files) & NIST SP 800-53 IA-9:
//     Redacts API keys, bearer tokens, passwords, private keys, and session tokens.
//   - OWASP ASVS L2 V8.3: Sanitizes sensitive credentials before persistence/logging.
// Dependencies: None (standard RegExp and recursive string transformation).
// =============================================================================

/**
 * Secret redaction rules with explicit security categories.
 */
interface RedactionRule {
  name: string;
  pattern: RegExp;
  replacement: string;
}

const REDACTION_RULES: RedactionRule[] = [
  // SECURITY: Redact private key PEM blocks (CWE-312, CWE-532)
  {
    name: 'PrivateKeyPEM',
    pattern: /-----BEGIN\s+([A-Z\s]+)?PRIVATE\s+KEY-----[\s\S]*?-----END\s+([A-Z\s]+)?PRIVATE\s+KEY-----/gi,
    replacement: '[REDACTED_PRIVATE_KEY]',
  },
  // SECURITY: Redact Bearer tokens in Authorization headers / strings (CWE-532, RFC 6750)
  {
    name: 'BearerToken',
    pattern: /Bearer\s+[A-Za-z0-9\-_.~+/]+=*/gi,
    replacement: 'Bearer [REDACTED_TOKEN]',
  },
  // SECURITY: Redact JWT tokens (eyJ...)
  {
    name: 'JwtToken',
    pattern: /\beyJ[A-Za-z0-9_\-=]+\.[A-Za-z0-9_\-=]+(?:\.[A-Za-z0-9_\-./+=]+)?\b/gi,
    replacement: '[REDACTED_JWT]',
  },
  // SECURITY: Redact OpenAI / Anthropic / Live style API keys (sk-...)
  {
    name: 'SkPrefixApiKey',
    pattern: /\b(?:sk-[a-zA-Z0-9_\-]{8,}|sk-ant-[a-zA-Z0-9_\-]{8,}|sk-live-[a-zA-Z0-9_\-]{8,})\b/gi,
    replacement: '[REDACTED_API_KEY]',
  },
  // SECURITY: Redact URL userinfo credentials (https://user:pass@host) (CWE-532)
  {
    name: 'UrlUserinfoCredentials',
    pattern: /(https?:\/\/)([^:@/\s]+):([^@/\s]+)@/gi,
    replacement: '$1[REDACTED]:[REDACTED]@',
  },
  // SECURITY: Redact GitHub tokens (ghp_..., github_pat_..., etc.)
  {
    name: 'GitHubToken',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,})\b/gi,
    replacement: '[REDACTED_TOKEN]',
  },
  // SECURITY: Redact Slack tokens (xoxb-, xoxp-, xoxa-, xoxr-, xoxs-)
  {
    name: 'SlackToken',
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    replacement: '[REDACTED_TOKEN]',
  },
  // SECURITY: Redact AWS access keys (CWE-532)
  {
    name: 'AwsAccessKey',
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED_AWS_KEY]',
  },
  // SECURITY: Redact password / secret / token in unquoted key=val pairs or query params
  {
    name: 'UnquotedKeyValueSecret',
    pattern: /\b([a-zA-Z0-9_]*(?:password|passwd|secret|token|api[_-]?key))\s*=\s*([^\s,;&#]+)/gi,
    replacement: '$1=[REDACTED_SECRET]',
  },
  // SECURITY: Redact password fields in key-value pairs or JSON (CWE-532)
  {
    name: 'PasswordField',
    pattern: /(["']?(?:password|passwd|secret|client_secret)["']?\s*[:=]\s*["'])([^"'\r\n]+)(["'])/gi,
    replacement: '$1[REDACTED_SECRET]$3',
  },
  // SECURITY: Redact generic api_key / apikey / auth_token fields
  {
    name: 'ApiKeyField',
    pattern: /(["']?(?:api[_-]?key|access[_-]?token|auth[_-]?token)["']?\s*[:=]\s*["'])([^"'\r\n]+)(["'])/gi,
    replacement: '$1[REDACTED_API_KEY]$3',
  },
];

/**
 * SecretRedactor provides deterministic scrubbing of sensitive credentials.
 */
export class SecretRedactor {
  /**
   * Redacts sensitive secrets from a string.
   *
   * @param input Raw text potentially containing credentials.
   * @returns Sanitized text with redacted placeholders.
   *
   * @security Prevents credentials from leaking into SQLite or logs (CWE-532).
   */
  public static redactString(input: string): string {
    if (!input || typeof input !== 'string') {
      return input;
    }

    let sanitized = input;
    for (const rule of REDACTION_RULES) {
      // SECURITY: Replace matched credential pattern with safe replacement placeholder
      sanitized = sanitized.replace(rule.pattern, rule.replacement);
    }
    return sanitized;
  }

  /**
   * Recursively traverses and redacts secrets from any JSON-serializable object or array.
   *
   * @param data Arbitrary object, array, or primitive.
   * @returns Deep copy with all string fields sanitized.
   */
  public static redactObject<T>(data: T): T {
    if (data === null || data === undefined) {
      return data;
    }

    if (typeof data === 'string') {
      return this.redactString(data) as unknown as T;
    }

    if (Array.isArray(data)) {
      return data.map((item) => this.redactObject(item)) as unknown as T;
    }

    if (typeof data === 'object') {
      const result: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(data as Record<string, unknown>)) {
        // SECURITY: Check if key itself indicates a sensitive field (CWE-532)
        const isSensitiveKey = /^(password|secret|token|api[_-]?key|access[_-]?token|private[_-]?key)$/i.test(key);
        if (isSensitiveKey && typeof value === 'string') {
          result[key] = '[REDACTED_CREDENTIAL]';
        } else {
          result[key] = this.redactObject(value);
        }
      }
      return result as T;
    }

    return data;
  }
}
