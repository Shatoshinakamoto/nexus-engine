/**
 * File: claude-ui/src/shared/redact.ts
 * Purpose: Removes secrets and personal details from text before it leaves the app in a diagnostics bundle or
 *          an exported log (pattern from TandemForge's debug log). Mirrored in Rust by `core/src/redact.rs`.
 * Inputs: arbitrary log/diagnostic text. Outputs: the same text with sensitive spans replaced by markers.
 * Security: CWE-532 (sensitive data in logs), CWE-200 (exposure), NIST AU-9 (protection of audit information).
 *          Patterns are simple, linear-time regular expressions without nested quantifiers (CWE-1333 ReDoS).
 *          Redaction is best effort: diagnostics also leave out prompts and chat content entirely.
 * Dependencies: none.
 */

const RULES: [RegExp, string][] = [
  // Bearer / basic auth headers.
  [/\b(authorization\s*[:=]\s*)(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1[REDACTED]"],
  // Well-known token prefixes (OpenAI/Anthropic, Hugging Face, GitHub, Slack, AWS access key ids).
  [/\b(?:sk-(?:ant-)?[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abpr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b/g, "[REDACTED_TOKEN]"],
  // key=value pairs whose name says secret.
  [/\b((?:api[_-]?key|token|secret|password|passwd)\s*[:=]\s*)["']?[^\s"',;]{4,}/gi, "$1[REDACTED]"],
  // Email addresses.
  [/\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g, "[REDACTED_EMAIL]"],
  // User names in home folder paths (Linux, macOS, Windows).
  [/(\/home\/|\/Users\/|[A-Za-z]:\\Users\\)[^/\\\s]+/g, "$1[USER]"],
  // Private IPv4 ranges (10/8, 172.16/12, 192.168/16).
  [/\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b/g, "[PRIVATE_IP]"],
];

/** Returns `text` with every rule applied. */
export function redact(text: string): string {
  let out = String(text);
  for (const [pattern, replacement] of RULES) out = out.replace(pattern, replacement);
  return out;
}
