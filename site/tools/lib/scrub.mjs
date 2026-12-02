/**
 * File: site/tools/lib/scrub.mjs
 * Purpose: Deterministic public-output privacy and secret scrubber shared by
 *          the Benchmarks and TestHistory site generators. Ensures that text
 *          extracted from repository benchmark logs, JSON reports and
 *          HistoryTest manifests never leaks personal identifiers, host names,
 *          local filesystem paths or credentials into public HTML or JSON.
 *
 * Inputs:  arbitrary UTF-8 string read from repository files.
 * Outputs: scrubbed UTF-8 string that passes `site/tools/check.mjs` SCRUB rules.
 *
 * Trust boundary: repository logs and HistoryTest records may include developer
 *          workstation paths, local usernames, RFC1918 LAN addresses, or tool
 *          ticket IDs. Every extracted string MUST pass through `scrubText`
 *          before entering HTML or JSON emitted into `site/`.
 *
 * Security controls:
 *   - CWE-200 / CWE-532 (information exposure): strips emails, workstation host
 *     names, local Windows/Unix user paths, RFC1918 private IPs, private key
 *     blocks, bearer/API/GitHub/AWS/Slack tokens, and vendor ticket UUIDs.
 *   - CWE-1333 (ReDoS): linear non-backtracking regular expressions only.
 *
 * Dependencies: none (Node standard library only).
 */

const ALLOWED_EMAILS = [
  /^noreply@/i,
  /@example\.(com|org|net)$/i,
  /@users\.noreply\.github\.com$/i,
  /^git@github\.com$/i,
  /^release@nexusengine\.dev$/i,
  /\.(png|jpg|svg|js|css|json)$/i,
  /^[0-9a-f]+@[0-9a-z.:-]+$/i,
  /@(v?\d|latest|sha256)/i,
  /^support@(anthropic|github)\.com$/i,
];

const ALLOWED_HOME_USERS = new Set([
  'user', 'me', 'you', 'alice', 'bob', 'name', 'nexus', 'runner',
  'username', 'USER', 'linuxbrew', 'vscode', 'node', 'ubuntu', 'Public',
]);

/**
 * Scrub sensitive host, path, email and credential patterns from public text.
 * @param {string} raw
 * @returns {string}
 */
export function scrubText(raw) {
  if (!raw) return '';
  let out = String(raw).replace(/\r\n/g, '\n');

  // SECURITY: redact private key blocks first (CWE-200).
  out = out.replace(/-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+-----/g, '[REDACTED_PRIVATE_KEY]');
  out = out.replace(/-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]');

  // SECURITY: redact tokens and API keys (CWE-532).
  out = out.replace(/\bgh[pousr]_[A-Za-z0-9]{30,}\b/g, '[REDACTED_GH_TOKEN]');
  out = out.replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]');
  out = out.replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, '[REDACTED_SLACK_TOKEN]');
  out = out.replace(/Bearer [A-Za-z0-9._~+/-]{40,}/g, 'Bearer [REDACTED_TOKEN]');
  out = out.replace(/\b(?:sk|pk|rk)-[A-Za-z0-9_-]{24,}\b/g, (m) => (/^sk-(ant-)?x+$/i.test(m) || /^sk-(your|test|example|local|nexus)/i.test(m) ? m : '[REDACTED_API_KEY]'));

  // SECURITY: redact owner workstation name and vendor ticket UUIDs (CWE-200).
  out = out.replace(/\bSatoshiNakamoto\b/g, '<workstation>');
  out = out.replace(/submission `?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`?/gi, 'a submission (id redacted)');

  // SECURITY: normalise local Windows and Unix home paths (CWE-200).
  out = out.replace(/([A-Z]:\\Users\\)([A-Za-z0-9._-]+)/g, (_m, pre, user) => (ALLOWED_HOME_USERS.has(user) ? `${pre}${user}` : `${pre}user`));
  out = out.replace(/(\/(?:home|Users)\/)([A-Za-z][A-Za-z0-9._-]+)/g, (_m, pre, user) => (ALLOWED_HOME_USERS.has(user) ? `${pre}${user}` : `${pre}user`));

  // SECURITY: redact non-example RFC1918 private network addresses (CWE-200).
  out = out.replace(/\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g, (ip) => {
    if (/^10\.20\.0\.1[25]$/.test(ip) || /^192\.168\.[01]\.\d+$/.test(ip) || /^10\.0\.0\.\d+$/.test(ip)) return ip;
    return '<private-ip>';
  });

  // SECURITY: redact non-allowlisted email addresses (CWE-200).
  out = out.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, (mail) => (
    ALLOWED_EMAILS.some((re) => re.test(mail)) ? mail : '<redacted-email>'
  ));

  return out;
}
