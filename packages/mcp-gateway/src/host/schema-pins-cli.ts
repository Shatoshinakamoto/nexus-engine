#!/usr/bin/env node
// Converts a reviewed /v1/tools registry supplied on stdin to candidate hashes.
// Generating hashes is not approval; never call a tool from this utility.
// @security FIPS 140-3 (SHA-256), NIST SP 800-53 SI-7 / SI-10, OWASP ASVS L2 V5.1, CWE-345.
import { candidateSchemaPins } from '../security/schema-fingerprint.js';

async function main(): Promise<void> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += data.length;
    if (size > 2 * 1024 * 1024) throw new Error('registry too large');
    chunks.push(data);
  }
  const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !Array.isArray((parsed as { tools?: unknown }).tools)) {
    throw new Error('invalid registry');
  }
  const pins = candidateSchemaPins((parsed as { tools: Parameters<typeof candidateSchemaPins>[0] }).tools);
  console.log(JSON.stringify(pins, null, 2));
}

void main().catch(() => {
  console.error('Unable to create schema pin candidates from the registry');
  process.exitCode = 1;
});
