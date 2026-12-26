// Contract-level validation for the transport-neutral NEXUS workflow schema.
// This validates structure only; DAG cycles, ownership, policy, lease expiry and
// state transitions remain runtime invariants and must be enforced by trusted code.
// Security references: NIST SP 800-53 SI-10, OWASP ASVS V5, CWE-20.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import { Ajv2020 } from 'ajv/dist/2020.js';

const readJson = (url: URL): any => JSON.parse(readFileSync(fileURLToPath(url), 'utf8'));
const schema = readJson(new URL('../../../registry/schemas/workflow-v1.schema.json', import.meta.url));
const fixture = readJson(new URL('../../../registry/examples/workflow-v1/job.read-only.example.json', import.meta.url));

function compile() {
  // `metadata` values may be text, a number, a yes/no or null on purpose. Strict mode refuses such a list of types
  // unless it is allowed here. Every other strict rule stays on (CWE-20).
  const ajv = new Ajv2020({ allErrors: true, strict: true, allowUnionTypes: true, validateFormats: true });
  // Ajv intentionally does not bundle format implementations. Keep this local,
  // deterministic check explicit rather than resolving a format plugin at runtime.
  ajv.addFormat('date-time', {
    type: 'string',
    validate(value: string) {
      const rfc3339 = /^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]([01]\d|2[0-3]):[0-5]\d)$/;
      const match = rfc3339.exec(value);
      if (!match || !Number.isFinite(Date.parse(value))) return false;
      const year = Number(match[1]);
      const month = Number(match[2]);
      const day = Number(match[3]);
      const calendar = new Date(Date.UTC(year, month - 1, day));
      return year > 0 && calendar.getUTCFullYear() === year &&
        calendar.getUTCMonth() === month - 1 && calendar.getUTCDate() === day;
    },
  });
  return ajv.compile(schema);
}

// Compiled outside `describe` on purpose: when the schema cannot be compiled, the whole file fails. An error thrown
// inside `describe` is only printed, `npm test` still ends with exit code 0, and none of these tests runs.
const validate = compile();

describe('NEXUS workflow-v1 contract', () => {
  it('accepts the checked-in read-only job fixture', () => {
    assert.equal(validate(fixture), true, JSON.stringify(validate.errors));
  });

  it('rejects undeclared top-level fields, including credential-shaped additions', () => {
    for (const key of ['password', 'api_key', 'authorization', 'shell_command']) {
      const candidate = structuredClone(fixture);
      candidate[key] = 'must-not-cross-the-contract';
      assert.equal(validate(candidate), false, key);
    }
  });

  it('rejects invalid identifiers, schema versions, egress values and timestamps', () => {
    const cases = [
      { ...structuredClone(fixture), schema_version: '2.0' },
      { ...structuredClone(fixture), tenant_id: '../other-tenant' },
      { ...structuredClone(fixture), requested_egress: 'unrestricted' },
      { ...structuredClone(fixture), created_at: 'not-a-time' },
      { ...structuredClone(fixture), created_at: '2026-02-30T12:00:00Z' },
      { ...structuredClone(fixture), created_at: '2026-12-23T12:00:00' },
    ];
    for (const candidate of cases) assert.equal(validate(candidate), false, JSON.stringify(candidate));
  });

  it('rejects unbounded or malformed task budgets and duplicate capability declarations', () => {
    const cases = [
      { ...structuredClone(fixture), budget: {} },
      { ...structuredClone(fixture), budget: { max_wall_time_ms: 0 } },
      { ...structuredClone(fixture), budget: { max_wall_time_ms: 86400001 } },
      {
        ...structuredClone(fixture),
        tasks: [{ ...fixture.tasks[0], required_capabilities: ['filesystem.read', 'filesystem.read'] }],
      },
    ];
    for (const candidate of cases) assert.equal(validate(candidate), false, JSON.stringify(candidate));
  });

  it('validates the event envelope and rejects unknown event types or replay-invalid sequence values', () => {
    const event = {
      schema_version: '1.0',
      event_id: 'event:001',
      job_id: fixture.job_id,
      event_type: 'job.queued',
      sequence: 1,
      occurred_at: fixture.created_at,
      payload: { source: 'contract-test' },
    };
    assert.equal(validate(event), true, JSON.stringify(validate.errors));
    assert.equal(validate({ ...event, event_type: 'job.magic' }), false);
    assert.equal(validate({ ...event, sequence: 0 }), false);
  });

  it('validates worker leases, approvals and verification results as distinct envelopes', () => {
    const lease = {
      lease_id: 'lease:001', job_id: fixture.job_id, task_id: fixture.tasks[0].task_id,
      worker_id: 'worker:001', issued_at: fixture.created_at, expires_at: '2026-12-23T12:01:00Z',
      capability_grants: ['filesystem.read'], policy_snapshot_id: fixture.policy_snapshot_id,
    };
    const approval = {
      approval_id: 'approval:001', job_id: fixture.job_id, task_id: fixture.tasks[0].task_id,
      operation_digest: `sha256:${'a'.repeat(64)}`, target_digest: `sha256:${'b'.repeat(64)}`,
      requested_by: fixture.owner_id, expires_at: '2026-12-23T12:01:00Z', status: 'pending',
    };
    const verification = {
      verification_id: 'verification:001', job_id: fixture.job_id, task_id: fixture.tasks[0].task_id,
      status: 'not_run', checks: [{ check_id: 'check:001', status: 'not_run' }],
      verified_at: fixture.created_at,
    };
    for (const value of [lease, approval, verification]) {
      assert.equal(validate(value), true, JSON.stringify(validate.errors));
    }
    assert.equal(validate({ ...approval, operation_digest: 'sha256:bad' }), false);
    assert.equal(validate({ ...verification, status: 'success' }), false);
  });
});
