/**
 * File: claude-ui/src/lib/workflowV1.ts
 * Purpose: The data side of the "Job records" tab in Workflows (views/Workflows.tsx): reads the proxy's answer about a
 *          workflow-v1 job and builds the bodies of the three calls that change one (cancel, approve, verdict).
 * What the tab is and is not: the proxy (crates/nexus-proxy/src/routes/workflows.rs) keeps the records of a job and
 *          refuses a claim, an approval or a verdict that breaks its rules. It carries out no task. Budget, network
 *          access and capabilities in the contract are stored and shown, and nothing holds a worker to them.
 * Inputs:  the proxy's JSON (untrusted), and what the person typed.
 * Outputs: plain objects for `bridge.proxy.call`; the shell keeps only the known fields, asks the person, and sends.
 * Security:
 *  - An approval names the digest that the proxy reports for the task as stored; the proxy compares it again, so a
 *    changed or invented answer cannot get another task approved (CWE-345).
 *  - Event, approval and verdict ids are random (crypto.randomUUID), because the proxy refuses an id that is taken.
 *  - Nothing here reads or stores a token; the shell adds it (CWE-522).
 */

/** One task of a job, as `GET /v1/nexus/workflows/:job_id` lists it. */
export interface WorkflowTask {
  task_id: string;
  kind: string;
  status: string;
  /** What the submitter declared; "unspecified" when nothing was. */
  side_effect_class: string;
  needs_approval: boolean;
  /** SHA-256 of the task as stored; an approval has to name it. */
  task_sha256: string;
}

/** The job a call is about. */
export interface WorkflowJobRef {
  job_id: string;
  tenant_id: string;
}

/** How long an approval from this window is valid. */
export const APPROVAL_TTL_MS = 10 * 60_000;

const id = (kind: string) => `${kind}:${crypto.randomUUID()}`;

/**
 * Tasks of a status answer. Entries without the expected fields are left out.
 * SECURITY: a task counts as "needs approval" unless the proxy said `false`, so an older or odd answer never shows a
 * task as free to take (CWE-636).
 */
export function readTasks(data: unknown): WorkflowTask[] {
  const tasks = (data as { tasks?: unknown } | null)?.tasks;
  if (!Array.isArray(tasks)) return [];
  return tasks.flatMap((t: Record<string, unknown> | null) => {
    const text = (k: string) => (typeof t?.[k] === "string" ? (t[k] as string) : "");
    if (!text("task_id") || !/^[0-9a-f]{64}$/.test(text("task_sha256"))) return [];
    return [{
      task_id: text("task_id"),
      kind: text("kind"),
      status: text("status"),
      side_effect_class: text("side_effect_class") || "unspecified",
      needs_approval: t?.needs_approval !== false,
      task_sha256: text("task_sha256"),
    }];
  });
}

/** True while an approval for this task can still be of use. */
export const canApprove = (t: WorkflowTask) => t.needs_approval && (t.status === "blocked" || t.status === "ready");

export const cancelBody = (job: WorkflowJobRef) => ({ ...job, event_id: id("evt") });

/** An approval for exactly this task, for one claim. */
export const approvalBody = (job: WorkflowJobRef, task: WorkflowTask) => ({
  ...job,
  approval_id: id("appr"),
  operation: task.kind,
  args_digest_hex: task.task_sha256,
  target: task.task_id,
  ttl_ms: APPROVAL_TTL_MS,
  event_id: id("evt"),
});

/**
 * A verdict on one task, or on the whole job when `taskId` is empty.
 * An empty digest is left out: the proxy then refuses "passed" and says what is missing.
 */
export const verdictBody = (job: WorkflowJobRef, v: { taskId: string; outcome: "passed" | "failed"; summary: string; evidence: string }) => ({
  ...job,
  verification_id: id("ver"),
  ...(v.taskId.trim() ? { task_id: v.taskId.trim() } : {}),
  outcome: v.outcome,
  summary: v.summary.trim(),
  ...(v.evidence.trim() ? { evidence_sha256: v.evidence.trim().toLowerCase() } : {}),
  event_id: id("evt"),
});
