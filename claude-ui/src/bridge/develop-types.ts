/**
 * File: claude-ui/src/bridge/develop-types.ts
 * Purpose: TypeScript shapes of the Develop board (claude-rust core/src/develop.rs) as the bridge returns them
 *          from `develop.get` / `develop.act`. Owner request 2026-12-05, plan DEV-1..DEV-9
 *          (docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md).
 * Inputs/outputs: types only.
 * Security: the board is validated by the shell (allow-listed actions, capped texts, model actor limits); the
 *           window renders every field as text (no HTML), see views/Develop.tsx.
 * Dependencies: none.
 */

export type ThreadKind = "chat" | "planning" | "brainstorm" | "research" | "credits" | "subagent" | "swarm";
export type ThreadStatus = "active" | "waiting" | "done" | "archived";
export type NoteKind = "brainstorm" | "research" | "credits" | "artifact";
/** How an artifact note is shown (always as text; never executed or rendered as HTML). Empty means markdown. */
export type NoteFormat = "" | "markdown" | "code" | "text" | "json" | "mermaid" | "csv";
export type ItemKind = "plan" | "todo" | "goal" | "roadmap";
export type ItemState = "triage" | "queued" | "now" | "blocked" | "review" | "done" | "cancelled";
export type CreditKind = "code" | "idea" | "data" | "model" | "tool" | "paper";
export type CreditStatus = "suggested" | "confirmed" | "rejected";
export type RoutingMode = "auto" | "single" | "ladder" | "ladder-repeat" | "till-solved" | "fan-out" | "prompt-tier";
export type Backend = "ollama" | "nexus" | "nexus-sliced" | "nexus-proxy";

export interface DevProject {
  id: string;
  name: string;
  description: string;
  workspaces: string[];
  docsFolder: string;
  /** Project instructions sent with every thread (person-only; the shell refuses a model's change). */
  instructions: string;
  /** Project knowledge: workspace-relative paths or https links (person-only). */
  knowledge: string[];
  starred: boolean;
  /** Hidden from the rail until Archived is opened (person-only). */
  archived: boolean;
  /** Linked GitHub repositories as "owner/name" (person-only; read through the shell's github.* methods). */
  repos?: string[];
  /** Bypass permissions window end (ms since the epoch); 0 or missing = off. Set only by `bypassSet` (person, dialog). */
  bypassUntil?: number;
  createdAt: number;
  updatedAt: number;
}

export interface DevThread {
  id: string;
  projectId: string;
  parentId: string | null;
  title: string;
  kind: ThreadKind;
  status: ThreadStatus;
  conversationId: string | null;
  model: string;
  contextTokens: number;
  contextLimit: number;
  shrunkAt: number | null;
  summary: string;
  starred: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface DevNote {
  id: string;
  projectId: string;
  kind: NoteKind;
  title: string;
  body: string;
  sources: string[];
  threadId: string | null;
  format: NoteFormat;
  /** "imported": the text came from a file; `origin` says which one. */
  author: "person" | "model" | "imported";
  origin?: string;
  createdAt: number;
  updatedAt: number;
}

export interface DevItem {
  id: string;
  projectId: string;
  kind: ItemKind;
  title: string;
  detail: string;
  state: ItemState;
  priority: 0 | 1 | 2 | 3;
  order: number;
  parentId: string | null;
  dependsOn: string[];
  threadIds: string[];
  checkIds: string[];
  checklist: { text: string; done: boolean }[];
  milestone: string;
  /** "imported": the text came from a file; `origin` says which one. */
  author: "person" | "model" | "imported";
  origin?: string;
  createdAt: number;
  updatedAt: number;
}

export interface DevCheckRun {
  at: number;
  exitCode: number | null;
  passed: boolean;
  timedOut: boolean;
  durationMs: number;
  digest: string;
  outputTail: string;
}

export interface DevCheck {
  id: string;
  projectId: string;
  name: string;
  argv: string[];
  workdir: string;
  timeoutSecs: number;
  /** "imported": the check came from a file; `origin` says which one. */
  source: "person" | "model" | "github-actions" | "imported";
  origin?: string;
  approvedDigest: string | null;
  lastRun: DevCheckRun | null;
  /** Computed by the shell: approved for the current command, and passed with it. */
  approved: boolean;
  passed: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface DevCredit {
  id: string;
  projectId: string;
  name: string;
  url: string;
  licence: string;
  kind: CreditKind;
  usedIn: string[];
  evidence: string;
  status: CreditStatus;
  source: "person" | "model" | "scan";
  createdAt: number;
  updatedAt: number;
}

export interface DevTier {
  name: string;
  backends: Backend[];
  escalateBelow: number;
}

export interface RoutingPolicy {
  mode: RoutingMode;
  backends: Backend[];
  tiers: DevTier[];
  maxPasses: number;
  lightShare: number;
  licences: string[];
  devOrchestrator: boolean;
}

export interface DevBoard {
  version: number;
  rev: number;
  projects: DevProject[];
  threads: DevThread[];
  notes: DevNote[];
  items: DevItem[];
  checks: DevCheck[];
  credits: DevCredit[];
  routing: RoutingPolicy;
  activity: { at: number; actor: string; text: string }[];
}

export interface CreditFinding {
  path: string;
  line: number;
  text: string;
  url: string | null;
}

export type DevelopAction =
  | "projectCreate"
  | "projectUpdate"
  | "projectRemove"
  | "threadCreate"
  | "threadUpdate"
  | "threadRemove"
  | "noteAdd"
  | "noteUpdate"
  | "noteRemove"
  | "itemAdd"
  | "itemUpdate"
  | "itemMove"
  | "itemRemove"
  | "checkAdd"
  | "checkUpdate"
  | "checkRemove"
  | "checkRevoke"
  | "boardImport"
  | "creditAdd"
  | "creditUpdate"
  | "creditRemove"
  | "routingSet"
  | "activityClear"
  | "checkApprove"
  | "checkRun"
  | "creditScan"
  | "creditCompare"
  | "importWorkflows"
  // NTI-82: compare the attached folder with the project's acceptance lines (claude-rust core/src/develop_converge.rs).
  | "converge"
  // NTI-108: the explain outline of the attached folder's changes (claude-rust core/src/explain_diff.rs).
  | "explain"
  // NTI-108: prove the marks: the person's test command once per changed function (core/src/explain_prove.rs).
  | "explainProve"
  // NTI-135: plain-English summaries of the change by a model the person picks (core/src/explain_summary.rs).
  | "explainSummarize"
  | "bypassSet"
  // NTI-41: the "Speed up this project" card (claude-rust core/src/fast_bridge.rs); the model may only read status.
  | "fastStatus"
  | "fastScan"
  | "fastPort"
  | "fastVerify"
  | "fastEnable"
  | "fastDisable"
  // NTI-112: hand an item to an external coding CLI (claude-rust core/src/cli_worker_bridge.rs); the model may
  // only read the presets.
  | "cliWorkerPresets"
  | "cliWorkerRun"
  | "cliWorkerApply"
  | "cliWorkerDiscard"
  // SHP-8: the Test rail panel (claude-rust core/src/terminal_bridge.rs); read-only, person only.
  | "railGet"
  // SHP-11: turns held after a crash (claude-rust core/src/terminal_bridge.rs); person only.
  | "turnsHeld"
  | "turnsDrop"
  | "turnsResend"
  // SHP-15: go on with another endpoint and model after a usage limit.
  | "turnsSwitch"
  // SHP-19: what needs the person (needs-you-types.ts); person only.
  | "needsYou"
  | "needsYouSnooze"
  | "needsYouWake"
  // SHP-21: UI mods (ui-mods-types.ts); person only.
  | "uiModsList"
  | "uiModsSet"
  // SHP-13: wait until a Develop store changes; SHP-24: the local merge queue (claude-rust core/src/queue_bridge.rs).
  // All for the person only.
  | "eventsWait"
  | "mergeQueueList"
  | "mergeQueueRun"
  | "mergeQueueLand"
  | "mergeQueueWithdraw"
  // SHP-2: checkpoints of an attached checkout (claude-rust core/src/trees_bridge.rs); person only.
  | "checkpointList"
  | "checkpointTake"
  | "checkpointDiff"
  | "checkpointRestore"
  | "checkpointAuto"
  // SHP-3: a checkout of its own for an agent (same file); person only.
  | "worktreeList"
  | "worktreeNew"
  | "worktreeReport"
  | "worktreeRemove"
  // SHP-4: who plans to change what (same file); person only.
  | "overlapReport"
  | "overlapAnnounce"
  | "overlapWithdraw"
  | "overlapClear"
  // SHP-9: go back in a chat or a saved nexus run, or fork it (same file); person only.
  | "rewindTurn"
  | "rewindFiles"
  | "rewindExcerpt"
  | "rewindRuns"
  | "rewindRun"
  | "rewindUndo"
  | "rewindDraft"
  | "rewindFork"
  // SHP-5: notes of a repository (claude-rust core/src/mind_bridge.rs); person only, but a model may propose one.
  | "notesList"
  | "notesRead"
  | "notesSave"
  | "notesDelete"
  | "notesSearch"
  | "notesSettings"
  | "notesPreview"
  | "notesForTurn"
  | "notesPropose"
  | "notesAccept"
  | "notesReject"
  // SHP-6: notes on diff lines of a chat (same file); person only.
  | "reviewList"
  | "reviewAdd"
  | "reviewEdit"
  | "reviewRemove"
  | "reviewSend"
  | "reviewWithdraw"
  | "reviewClear"
  // SHP-16: the index of agent sessions (same file); person only.
  | "tracesList"
  | "tracesFile"
  | "tracesShow"
  | "tracesDays"
  | "tracesExport"
  | "tracesIndex"
  | "tracesSource"
  | "tracesDelete"
  // SHP-25: the day's consolidation (same file); person only.
  | "dreamGet"
  | "dreamSet"
  | "dreamRun"
  | "dreamDue"
  // SHP-20: approved automations with limits (claude-rust core/src/automations_bridge.rs); person only.
  | "automationList"
  | "automationSave"
  | "automationApprove"
  | "automationRun"
  | "automationPause"
  | "automationRemove"
  | "automationDismiss"
  // FQK-42: share a project as a folder (claude-rust core/src/handoff.rs); only the person, never a model.
  | "handoffPreview"
  | "handoffExport"
  | "handoffOpen"
  | "handoffApply";

/** SHP-20: one run of an automation. Notes and the log are untrusted text. */
export interface AutomationRun {
  id: string;
  trigger: "person" | "plan";
  sha256: string;
  /** Seconds since 1970; `ended` is 0 while it runs. */
  at: number;
  ended: number;
  result: "running" | "passed" | "failed" | "capped" | "stopped" | "broken-off";
  steps: { kind: string; ok: boolean; note: string }[];
  tokens: number;
  session: string | null;
  log: string;
}

/** SHP-20: one automation (claude-rust core/src/automations.rs `view`); runs are newest first. */
export interface Automation {
  id: string;
  definition: {
    version: number;
    name: string;
    project: string;
    folder: string;
    steps: Record<string, unknown>[];
    caps: { tokens: number; seconds: number };
    every?: string;
    resource?: string;
  };
  paused: boolean;
  nextAt: number;
  question: { kind: string; key: number; note: string } | null;
  runs: AutomationRun[];
  /** The revision that an approval is for. */
  sha256: string;
  isApproved: boolean;
  /** What it will do, one line each. */
  words: string[];
}

/** SHP-11: one turn that was on its way when its program died (turnsHeld). */
export interface HeldTurn {
  id: string;
  /** The `nexus` session (16 hex) or the background thread (`th_...`). */
  session: string;
  /** True when it may have gone out, so sending it again could do it twice. */
  uncertain: boolean;
  origin: "person" | "message" | "schedule";
  kind: "model" | "command" | "tool" | "actions";
  /** What was open, in words. */
  what: string;
  title: string;
  files: string[];
  /** Seconds since 1970. */
  changed: number;
  /** SHP-15: refused by the provider's usage limit; `until` (seconds since 1970) when it said how long. */
  limit?: { code: string; until: number | null } | null;
}

/** SHP-8: one test line of a rail; `count` is above 1 when the runner gave only a number. */
export interface RailTest {
  suite: string;
  name: string;
  state: "running" | "passed" | "failed" | "skipped" | "unfinished";
  ms: number | null;
  detail: string;
  count: number;
}

/** SHP-8: one run of `nexus rail run`; `lost` means its rail ended without saying how. */
export interface RailRun {
  id: string;
  command: string;
  format: string | null;
  state: "running" | "passed" | "failed" | "stopped" | "lost";
  exitCode: number | null;
  startedAt: number;
  updatedAt: number;
  endedAt: number | null;
  counts: { passed: number; failed: number; skipped: number; running: number };
  testsLeftOut: number;
}

/** railGet value: the last runs, and one of them with its tests and last lines. */
export interface RailView {
  runs: RailRun[];
  run: (RailRun & { tests: RailTest[]; tail: string }) | null;
}

/** One change in a Develop store (claude-rust core/src/event_log.rs). */
export interface DevEvent {
  seq: number;
  store: "board" | "coord" | "queue" | "automation";
  action: string;
  project: string;
  who: string;
  ids: string[];
}

/** eventsWait value. `reset`: the cursor was too old, so read everything again. */
export interface DevEvents {
  cursor: string;
  reset: boolean;
  more: boolean;
  events: DevEvent[];
}

/** One offered commit (claude-rust core/src/merge_queue.rs). `title`, `files` and `tail` are untrusted text. */
export interface QueueOffer {
  id: string;
  threadId: string;
  title: string;
  commit: string;
  target: string;
  state: "waiting" | "testing" | "ready" | "landed" | "returned" | "withdrawn";
  reason: string;
  files: string[];
  tail: string;
  at: number;
  updatedAt: number;
}

/** The merge queue of one repository, newest offer first. */
export interface MergeQueue {
  key: string;
  projectId: string;
  root: string;
  checkId: string;
  lastRun: string;
  futures: { target: string; base: string; tip: string; offers: string[]; at: number }[];
  offers: QueueOffer[];
}

/** mergeQueueList value. `sandbox`: checks run in a sandbox that limits files and network on this computer. */
export interface MergeQueues {
  queues: MergeQueue[];
  sandbox: boolean;
}

/** mergeQueueRun value. */
export interface QueueRun {
  target: string;
  ready: string[];
  returned: string[];
  waiting: string[];
  checks: number;
  sandbox: string;
  note: string;
  tail: string;
}

/** mergeQueueLand value; `push` is a command for the person, NEXUS never runs it. */
export interface QueueLanded {
  target: string;
  from: string;
  to: string;
  offers: string[];
  push: string;
}

/** Some file names and how many there are in all. */
export interface SomeNames {
  count: number;
  names: string[];
}

/** SHP-5: one note of a repository (claude-rust core/src/repo_notes.rs). `title` is untrusted text. */
export interface RepoNoteInfo {
  name: string;
  title: string;
  bytes: number;
  /** Pass it back as `base` to change or delete the text that was shown. */
  version: string;
}

/** SHP-5: a note an agent proposed; `text` is a model's (untrusted). `base` is "" for a new note. */
export interface RepoNoteProposal {
  id: string;
  name: string;
  text: string;
  base: string;
  by: string;
  at: number;
}

/** dreamGet and dreamSet value (claude-rust core/src/dream.rs). */
export interface DreamPlan {
  daily: boolean;
  /** Minute of the UTC day. */
  minute: number;
  /** "" = fixed rules instead of a model. */
  endpoint: string;
  model: string;
  budget: string;
  /** Milliseconds since 1970, 0 = never. */
  lastAt: number;
}

/** dreamRun value. */
export interface DreamResult {
  proposed: string[];
  left: string[];
  by: "rules" | "model";
  /** Why the model was not used. */
  why: string;
}

/** One session that fits a search (claude-rust core/src/traces.rs); every text is masked. */
export interface TraceHit {
  key: string;
  source: "nexus" | "claude-code" | "codex";
  title: string;
  folder: string;
  model: string;
  /** Seconds since 1970. */
  updated: number;
  files: number;
  line: string;
  /** The same path was changed in another folder. */
  elsewhere: boolean;
}

/** tracesList value. */
export interface TraceList {
  sources: { nexus: boolean; "claude-code": boolean; codex: boolean };
  hits: TraceHit[];
}

/** tracesShow value. */
export interface TraceText {
  key: string;
  title: string;
  files: string[];
  text: string;
  cut: boolean;
}

/** notesList value. */
export interface RepoNotes {
  /** Where the Markdown files are. */
  folder: string;
  notes: RepoNoteInfo[];
  settings: { on: boolean; indexChars: number; recallChars: number };
  proposals: RepoNoteProposal[];
}

/** notesPreview value: the block a message would take along, or "". */
export interface RepoNotesBlock {
  text: string;
  indexChars: number;
  recallChars: number;
  recalled: string[];
}

/** SHP-6: a note on a line (claude-rust core/src/review_notes.rs). `quote` is a file's line (untrusted). */
export interface ReviewNote {
  n: number;
  path: string;
  /** null: the whole file. */
  line: number | null;
  side: "new" | "old";
  quote: string;
  text: string;
  status: "new" | "edited" | "sent";
}

/** Value of every review action. `held`: numbers that wait for the answer to end. */
export interface Review {
  notes: ReviewNote[];
  held: number[];
  /** How many are new or edited. */
  fresh: number;
  /** reviewSend only. */
  how?: "send" | "hold" | "copy";
  prompt?: string;
}

/** SHP-2: one checkpoint (claude-rust core/src/checkpoints.rs). `label`, `branch` and the names are untrusted text. */
export interface Checkpoint {
  id: string;
  commit: string;
  /** The commit that was checked out. */
  head: string;
  branch: string;
  label: string;
  createdMs: number;
  /** New files left out because their names look like secrets. */
  skipped: SomeNames;
  included: SomeNames;
  by: "nexus" | "ide";
}

/** checkpointList value: the checkpoints of the branch that is checked out, newest first. */
export interface CheckpointList {
  root: string;
  branch: string;
  /** Checkpoints around every agent turn are on. */
  auto: boolean;
  checkpoints: Checkpoint[];
  /** New files that a checkpoint leaves out unless the person ticks them. */
  secrets: string[];
}

/** checkpointRestore value. `saved`: the checkpoint that holds the files from before. */
export interface CheckpointRestored {
  saved: string;
  written: number;
  removed: number;
  left: SomeNames;
  moved: boolean;
}

/** SHP-3: one agent worktree (claude-rust core/src/agent_worktrees.rs). */
export interface AgentWorktree {
  id: string;
  agent: string;
  branch: string;
  base: string;
  createdMs: number;
  /** The Develop thread that owns it, or "". */
  thread: string;
  folder: string;
  state: "ready" | "missing" | "damaged" | "leftover";
}

/** worktreeReport value: what a removal would delete. `token` stands for exactly this report. */
export interface WorktreeReport {
  worktree: AgentWorktree;
  uncommitted: SomeNames;
  ignored: SomeNames;
  /** Commits on no other branch; they stay unless the branch is deleted too. */
  onlyHere: SomeNames;
  /** Commits on no branch at all. */
  detached: SomeNames;
  token: string;
}

/** SHP-4: two plans, or a staged file and a plan, that touch the same (claude-rust core/src/overlap.rs). Untrusted text. */
export interface OverlapHit {
  path: string;
  /** Who planned the first side; "" for a staged file. */
  holder: string;
  tree: string;
  other: string;
  otherTree: string;
  otherPath: string;
  /** The symbol both named, or "". */
  symbol: string;
}

/** overlapReport value. `tree`: the checkout it was read from. */
export interface OverlapReport {
  tree: string;
  announcers: { key: string; holder: string; tree: string; plans: { path: string; symbol: string; at: number }[] }[];
  hits: OverlapHit[];
  staged: OverlapHit[];
  more: boolean;
}

/** SHP-9: a prompt that a saved run can go back to before. `checkpoint`: of the files at that moment, or "". */
export interface RunPrompt {
  n: number;
  /** Unix seconds. */
  at: number;
  text: string;
  checkpoint: string;
}

/** SHP-9: a saved session of the terminal program `nexus` (rewindRuns). `task` and the prompts are untrusted text. */
export interface SavedRun {
  id: string;
  task: string;
  finished: boolean;
  updated: number;
  /** The last rewind can be taken back. */
  undo: boolean;
  prompts: RunPrompt[];
}

/** How many records of each kind. */
export interface HandoffCounts {
  items: number;
  checks: number;
  notes: number;
}

/** `handoffPreview`: what a folder of the project would hold. */
export interface HandoffPreview extends HandoffCounts {
  plans: number;
  memory: number;
  files: number;
  bytes: number;
  /** What was taken out of the texts: kind and count, never the value. */
  redactions: Record<string, number>;
}

/** `handoffExport`: the folder that was written. */
export interface HandoffExported {
  folder: string;
  files: number;
  redactions: Record<string, number>;
  /** False when other accounts may read the folder, for example on a USB stick. */
  private: boolean;
}

/** `handoffOpen`: what taking the folder in would do. Nothing has changed yet. */
export interface HandoffOpened {
  /** Names the checked contents in the app for ten minutes; good for one `handoffApply`. */
  token: string;
  folderName: string;
  added: HandoffCounts;
  /** Always zero here: a record that differs waits in `conflicts`. */
  updated: HandoffCounts;
  same: number;
  /** Records that differ here, with the fields that differ. */
  conflicts: { id: string; kind: string; title: string; local: Record<string, unknown>; incoming: Record<string, unknown> }[];
  deletions: { id: string; kind: string; title: string; rev: number }[];
  /** Imported texts that a model could read later. */
  texts: { where: string; text: string; cut: boolean }[];
  /** They become suggestions in the Coordinator tab. One with a `problem` is left out. */
  rules: { text: string; problem?: string }[];
  /** One with a `problem` cannot be picked. */
  memory: { name: string; description: string; problem?: string }[];
  /** Records of the folder that were deleted here and stay deleted. */
  stayDeleted: number;
  /** Deletions of the folder that a newer edit here outweighs. */
  newerHere: number;
  /** Finished tasks that go back to review. */
  doneToReview: number;
}

/** `handoffApply`: what was done. */
export interface HandoffApplied {
  added: HandoffCounts;
  updated: HandoffCounts;
  deleted: number;
  kept: number;
  memory: number;
  suggestions: number;
  doneToReview: number;
  approvalsCleared: number;
}

/** One ranked function from a fast-anything scan (fast_kit::scan_view). */
export interface FastHotspot {
  id: string;
  file: string | null;
  line: number | null;
  /** Share of the run's time spent in the function and what it calls, 0-1. */
  share: number | null;
  selfShare: number | null;
  calls: number | null;
  /** fast-anything thinks it is worth porting (portable, not covered by another). */
  worth: boolean;
  whyNot: string | null;
}

/** One port from fast-anything's status (fast_kit::status_view). */
export interface FastPort {
  id: string;
  lang: string | null;
  recorded: number | null;
  enabled: boolean;
  verified: boolean;
  built: boolean;
  total: number | null;
  /** Per-call speed-up measured during verify (original time / Rust time). */
  speedup: number | null;
}

/** fastStatus value. */
export interface FastStatus {
  scanned: boolean;
  lang?: string | null;
  command: string[];
  ports: FastPort[];
}

/** fastScan value. */
export interface FastScan {
  hotspots: FastHotspot[];
  wallSeconds: number | null;
}

export type DevelopFail = { ok: false; error: string; code?: string; declined?: boolean };
/** One local file that shares winnowing fingerprints with an upstream file (DEV-12, credit_match.rs). */
export interface CreditMatch {
  path: string;
  /** Fingerprints shared with the upstream file. */
  shared: number;
  /** Share of the upstream file's fingerprints found in this file, 0-1. */
  score: number;
  /** Line ranges [from, to] (1-based) where the shared text starts. */
  lines: [number, number][];
}
export interface CreditCompareResult {
  url: string;
  upstreamPrints: number;
  filesCompared: number;
  truncated: boolean;
  matches: CreditMatch[];
}
/** One acceptance line converge could not show in the folder, and why (fixed texts from the shell). */
export interface ConvergeMissing {
  line: string;
  why: string;
}

/** A plan item whose acceptance lines do not all hold; `added` is the new "Left: ..." item, `alreadyListed` an open one. */
export interface ConvergeLeft {
  id: string;
  title: string;
  state: ItemState | null;
  missing: ConvergeMissing[];
  added: string | null;
  alreadyListed: string | null;
}

/** A plan item whose acceptance lines all hold; `openLeft` names a "Left: ..." item from an earlier run still open. */
export interface ConvergeBuilt {
  id: string;
  title: string;
  state: ItemState;
  lines: number;
  openLeft: string | null;
}

/** The report of `converge` (NTI-82, develop_converge::converge). */
export interface ConvergeReport {
  projectId: string;
  checked: number;
  built: ConvergeBuilt[];
  left: ConvergeLeft[];
  unchecked: { id: string; title: string; state: ItemState }[];
  added: number;
  /** The change size: none, fast (at most 2 items and 3 files) or full. */
  lane: "none" | "fast" | "full";
  size: { items: number; files: number };
  filesRead: number;
  /** Code files not read (over 1 MiB, or not text): a "no definition found" may come from one of them. */
  codeNotRead: number;
  truncated: boolean;
  dryRun: boolean;
}

/** How well a changed symbol is covered (NTI-108, nexus_codescan::explain::Mark). */
export type ExplainMark = "checked" | "reached" | "assumed" | "unexplained";

/** One changed code symbol of an explain outline (field names as the shell sends them). */
export interface ExplainSymbol {
  /** `path:Parent::name` (with `#n` for duplicates). */
  handle: string;
  path: string;
  name: string;
  kind: string;
  /** 1-based first and last line at the new side. */
  start: number;
  end: number;
  /** Changed lines inside the symbol. */
  lines: number;
  mark: ExplainMark;
  /** Tests that name it: `path:name` for a changed test, or a test file path. */
  tests: string[];
  /** Handles of the other changed symbols it uses. */
  uses: string[];
  explained: boolean;
}

/** A changed file without marked symbols (docs, deleted, other languages, refused paths, cut by the limits). */
export interface ExplainOtherFile {
  path: string;
  kind: string;
  lines: number;
}

/** The explain outline (NTI-108): symbols in reading order (callees first), file order, other files. */
export interface ExplainOutline {
  symbols: ExplainSymbol[];
  order: string[];
  other_files: ExplainOtherFile[];
  tests_changed: number;
  /** Files or symbols the shell's limits left out (0 when the whole change was marked). */
  cut: number;
}

/** One file's change as a person reads it in git (NTI-135, nexus_codescan::explain_view::FileDiff). */
export interface ExplainFileDiff {
  path: string;
  status: "added" | "deleted" | "changed" | "binary";
  added: number;
  removed: number;
  /** The hunks with 3 lines of context (`@@` headers and +/-/space lines); empty when cut or binary. */
  text: string;
  cut: boolean;
}

/** The change itself, per file in diff order. */
export interface ExplainChanges {
  files: ExplainFileDiff[];
  files_cut: number;
}

/** Plain-English summaries of a change (NTI-135, core/src/explain_summary.rs Summary). */
export interface ExplainSummary {
  /** Who wrote the text, e.g. "model qwen2.5:7b". */
  generated: string;
  overall: string;
  files: { path: string; text: string; symbols: { handle: string; text: string }[]; cut: boolean }[];
  /** [path, why] for files with no summary. */
  not_summarized: [string, string][];
  /** Sentences left out because they named something the change does not contain, or claimed a changed part did not change (NTI-136). */
  dropped: number;
  /** The first 20 of those sentences, so the reader sees what was left out. */
  dropped_text: string[];
  calls: number;
  failed_calls: number;
  /** NTI-136: of `dropped`, sentences that claimed a changed file or function did not change. */
  no_change_dropped?: number;
  /** NTI-136: files summarised after one retry with half the diff (a slow model timed out). */
  retried?: number;
  /** NTI-136: follow-up calls for functions the first answer left without a sentence. */
  follow_ups?: number;
}

/** One mutant of a "prove the marks" run (NTI-108, core/src/explain_prove.rs Mutant). */
export interface ProveMutant {
  /** The outline symbol (`path:Name`). */
  handle: string;
  mark: ExplainMark;
  /** caught, survived, no-build (the mutant did not compile), timeout, no-body (no function body found). */
  result: "caught" | "survived" | "no-build" | "timeout" | "no-body";
  seconds: number;
}

/** Per-mark counts: mutants that ran to a verdict and those the tests caught. */
export interface ProveMarkCount {
  mark: ExplainMark;
  run: number;
  caught: number;
}

/** The report of one "prove the marks" run. */
export interface ProveReport {
  mutants: ProveMutant[];
  by_mark: ProveMarkCount[];
  /** checked + reached caught / run, in percent; null when none ran. */
  checked_and_reached_caught_pct: number | null;
}

export type DevelopActResult = { ok: true; value?: unknown; rev?: number; run?: DevCheckRun; scan?: { findings: CreditFinding[]; truncated: boolean; filesRead: number }; compare?: CreditCompareResult; converge?: ConvergeReport; explain?: ExplainOutline; untrackedHint?: boolean; prove?: ProveReport; changes?: ExplainChanges; summary?: ExplainSummary } | DevelopFail;

/** NTI-112: one external CLI worker preset (cliWorkerPresets). */
export interface CliWorkerPreset {
  id: "qwen-code" | "codex" | "claude-code";
  name: string;
  program: string;
  wire: string;
  licence: string;
  terms: string;
  advisory: string;
  installed: boolean;
}

/** cliWorkerPresets value. */
export interface CliWorkerPresets {
  presets: CliWorkerPreset[];
  refused: { tool: string; why: string }[];
  defaults: { budget: number; minutes: number };
  limits: { minBudget: number; maxBudget: number; maxMinutes: number };
  /** `bubblewrap`, `seatbelt` or `none` (Windows, Linux without bubblewrap: the tool runs with the person's rights). */
  sandbox: string;
  runtimeUp: boolean;
}

/** Token counts the relay read from the runtime's answers for one run. */
export interface CliWorkerUsage {
  requests: number;
  metered: number;
  unmetered: number;
  failed: number;
  prompt: number;
  completion: number;
  total: number;
  budget: number;
  budgetReached: boolean;
  refused: number;
  blocked: number;
}

/** cliWorkerRun value. */
export interface CliWorkerRun {
  runId: string;
  preset: string;
  model: string;
  exitCode: number | null;
  timedOut: boolean;
  seconds: number;
  usage: CliWorkerUsage;
  changes: { path: string; kind: "added" | "modified" | "deleted"; sha256: string; bytes: number }[];
  changesDigest: string;
  changeError: string | null;
  checks: { name: string; ran: boolean; passed?: boolean; exitCode?: number | null; timedOut?: boolean; tail?: string; why?: string }[];
  outputTail: string;
  threadId: string;
  noteId: string;
  sandbox: string;
  copied: { files: number; bytes: number; skippedSecret: number; skippedBig: number; skippedLinks: number };
}
