/**
 * File: claude-ui/src/strings/en.ts
 * Purpose: The desktop's string catalog (desktop redesign plan row `P36`, 2026-11-26). English only
 *          at first; every new user-visible string is added here and rendered through `t(key)`, so a
 *          future locale is a second file in this folder and no component text hunt. Numbers, sizes
 *          and dates keep going through `Intl` (`fmtBytes`, `fmtCompact`, `fmtRelative`).
 * Inputs: a key and optional `{placeholder}` values.
 * Outputs: the catalog string, or the key itself when it is missing (the build check
 *          `npm run check:i18n` fails on missing or unused keys before that can ship).
 * Security: strings are plain text and are rendered by React, which escapes them (CWE-79); no
 *          catalog entry may contain markup. Placeholders are substituted as text, never as HTML.
 * Dependencies: none.
 */

/**
 * The English catalog. Keys are `view.purpose.name`, snake-free, stable; a key may be retired only
 * together with the code that used it (the check script enforces that nothing is left unused).
 */
export const EN_STRINGS = {
  // SHP-22: the form of a command from the palette (components/CommandForm.tsx).
  "command.cancel": "Cancel",
  "command.choose": "Choose",
  "command.done": "Done. The Develop tab shows the result.",
  "command.failed": "That did not work. Nothing was changed.",
  "command.hint.ids": "Ids, separated by commas",
  "command.hint.json": "JSON",
  "command.hint.list": "One entry per line",
  "command.noArgs": "This command needs nothing more. Press Run.",
  "command.run": "Run",
  "command.terminal": "In a terminal: {words}",
  "command.wrongField": "Check this field: {field}",
  // SHP-20: automations (components/develop/AutomationsCard.tsx).
  "automation.add": "New automation",
  "automation.approve": "Approve",
  "automation.ask.approval": "A planned run was due, but this text is not approved.",
  "automation.ask.missed": "A planned run was missed. Run it now?",
  "automation.ask.nudge": "Somebody asks for a run.",
  "automation.byHand": "starts only when you start it",
  "automation.dismiss": "Dismiss",
  "automation.edit": "Edit text",
  "automation.empty": "None yet. An automation pulls the project, runs approved checks and starts an agent, with a token and a time limit.",
  "automation.every": "planned every {every}, by nexus-develop automation run-due",
  "automation.failed": "That did not work. Nothing was started.",
  "automation.moreRuns": "The last 50 runs: nexus-develop automation log {id}",
  "automation.notApproved": "Not approved",
  "automation.paused": "Paused",
  "automation.ready": "Ready",
  "automation.remove": "Remove",
  "automation.result.brokenOff": "Broken off",
  "automation.result.capped": "Limit reached",
  "automation.result.stopped": "Stopped",
  "automation.run": "Run now",
  "automation.save": "Save",
  "automation.saved": "Saved. A changed text needs your approval again.",
  "automation.started": "Started. It goes on when you close this window.",
  "automation.subtitle": "Fixed steps with a token and a time limit. Only the text you approved runs, and only you or your plan start it.",
  "automation.text": "Definition (JSON)",
  "automation.textHint": "Steps: pull, check, agent. Both limits are required.",
  "automation.title": "Automations",
  "automation.tokens": "{n} tokens",
  // SHP-11: turns held after a crash (components/develop/HeldTurns.tsx).
  "held.drop": "Drop",
  "held.dropped": "Dropped. Nothing was sent.",
  "held.failed": "That did not work. Nothing was sent.",
  "held.files": "Attached: {files}",
  "held.limitHint": "Stay: send it again when the provider allows it. Or switch below.",
  "held.notSent": "Not sent",
  "held.origin.message": "background thread",
  "held.origin.person": "your run",
  "held.origin.schedule": "scheduled task",
  "held.resend": "Send again",
  "held.resentRun": "The run goes on without a terminal. Its questions are answered no.",
  "held.resentThread": "The messages are unread again. The thread answers when it runs.",
  "held.runHint": "To answer questions yourself, use a terminal: nexus sessions held",
  "held.subtitle": "These were on their way when their program stopped, or their provider refused them. Nothing is sent again until you say so.",
  "held.switch.endpoint": "Endpoint to go on with",
  "held.switch.keyEnv": "Environment variable with its key (optional)",
  "held.switch.keyHint": "Only the name. The key of the old endpoint is never sent to the new one.",
  "held.switch.model": "Model to go on with",
  "held.switch.open": "Switch and share the context with another model",
  "held.threadHint": "Goes back to the thread as unread messages.",
  "held.title": "Held for review",
  "held.uncertain": "May have been sent",
  "held.uncertainHint": "Check the effect first: sending it again could do it twice.",
  // SHP-15: a provider's usage limit (components/UsageLimitNote.tsx, also in HeldTurns.tsx).
  "limit.body": "{model} did not answer ({code}). Your message is kept and no tool ran. The model you pick gets this chat so far.",
  "limit.pick": "Pick another model",
  "limit.stay": "Stay with this model",
  "limit.stayed": "You stay with {model}. Press Retry when its limit is over.",
  "limit.switch": "Switch and share the context",
  "limit.title": "Usage limit reached",
  "limit.wait": "The provider allows a new try around {time}.",
  // SHP-19: what needs the person (components/develop/NeedsYou.tsx, layout/StatusBar.tsx).
  "needs.answer": "Answer",
  "needs.best": "{label} (recommended)",
  "needs.count": "Needs you: {n}",
  "needs.done": "Done lately",
  "needs.empty": "Nothing waits for you, and nothing runs.",
  "needs.failed": "The list of what needs you could not be read.",
  "needs.hideSnoozed": "Hide snoozed rows",
  "needs.many": "{n} things need you.",
  "needs.one": "One thing needs you.",
  "needs.open": "Open the chat",
  "needs.rule.accept": "Accept the rule",
  "needs.rule.decline": "Decline the rule",
  "needs.showSnoozed": "Show snoozed rows ({n})",
  "needs.snooze": "Snooze until it asks",
  "needs.snoozed": "snoozed",
  "needs.subtitle": "All projects on this computer. What waits comes first; answer it here.",
  "needs.title": "Needs you",
  "needs.unread": "Not everything could be read: {parts}. The list may be incomplete.",
  "needs.waiting": "Waiting for you",
  "needs.wake": "Show again",
  // SHP-8: the Test rail side panel (components/develop/TestRailPanel.tsx).
  "rail.counts": "{passed} passed, {failed} failed, {skipped} skipped",
  "rail.emptyBody": "Start your tests in a terminal like this and they show up here while they run:",
  "rail.emptyTitle": "No test runs yet",
  "rail.exit": "exit code {code}",
  "rail.leftOut": "{n} more test(s) are counted above but not listed.",
  "rail.lost": "The terminal program that ran these tests ended without saying how. This is the last it wrote.",
  "rail.noTests": "No test results recognised in the output.",
  "rail.pick": "Test run",
  "rail.state.failed": "Failed",
  "rail.state.lost": "Ended without a result",
  "rail.state.passed": "Passed",
  "rail.state.running": "Running",
  "rail.state.stopped": "Stopped before the end",
  "rail.tail": "Last lines of the output",
  "rail.tests": "Tests of this run",
  "rail.unreadable": "The test runs could not be read.",
  "rail.why": "Details",
  // SHP-17: person-first controls on a shared resource (CoordResourceCard.tsx).
  "coord.queue.need": "I need it now",
  "coord.queue.needToast": "You are first. Threads that had to stop were told.",
  "coord.queue.done": "I am done with it",
  "coord.queue.doneToast": "Given back; the next thread was told.",
  "coord.queue.leave": "I no longer need it",
  "coord.queue.stop": "Stop everyone",
  "coord.queue.stopped": "Stopped by you",
  "coord.queue.stoppedToast": "Stopped. Nothing is handed out until you press Resume.",
  "coord.queue.resume": "Resume",
  "coord.queue.resumeToast": "Resumed; the next in line was told.",
  "coord.queue.takeover": "Take over at once",
  "coord.queue.takeoverOn": "When you need it, automation and agents stop at once and wait at the front of the line. They are told; a program they already started may need a moment to end.",
  "coord.queue.takeoverOff": "When you need it, you go first as soon as the current holder is done.",
  "coord.queue.left": "{time} left",
  "coord.queue.timeUp": "time is up",
  "coord.queue.movedAside": "moved aside {times} time(s)",

  "shell.offlineIndicator": "Offline",
  "shell.offlineOff": "Offline Mode: OFF",
  "app.noTelemetry": "NEXUS Desktop sends no telemetry.",

  "models.helpClassify.unknownBadge": "Unknown",
  "models.helpClassify.action": "Help classify",
  "models.helpClassify.explainer":
    'The TagRecord found no task tags for this file — the machine could not tell what it is. A short note from you is stored only on this computer, shown with a "You said" badge, and never replaces a derived tag or marks the model Verified.',
  "models.helpClassify.noteLabel": "What is this model for?",
  "models.helpClassify.save": "Save local label",
  // UNX-DET-09: "Why this tag" panel on the Model Card (evidence from the Tag Record).
  "models.why.title": "Why these tags",
  "models.why.confidence": "confidence",
  "models.why.saw": "saw:",
  // UNX-API-13 (desktop half): generation settings form built from the runtime's parameter schema.
  "models.genForm.title": "Generation settings",
  "models.genForm.subtitle": "Built from the runtime's parameter schema; empty fields use the runtime default",
  "models.genForm.unavailable": "The runtime did not return a parameter schema.",
  "models.genForm.task": "Task",
  "models.genForm.backend": "Backend",
  "models.genForm.anyBackend": "Any backend",
  "models.genForm.default": "Runtime default",
  "models.genForm.notMapped": "Not used by this backend",
  "models.genForm.preview": "Request fields",

  "settings.privacy.offlineTitle": "Runtime Offline Mode",
  "settings.privacy.offlineDescription":
    "While it is on, the runtime looks nothing up online and transfers nothing for the community hub, IPFS, lesson sharing or site learning. This app then asks you once more before a model download or a browser agent run on public sites, and it contacts no outside agents. Catalog search, update checks and connections are not covered: they have their own switches. Strict Offline Mode under Runtime › Safeguards keeps this switch on.",

  "models.assisted.title": "Assisted generation",
  "models.assisted.draftHeadBadge": "Draft head",
  "models.assisted.draftHeadExplainer":
    "This file looks like a Medusa-style draft head: extra decoding heads that propose several tokens at once, verified by the runtime's lossless speculative path. Pair it with the base model it was trained for when serving.",
  "models.assisted.ready":
    "Prompt-lookup drafting needs no companion at all: the runtime can propose tokens from repeated n-grams in the context (zero extra memory, offline, lossless). Preview it with POST /v1/nexus/speculative/preview.",
  "research.title": "Research",
  "research.subtitle": "Cogentic-style prove/verify sessions: an orchestrator plans rounds, adversarial verifiers check drafts, and a verified ledger keeps what survives (arXiv:2609.40324).",
  "research.honesty":
    "This is the orchestration kernel, not the mathematician: your prover and verifier agents submit attempts and verdicts here, and the harness records, verifies and promotes. No model calls are made, so it works while Offline Mode is on. Nothing counts as verified on a prover's claim alone.",
  "research.create.title": "New proof-discovery session",
  "research.create.subtitle": "State the problem and the directions provers will work in",
  "research.create.sessionId": "Session id",
  "research.create.statement": "Problem statement",
  "research.create.statementPlaceholder": "Show that ... (one self-contained paragraph)",
  "research.create.directions": "Directions (id|claim, one per line)",
  "research.create.maxRounds": "Round budget",
  "research.create.attempts": "Prover slots per round",
  "research.create.action": "Create session",
  "research.session.title": "Session {id}",
  "research.session.subtitle": "Orchestrator state: rounds, record and verified ledger",
  "research.session.round": "Round {round}",
  "research.session.ledger": "Ledger: {count}",
  "research.session.record": "Record: {count}",
  "research.status.open": "Open",
  "research.status.accepted": "Draft accepted",
  "research.status.exhausted": "Budget exhausted",
  "research.session.plan": "Plan round",
  "research.session.advance": "Close round (auditor + advisor)",
  "research.plan.title": "Round {round} plan",
  "research.plan.slot": "Prover {slot}",
  "research.plan.ledgerAvailable": "{count} verified lemmas available for reuse",
  "research.attempt.label": "Prover attempt (JSON)",
  "research.attempt.help": "Your prover agent's output; the proof itself stays at proof_ref in the workspace",
  "research.attempt.placeholder": '{"id":"a1","direction_id":"dir-main","method":"algebraic","summary":"...","proof_ref":"workspace/a1.md","claimed_fragments":[{"statement":"..."}]}',
  "research.attempt.action": "Record attempt",
  "research.verdicts.label": "Verifier verdicts (JSON)",
  "research.verdicts.help": "A draft is accepted only when BOTH the individual verdict passes and the cross-draft verdict accepts it",
  "research.verdicts.placeholder": '{"individual":[{"attempt_id":"a1","individual_pass":false,"objections":[{"verifier":"v1","step":2,"text":"..."}],"fragment_verdicts":[{"statement":"...","accepted":true}]}],"cross":{"accepted_attempt_ids":[],"shared_blind_spots":["..."]}}',
  "research.verdicts.action": "Submit verdicts",
  "research.summary.title": "Round {round} closed",
  "research.summary.accepted": "Draft {id} cleared both verification stages — consolidate it.",
  "research.summary.rejected": "All drafts rejected; {promoted} fragment(s) promoted to the ledger, {exclusions} exclusion(s) recorded, {notes} advisor note(s).",
  "research.summary.budget": "The round budget is exhausted; start a new session to continue.",
  "research.advisor.title": "Process advisor",
  "research.record.title": "Attempt record",
  "research.record.round": "Round",
  "research.record.attempt": "Attempt",
  "research.record.direction": "Direction",
  "research.record.outcome": "Outcome",
  "research.record.accepted": "Accepted",
  "research.record.rejected": "Rejected",
  "research.ledger.title": "Verified ledger",
  "research.ledger.receipt": "receipt",
  "research.error.title": "The harness refused that",
  "research.error.directions": "Add at least one direction as id|claim.",
  "research.error.json": "That is not valid JSON.",
  "connections.joinHelper.title": "Join file helper",
  "connections.joinHelper.subtitle": "Paste a .p2pjoin file a gateway gave you; the app reads it locally.",
  "connections.joinHelper.inputLabel": "Contents of the .p2pjoin file",
  "connections.joinHelper.valid": "Valid join file",
  "connections.joinHelper.invalid": "Not a usable join file",
  "connections.joinHelper.expiry": "Valid until",
  "connections.joinHelper.caPinned": "TLS certificate pin present",
  "connections.joinHelper.caMissing": "No TLS certificate pin (check the address yourself)",
  "connections.joinHelper.tokenShape": "Enrollment token:",
  "connections.joinHelper.whereToPut":
    "Give this file to the node the way your gateway says (usually saved as .p2pjoin in the node's config folder). This app never sends it anywhere and never shows the enrollment token.",
  // SHP-1: path locks between agents (Develop, Coordinator).
  "guards.toast": "Guard rails",
  "guards.locks.title": "Locked paths",
  "guards.locks.subtitle": "Agents ask for a file before they change it, so two of them never overwrite each other. This is a courtesy between agents, not protection against a program that does not ask.",
  "guards.locks.none": "No agent holds a path right now.",
  "guards.locks.folder": "Locked paths in {folder}",
  "guards.locks.whole": "the whole folder",
  "guards.locks.held": "held",
  "guards.locks.left": "ends in {minutes} min unless it is still working",
  "guards.locks.waiting": "waiting, place {position}",
  "guards.locks.unlock": "Unlock",
  "guards.locks.unlockPath": "Unlock {path}",
  "guards.locks.unlocked": "Unlocked.",
  // SHP-14: budgets for agent work.
  "guards.budget.title": "Budgets",
  "guards.budget.subtitle": "What agents may spend. Everything that a run with a budget starts spends from the same budget. At the end the run stops, is saved, and can go on.",
  "guards.budget.none": "No budgets yet. Make one in a terminal, for example:",
  "guards.budget.one": "Budget {label}",
  "guards.budget.turns": "turns",
  "guards.budget.tokens": "tokens",
  "guards.budget.seconds": "seconds of model time",
  "guards.budget.of": "{used} of {limit} {kind}",
  "guards.budget.estimated": "({n} estimated)",
  "guards.budget.inFlight": "calls running: {n}",
  "guards.budget.pause": "Pause",
  "guards.budget.paused": "Paused. A call that is running still ends.",
  "guards.budget.resume": "Resume budget",
  "guards.budget.resumed": "Agents can spend again.",
  "guards.budget.extend": "Extend",
  "guards.budget.extended": "The budget was extended.",
  "guards.budget.add": "Add {kind}",
  "guards.budget.save": "Add to the budget",
} as const;

export type StringKey = keyof typeof EN_STRINGS;

/** Substitutes `{name}` placeholders with plain text values. */
function interpolate(template: string, vars?: Record<string, string | number>): string {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) =>
    Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : match,
  );
}

/**
 * Looks up `key` in the catalog. A missing key renders as the key itself so a mistake is visible
 * on screen instead of silently blank, and `npm run check:i18n` fails the build for it.
 */
export function t(key: string, vars?: Record<string, string | number>): string {
  const value = (EN_STRINGS as Readonly<Record<string, string>>)[key];
  if (value === undefined) return key;
  return interpolate(value, vars);
}
