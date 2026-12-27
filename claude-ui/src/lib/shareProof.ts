/**
 * File: claude-ui/src/lib/shareProof.ts
 * Purpose: pure logic of "What was measured" on the Swarm page (community sharing hub plan row CSH-28,
 *          docs/features/community-sharing-hub.md). A shared adapter or model may carry signed records: benchmark
 *          results, the training run that made it, and the training job on another machine that made it (plan row LTS-5). The runtime checks the signatures and decides what counts; this
 *          file reads its answer and says in plain words what was measured, by whose key, and who measured it again.
 * Security: CWE-20 / NIST SP 800-53 SI-10 (every field is type-checked against an allow-list or a range), CWE-451 (a
 *          second key is never called a second person, a lone result is never called checked, and a row that cannot be
 *          read is counted, not hidden), CWE-150 / CWE-117 (control and direction characters are removed), CWE-400
 *          (rows and texts are capped), CWE-79 (the text is only ever rendered as React text nodes), OWASP ASVS V5.1.
 * Inputs:  untyped JSON of `GET /v1/nexus/swarm/share/proof` (crates/nexus-runtime/src/share_proof.rs).
 * Outputs: typed rows and sentences. No DOM, no network.
 * Trust boundary: the runtime is local, but model names, licences and hardware names in its answer come from records
 *          that strangers signed, so nothing in them is trusted.
 * Dependencies: lib/sharePreview (cleanText, MAX_PROOFS); no third-party package.
 */
import { cleanText, MAX_PROOFS } from "./sharePreview";

const HEX64 = /^[0-9a-f]{64}$/;
const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;

const VERDICTS = ["better", "worse", "no_clear_difference", "counts_only"] as const;
type Verdict = (typeof VERDICTS)[number];

/** Whose key signed a record. */
export interface ProofSigner {
  /** Ed25519 key, 64 hex characters. */
  key: string;
  /** The same key signed the item: the publisher measured their own work. */
  publisher: boolean;
  /** The key is on the person's own list (`bench_known_keys` in swarm.json). */
  known: boolean;
}

/** Right answers to the same questions before and after a training run. */
export interface ProofAnswers {
  n: number;
  before: number;
  after: number;
  verdict: Verdict;
}

/** One benchmark result. Values are in millionths of the benchmark's unit. */
export interface ProofScore {
  file: string;
  benchmark: string;
  title: string;
  /** Null when this version of NEXUS does not know the benchmark. */
  unit: string | null;
  lowerIsBetter: boolean;
  valueMicro: number;
  /** The range that the result states, or null. */
  range: { lowMicro: number; highMicro: number } | null;
  items: number;
  shots: number;
  thinking: string;
  tools: boolean;
  harness: string;
  hardware: string;
  /** Day of the measurement, `2026-12-22`. */
  day: string;
  signer: ProofSigner;
}

/** Another key that measured a training run again. */
export interface ProofCheck {
  file: string;
  agrees: boolean;
  lossBeforeMicro: number;
  lossAfterMicro: number;
  answers: ProofAnswers | null;
  hardware: string;
  day: string;
  signer: ProofSigner;
}

/** The training run that made an adapter. */
export interface ProofTraining {
  file: string;
  /** The model whose answers were learnt, when the package holds the plan of the run. */
  teacher: { name: string; licence: string } | null;
  trainRows: number;
  heldoutRows: number;
  lossBeforeMicro: number;
  lossAfterMicro: number;
  answers: ProofAnswers | null;
  /** The training text was searched for benchmark questions. */
  overlapChecked: boolean;
  /** The adapter names its exact base file and the run used that file. */
  baseChecked: boolean;
  hardware: string;
  day: string;
  signer: ProofSigner;
  /** Other keys that agree, how many of those are on the person's own list, and how many disagree. */
  agree: number;
  agreeKnown: number;
  disagree: number;
  checks: ProofCheck[];
}

/** A requester's own measurement of a training job. */
export interface ProofVerdict {
  file: string;
  accepted: boolean;
  /** `accepted`, or a code that says why not. */
  reason: string;
  /** Null when the adapter was refused before anything was measured. */
  loss: { beforeMicro: number; afterMicro: number } | null;
  heldoutRows: number;
  answers: ProofAnswers | null;
  day: string;
  signer: ProofSigner;
}

/** The training job on another machine that made an adapter. */
export interface ProofService {
  file: string;
  lossBeforeMicro: number;
  lossAfterMicro: number;
  hardware: string;
  day: string;
  signer: ProofSigner;
  /** Other keys that accepted the result, how many of those are on the person's own list, and how many refused it. */
  accepted: number;
  acceptedKnown: number;
  refused: number;
  verdicts: ProofVerdict[];
}

/** The checked answer of `shareProof`. */
export interface ProofReport {
  /** Records that the signed file list names. */
  listed: number;
  /** False: the item is not on this computer, so its records could not be read yet. */
  read: boolean;
  scores: ProofScore[];
  trainings: ProofTraining[];
  /** Empty also for a runtime from before 2026-12-27, which does not send them. */
  services: ProofService[];
  /** Records that do not count, with the reason as a code for {@link notCountedText}. */
  notCounted: { file: string; code: string }[];
  /** Rows of the answer that this page could not read. They are counted, so that nothing is hidden. */
  unreadable: number;
}

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const rows = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const isCount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const isMicro = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v);

/** A text with at least one visible character, cleaned and capped; null for anything else. */
function text(v: unknown, max: number): string | null {
  return cleanText(v, max)?.trim() || null;
}

function parseSigner(v: unknown): ProofSigner | null {
  const o = rec(v);
  // SECURITY: "known" and "publisher" count only as real booleans, so a broken answer never raises trust (CWE-20).
  return typeof o.key === "string" && HEX64.test(o.key) ? { key: o.key, publisher: o.publisher === true, known: o.known === true } : null;
}

/** `undefined` for an answer that is there but wrong, so that its whole row counts as unreadable. */
function parseAnswers(v: unknown): ProofAnswers | null | undefined {
  if (v === undefined || v === null) return null;
  const o = rec(v);
  const verdict = VERDICTS.find((x) => x === o.verdict);
  if (!verdict || !isCount(o.n) || !isCount(o.before) || !isCount(o.after) || o.before > o.n || o.after > o.n) return undefined;
  return { n: o.n, before: o.before, after: o.after, verdict };
}

/** The day of a UTC time as the records write it; null for anything else. */
const day = (v: unknown): string | null => (typeof v === "string" && TIME.test(v) ? v.slice(0, 10) : null);

function parseScore(v: unknown): ProofScore | null {
  const o = rec(v);
  const [file, benchmark, signer, at] = [text(o.file, 200), text(o.benchmark, 64), parseSigner(o.signer), day(o.created_at)];
  if (!file || !benchmark || !signer || !at || !isMicro(o.value_micro) || !isCount(o.items) || !isCount(o.shots)) return null;
  const range = isMicro(o.low_micro) && isMicro(o.high_micro) && o.low_micro <= o.value_micro && o.value_micro <= o.high_micro;
  return {
    file,
    benchmark,
    title: text(o.title, 120) ?? benchmark,
    unit: text(o.unit, 60),
    lowerIsBetter: o.lower_is_better === true,
    valueMicro: o.value_micro,
    range: range ? { lowMicro: o.low_micro as number, highMicro: o.high_micro as number } : null,
    items: o.items,
    shots: o.shots,
    thinking: text(o.thinking, 32) ?? "not stated",
    tools: o.tools === true,
    harness: text(o.harness, 64) ?? "not stated",
    hardware: text(o.hardware, 120) ?? "not stated",
    day: at,
    signer,
  };
}

function parseCheck(v: unknown): ProofCheck | null {
  const o = rec(v);
  const [file, signer, at, answers] = [text(o.file, 200), parseSigner(o.signer), day(o.created_at), parseAnswers(o.answers)];
  if (!file || !signer || !at || answers === undefined || typeof o.agrees !== "boolean" || !isMicro(o.loss_before_micro) || !isMicro(o.loss_after_micro)) return null;
  return { file, agrees: o.agrees, lossBeforeMicro: o.loss_before_micro, lossAfterMicro: o.loss_after_micro, answers, hardware: text(o.hardware, 120) ?? "not stated", day: at, signer };
}

/** One training run, and how many of its checks could not be read. */
type TrainingRow = { row: ProofTraining; lost: number };

function parseTraining(v: unknown): TrainingRow | null {
  const o = rec(v);
  const [file, signer, at, answers] = [text(o.file, 200), parseSigner(o.signer), day(o.created_at), parseAnswers(o.answers)];
  if (!file || !signer || !at || answers === undefined) return null;
  if (!isCount(o.train_rows) || !isCount(o.heldout_rows) || !isMicro(o.loss_before_micro) || !isMicro(o.loss_after_micro)) return null;
  if (!isCount(o.agree) || !isCount(o.agree_known) || !isCount(o.disagree) || o.agree_known > o.agree) return null;
  const all = rows(o.checks).slice(0, MAX_PROOFS);
  const checks = all.map(parseCheck).filter((c): c is ProofCheck => c !== null);
  const teacher = text(rec(o.teacher).name, 120);
  return {
    row: {
      file,
      teacher: teacher ? { name: teacher, licence: text(rec(o.teacher).licence, 64) ?? "licence not stated" } : null,
      trainRows: o.train_rows,
      heldoutRows: o.heldout_rows,
      lossBeforeMicro: o.loss_before_micro,
      lossAfterMicro: o.loss_after_micro,
      answers,
      overlapChecked: o.overlap_checked === true,
      baseChecked: o.base_checked === true,
      hardware: text(o.hardware, 120) ?? "not stated",
      day: at,
      signer,
      agree: o.agree,
      agreeKnown: o.agree_known,
      disagree: o.disagree,
      checks,
    },
    lost: all.length - checks.length,
  };
}

function parseVerdict(v: unknown): ProofVerdict | null {
  const o = rec(v);
  const [file, signer, at, answers, reason] = [text(o.file, 200), parseSigner(o.signer), day(o.created_at), parseAnswers(o.answers), text(o.reason, 64)];
  if (!file || !signer || !at || !reason || answers === undefined || typeof o.accepted !== "boolean" || !isCount(o.heldout_rows)) return null;
  const loss = isMicro(o.loss_before_micro) && isMicro(o.loss_after_micro) ? { beforeMicro: o.loss_before_micro, afterMicro: o.loss_after_micro } : null;
  // SECURITY: nobody accepts without numbers, so such a row is broken and is counted as unreadable (CWE-345).
  if (o.accepted && !loss) return null;
  return { file, accepted: o.accepted, reason, loss, heldoutRows: o.heldout_rows, answers, day: at, signer };
}

function parseService(v: unknown): { row: ProofService; lost: number } | null {
  const o = rec(v);
  const [file, signer, at] = [text(o.file, 200), parseSigner(o.signer), day(o.created_at)];
  if (!file || !signer || !at || !isMicro(o.loss_before_micro) || !isMicro(o.loss_after_micro)) return null;
  if (!isCount(o.accepted) || !isCount(o.accepted_known) || !isCount(o.refused) || o.accepted_known > o.accepted) return null;
  const all = rows(o.verdicts).slice(0, MAX_PROOFS);
  const verdicts = all.map(parseVerdict).filter((x): x is ProofVerdict => x !== null);
  return {
    row: {
      file,
      lossBeforeMicro: o.loss_before_micro,
      lossAfterMicro: o.loss_after_micro,
      hardware: text(o.hardware, 120) ?? "not stated",
      day: at,
      signer,
      accepted: o.accepted,
      acceptedKnown: o.accepted_known,
      refused: o.refused,
      verdicts,
    },
    lost: all.length - verdicts.length,
  };
}

/**
 * Reads the answer of `shareProof`; null when it is not one (an older runtime, or a refusal).
 *
 * Security: a row that is malformed is not shown, but it is counted in `unreadable`, so the page never looks complete
 * when it is not (CWE-451).
 */
export function parseProof(v: unknown): ProofReport | null {
  const o = rec(v);
  if (o.ok !== true || typeof o.read !== "boolean" || !isCount(o.listed)) return null;
  const [s, t, j, n] = [rows(o.scores), rows(o.trainings), rows(o.services), rows(o.not_counted)].map((a) => a.slice(0, MAX_PROOFS));
  const scores = s.map(parseScore).filter((x): x is ProofScore => x !== null);
  const trainings = t.map(parseTraining).filter((x): x is TrainingRow => x !== null);
  const services = j.map(parseService).filter((x) => x !== null);
  const notCounted = n
    .map((x) => ({ file: text(rec(x).file, 200), code: text(rec(x).code, 64) }))
    .filter((x): x is { file: string; code: string } => x.file !== null && x.code !== null);
  return {
    listed: Math.min(o.listed, MAX_PROOFS),
    read: o.read,
    scores,
    trainings: trainings.map((x) => x.row),
    services: services.map((x) => x.row),
    notCounted,
    unreadable:
      s.length - scores.length + (t.length - trainings.length) + (j.length - services.length) + (n.length - notCounted.length) +
      [...trainings, ...services].reduce((sum, x) => sum + x.lost, 0),
  };
}

/** `count` with the right form of the word: `1 record`, `3 records`. */
const many = (count: number, one: string, more = `${one}s`): string => `${count.toLocaleString("en-US")} ${count === 1 ? one : more}`;

/** The badge of a listing or an installed item that carries records; null when it has none. */
export function proofBadge(count: number): string | null {
  // The count is what the signed file list names. What the records say is known only after they were read.
  return count > 0 ? `Has ${many(count, "signed test record")}` : null;
}

/** True for a unit that is a share of 1, which people read as a percentage. */
const isShare = (unit: string): boolean => /^(fraction|win rate)/.test(unit);

/** The value of a score with its range, in the unit of the benchmark. */
export function scoreText(s: ProofScore): string {
  const share = s.unit !== null && isShare(s.unit);
  const number = (micro: number): string => (share ? (micro / 10_000).toFixed(1) : (micro / 1_000_000).toFixed(2));
  const range = s.range ? ` (range ${number(s.range.lowMicro)} to ${number(s.range.highMicro)})` : "";
  const unit = share ? " percent" : s.unit !== null ? ` ${s.unit}` : "";
  return `${number(s.valueMicro)}${unit}${range} on ${many(s.items, "question")}${s.lowerIsBetter ? ". Lower is better" : ""}`;
}

/** How a score was measured: the same model scores differently with other settings. */
export function scoreHow(s: ProofScore): string {
  return [
    s.shots === 0 ? "no worked examples in the prompt" : `${many(s.shots, "worked example")} in the prompt`,
    `thinking: ${s.thinking}`,
    s.tools ? "with tools" : "without tools",
    `asked with ${s.harness}`,
    s.hardware,
    s.day,
  ].join(" · ");
}

/**
 * Whose key signed a record, in words.
 *
 * Security: keys are free, so a key is never called a person, and a key that is not on the person's own list is named
 * as such (CWE-345, CWE-451).
 */
export function signerText(s: ProofSigner): string {
  const short = `${s.key.slice(0, 16)}…`;
  if (s.publisher) return s.known ? `the publisher's own key ${short}, which is on your list` : `the publisher's own key ${short}`;
  return s.known ? `key ${short}, which is on your list` : `key ${short}, which is not on your list`;
}

/** A loss in millionths, as people write it. */
const loss = (micro: number): string => (micro / 1_000_000).toFixed(3);

const VERDICT_TEXT: Record<Verdict, string> = {
  better: "clearly better",
  worse: "clearly worse",
  no_clear_difference: "no clear difference",
  counts_only: "too little is stated to tell whether that is a real difference",
};

/** Before and after of a training run or of a check, on questions that were not part of the training. */
export function beforeAfter(x: { answers: ProofAnswers | null; lossBeforeMicro: number; lossAfterMicro: number }): string {
  const a = x.answers;
  const right = a ? `Right answers: ${a.before} of ${a.n} before, ${a.after} of ${a.n} after (${VERDICT_TEXT[a.verdict]}). ` : "";
  return `${right}Loss: ${loss(x.lossBeforeMicro)} before, ${loss(x.lossAfterMicro)} after. Lower is better.`;
}

/** What the adapter learnt from, in one sentence. */
export function trainedOn(t: ProofTraining): string {
  const teacher = t.teacher ? `the answers of ${t.teacher.name} (${t.teacher.licence}), ` : "";
  return `Trained on ${teacher}${many(t.trainRows, "example")}. Tested on ${many(t.heldoutRows, "example")} that ${t.heldoutRows === 1 ? "was" : "were"} not part of the training.`;
}

/** Who measured a training run again. A disagreement always shows, and "again" is only what the records here hold. */
export function checksText(t: ProofTraining): string {
  const total = t.agree + t.disagree;
  if (total === 0) return "The records hold no second measurement with another key.";
  const known = t.agree === 0 ? "" : t.agreeKnown === 0 ? " (none of them is on your list)" : ` (${t.agreeKnown} of them on your list)`;
  const parts = [t.agree > 0 ? `${t.agree} ${t.agree === 1 ? "agrees" : "agree"}${known}` : null, t.disagree > 0 ? `${t.disagree} ${t.disagree === 1 ? "disagrees" : "disagree"}` : null];
  return `Measured again with ${many(total, "other key")}: ${parts.filter((p) => p !== null).join(", ")}.`;
}

/** What the machine that trained as a job measured, on examples that were not part of the training. */
export const serviceText = (j: ProofService): string => beforeAfter({ answers: null, lossBeforeMicro: j.lossBeforeMicro, lossAfterMicro: j.lossAfterMicro });

/** Who judged a training job. The publisher's own verdict is not in here, and a refusal always shows. */
export function verdictsText(j: ProofService): string {
  const total = j.accepted + j.refused;
  if (total === 0) return "The records hold no verdict with another key than the trainer's and the publisher's.";
  const known = j.accepted === 0 ? "" : j.acceptedKnown === 0 ? " (none of them is on your list)" : ` (${j.acceptedKnown} of them on your list)`;
  const parts = [j.accepted > 0 ? `${j.accepted} accepted it${known}` : null, j.refused > 0 ? `${j.refused} refused it` : null];
  return `Judged with ${many(total, "other key")}: ${parts.filter((p) => p !== null).join(", ")}.`;
}

/** One verdict in words. */
export function verdictText(v: ProofVerdict): string {
  const what = v.accepted ? "Accepted" : `Refused (${v.reason})`;
  if (!v.loss) return `${what}, signed with ${signerText(v.signer)}. Nothing was measured.`;
  return `${what}, signed with ${signerText(v.signer)}. ${beforeAfter({ answers: v.answers, lossBeforeMicro: v.loss.beforeMicro, lossAfterMicro: v.loss.afterMicro })} Measured on ${many(v.heldoutRows, "example")}.`;
}

/** What a reader has to know about a training run before trusting its numbers. */
export function trainingNotes(t: ProofTraining): string[] {
  const out: string[] = [];
  if (!t.overlapChecked) out.push("Nobody searched the training text for benchmark questions, so benchmark scores of this adapter can be too high.");
  if (!t.baseChecked) out.push("The adapter does not name its exact base file, so NEXUS could not compare it with the model of this run.");
  return out;
}

/** Why a record does not count. The runtime sends plain codes. */
const REASONS: Record<string, string> = {
  proof_of_another_file: "It is about another file than this item.",
  bad_value: "It states a number that this benchmark cannot give.",
  other_base: "It was measured on another base model than the one this adapter is for.",
  own_check: "The trainer or the publisher signed this check or verdict, so it is no second opinion.",
  other_rows: "The check used other questions than the training run.",
  run_not_counted: "It belongs to a training run that is missing here or does not count.",
  unknown_format: "This version of NEXUS does not know this kind of record.",
  pq_required: "It has no post-quantum signature, and this computer asks for one.",
  bad_signature: "Its signature is wrong.",
  malformed_signature: "Its signature is damaged.",
  gate_not_passed: "The numbers of this training run do not add up to an improvement.",
  bad_answers: "Its counts of right answers do not add up.",
};

/** Why a record does not count, in one sentence. A code without a sentence here is named. */
export function notCountedText(code: string): string {
  // SECURITY: only the table's own keys, so a code such as `constructor` finds nothing (CWE-1321).
  return Object.hasOwn(REASONS, code) ? REASONS[code] : `It does not follow the rules for such records (${code}).`;
}

/** The first sentence under "What was measured". */
export function proofSummary(r: ProofReport): string {
  if (r.listed === 0) return "This item has no signed test records.";
  if (!r.read) return `This item has ${many(r.listed, "signed test record")}. You can read ${r.listed === 1 ? "it" : "them"} when the item is on this computer.`;
  if (r.scores.length === 0 && r.trainings.length === 0 && r.services.length === 0) return "None of the signed records of this item counts.";
  return "Every number here comes from a signed record about exactly this file. The words of the publisher are not used.";
}
