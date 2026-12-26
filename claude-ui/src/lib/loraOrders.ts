/**
 * File: claude-ui/src/lib/loraOrders.ts
 * Security summary: CWE-20, CWE-79, CWE-200, CWE-400, CWE-451, NIST AC-4 (details below).
 * Purpose: Pure helpers for "Where to train" in the Train LoRA card (plan row LTS-8): who can read the training data in
 *          each choice, the body of an order, the answer shape of `GET /v1/nexus/training/orders`, and plain words for
 *          every state.
 * Inputs: the person's form and runtime answers (untrusted JSON that already passed the shell's size caps).
 * Outputs: bodies for `loraOrderNew` and `loraOrderRelease`, and display text. No I/O.
 * Security:
 *  - Each choice says who can read the data before anything is filled in (CWE-451); the network needs its own tick that
 *    the data is public, and there is no default for it (NIST AC-4, CWE-200).
 *  - Provider keys must be 64 hex digits, numbers are range-checked (CWE-20); the runtime checks everything again.
 *  - Unknown codes are shown shortened, lists are cut (CWE-400); the view renders everything as React text (CWE-79).
 * Dependencies: none.
 */

export type TrainPlace = "local" | "trusted" | "open";

/** The three choices, with the plain words of plan section 6.2. */
export const TRAIN_PLACES: readonly { value: TrainPlace; label: string; readers: string; protects: string }[] = [
  { value: "local", label: "This computer", readers: "Nobody else.", protects: "The data never leaves this computer." },
  {
    value: "trusted",
    label: "Machines I trust",
    readers: "The machine you choose can read all of it.",
    protects: "You name the machines. The file is encrypted on the way and deleted after the job, but deletion on another machine is a promise nobody can prove.",
  },
  {
    value: "open",
    label: "The network",
    readers: "A machine you do not know can read it, and may pass it on.",
    protects: "Nothing protects the data. Only send what everybody may read.",
  },
];

/** What the person typed; numbers are still text. */
export interface OrderForm {
  name: string;
  model: string;
  data: string;
  heldout: string;
  /** Provider keys, separated by spaces, commas or new lines. */
  machines: string;
  isPublic: boolean;
  rank: string;
  alpha: string;
  lr: string;
  steps: string;
  batch: string;
  maxHours: string;
  validDays: string;
  priceCap: string;
}

const jsonl = (p: string) => /^(\/|[A-Za-z]:[\\/]|\\\\).+\.jsonl$/i.test(p.trim());
const int = (s: string, lo: number, hi: number): number | null => (/^\d{1,9}$/.test(s.trim()) && Number(s) >= lo && Number(s) <= hi ? Number(s) : null);
const pos = (s: string, hi: number): number | null => (s.trim() !== "" && Number(s) > 0 && Number(s) <= hi ? Number(s) : null);

/** The provider keys in `text`, or null when one of them is not a key. */
export function machineKeys(text: string): string[] | null {
  const keys = text.toLowerCase().split(/[\s,]+/).filter(Boolean);
  return keys.length <= 64 && keys.every((k) => /^[0-9a-f]{64}$/.test(k)) ? [...new Set(keys)] : null;
}

/** The body of `loraOrderNew`, or what is still wrong with the form. */
export function orderBody(place: TrainPlace, f: OrderForm): { body: Record<string, unknown> } | { problem: string } {
  const keys = machineKeys(f.machines);
  const n = {
    rank: int(f.rank, 1, 64),
    alpha: pos(f.alpha, 1024),
    lr: pos(f.lr, 1),
    steps: int(f.steps, 1, 100_000),
    batch: int(f.batch, 1, 64),
    max_hours: int(f.maxHours, 1, 24),
    valid_days: int(f.validDays, 1, 30),
    price_cap: int(f.priceCap || "0", 0, 999_999_999),
  };
  const problem = place === "local"
    ? "Training on this computer needs no job."
    : !f.model
      ? "Choose a model."
      : !/^[\p{L}\p{N} ._()-]{1,64}$/u.test(f.name.trim())
        ? "Job name: letters, digits, spaces and . _ - ( ), at most 64."
        : !jsonl(f.data)
          ? "Training data: the full path of a .jsonl file with one {\"prompt\", \"answer\"} object per line."
          : !jsonl(f.heldout)
            ? "Rows for your own check: the full path of a second .jsonl file. It never leaves this computer."
            : f.data.trim() === f.heldout.trim()
              ? "The rows for your own check must be other rows than the training data."
              : place === "trusted" && !keys?.length
                ? "Machines you trust: paste the key of at least one machine (64 letters and digits)."
                : place === "open" && !f.isPublic
                  ? "Tick that everybody may read this data, or choose machines you trust."
                  : n.rank === null || n.alpha === null || n.lr === null || n.steps === null || n.batch === null
                    ? "Rank 1 to 64, alpha up to 1024, learning rate up to 1, steps 1 to 100,000, batch 1 to 64."
                    : n.max_hours === null || n.valid_days === null || n.price_cap === null
                      ? "Hours 1 to 24, days 1 to 30, credits a whole number from 0."
                      : "";
  if (problem) return { problem };
  return {
    body: {
      name: f.name.trim(),
      model: f.model,
      data: f.data.trim(),
      heldout: f.heldout.trim(),
      placement: place,
      // SECURITY: only what belongs to the choice is sent, so a key left in the form cannot widen a job (NIST AC-4).
      ...(place === "trusted" ? { providers: keys } : { public: true }),
      ...n,
    },
  };
}

/** The provider the runtime would choose (`nexus_distil::claim::Pick`). */
export interface OrderPick {
  claim_cid: string;
  provider: string;
  standing: { accepted: number; rejected: number; disputed?: number };
  others: number;
}

/** One order as the runtime shows it (`lora_orders.rs`, `view`). */
export interface OrderView {
  job_cid: string;
  name: string;
  model: string;
  placement: string;
  state: string;
  created_at: string;
  expires_at: string;
  rows: number;
  steps: number;
  max_hours: number;
  price_cap: number;
  sent?: { provider: string; claim_cid: string; at: string };
  offers?: { pick?: OrderPick | null; none_because?: string; refused?: { provider: string; reason: string }[] };
  outcome?: {
    state: string;
    reason?: string;
    loss?: { before_micro: number; after_micro: number } | null;
    answers?: { n: number; before: number; after: number } | null;
    answers_verdict?: string | null;
    generation?: { model: string; update_id: string };
    not_stored?: string;
  };
}

/** The whole answer of the route. */
export interface OrdersView {
  ok: boolean;
  available: boolean;
  busy?: boolean;
  own_key?: string | null;
  exchange?: string;
  orders: OrderView[];
}

const REASONS: Record<string, string> = {
  no_claim_holds: "no offer can be used yet",
  provider_not_admitted: "not one of the machines you named",
  not_named: "not one of the machines you named",
  claim_not_live: "the offer has run out",
  no_data_key: "its encryption key is missing",
  data_key_expired: "its encryption key has run out",
  trained_it_before: "it already trained this once",
  job_expired: "the job has run out",
  loss_gain_too_small: "it did not learn enough",
  answers_got_worse: "its answers got worse",
  not_as_ordered: "it was not trained as you ordered",
  not_served: "the runtime does not list this model in its models folder",
};

/** Plain words for a code; an unknown one is shown shortened, without underscores. */
export function orderReason(code: string | undefined | null): string {
  if (!code) return "no reason given";
  return Object.hasOwn(REASONS, code) ? REASONS[code] : code.replaceAll("_", " ").slice(0, 160);
}

/** A key short enough to read aloud, long enough to compare. */
export const shortKey = (k: string) => (k.length > 20 ? `${k.slice(0, 8)}…${k.slice(-8)}` : k);

/** What is known about the machine that would get the data. */
export function pickText(p: OrderPick): string {
  const s = p.standing;
  const bad = s.rejected + (s.disputed ?? 0);
  const past = s.accepted + bad === 0 ? "it has not worked for you before" : `you accepted ${s.accepted} of its ${s.accepted + bad} earlier adapters`;
  return `Machine ${shortKey(p.provider)} would train it; ${past}.${p.others > 0 ? ` ${p.others} more can do it.` : ""}`;
}

/** Where an order stands, in one or two sentences. */
export function orderText(o: OrderView): string {
  const to = o.sent ? `machine ${shortKey(o.sent.provider)}` : "the machine";
  switch (o.state) {
    case "waiting": {
      const refused = o.offers?.refused?.slice(0, 3).map((r) => `${shortKey(r.provider)}: ${orderReason(r.reason)}`) ?? [];
      return `Waiting for a machine that wants to train it, until ${o.expires_at.slice(0, 10)}.${refused.length ? ` Not usable: ${refused.join("; ")}.` : ""}`;
    }
    case "offers":
      return o.offers?.pick ? pickText(o.offers.pick) : "There are offers.";
    case "sent":
      return `The encrypted data is ready for ${to}. Waiting for its adapter.`;
    case "returned":
      return `The adapter of ${to} is here. Check it before you use it.${o.price_cap > 0 ? " Without your answer a gateway pays the machine after seven days." : ""}`;
    case "checking":
      return "Measuring the adapter with your own rows.";
    case "expired":
      return "Nobody trained it in time. Your data was not sent, or the machine never answered.";
    case "not_trained":
      return `The machine sent no adapter: ${orderReason(o.outcome?.reason)}.`;
    case "rejected":
      return `Rejected: ${orderReason(o.outcome?.reason)}.`;
    case "accepted": {
      const { loss, answers, answers_verdict, generation, not_stored } = o.outcome ?? { state: "" };
      const l = loss && loss.before_micro > 0 ? ` The error on your rows changed by ${(((loss.after_micro - loss.before_micro) / loss.before_micro) * 100).toFixed(1)} %.` : "";
      // Accepted is not proven better: only the answers can say so.
      const a = answers ? ` Right answers: ${answers.before} before, ${answers.after} after, of ${answers.n}${answers_verdict === "better" ? ", clearly more than chance" : " (no clear difference)"}.` : "";
      return `Accepted.${l}${a} ${generation ? `Stored for ${generation.model}, off until you enable it in Passive training.` : `Not stored for the model: ${orderReason(not_stored)}.`}`;
    }
    default:
      return orderReason(o.state);
  }
}
