/**
 * File: claude-ui/src/lib/pickers.ts
 * Purpose: The rules behind the "pick, don't type" controls (roadmap UIX-07, cross-cutting rule CCR-3): filtering and
 *          keyboard movement in a list of choices, adding and removing entries of a separated list, stepping a number
 *          inside its limits, and the shared ready-made choices (licences, context sizes, memory sizes and others).
 *          The components are in components/pickers.tsx. Everything here is pure, so it is tested without a browser.
 * Inputs: text typed by the person, and choices from the app or from a local service (untrusted text).
 * Outputs: plain strings and arrays. Nothing here checks a value for use: each screen and the service behind it keep
 *          their own checks, because typing any value by hand always stays possible.
 * Security: choices are capped in number and length before they are drawn (CWE-400), matched by plain substring and
 *           never as a pattern (no ReDoS, CWE-1333), and rendered by React as text only (CWE-79).
 */

/** One choice in a list. `value` goes into the box; `label` and `detail` only explain it. */
export interface Choice {
  value: string;
  label?: string;
  detail?: string;
}

/** How a box that holds several entries separates them. */
export type ListSeparator = "comma" | "space";

/** Most choices drawn at once; the person narrows a longer list by typing. */
export const MAX_SHOWN = 60;
/** Most choices kept from a source, and the longest value taken from one. */
export const MAX_CHOICES = 2000;
export const MAX_CHOICE_CHARS = 1024;

/**
 * Turns choices from any source into a clean list: strings become choices, and empty, overlong and repeated values go.
 * @param raw Strings or choices, for example names read from a local service.
 * SECURITY: a service answer can be large or malformed, so the count and length are capped here (CWE-20, CWE-400).
 */
export function cleanChoices(raw: readonly (string | Choice)[]): Choice[] {
  const seen = new Set<string>();
  const out: Choice[] = [];
  for (const r of raw) {
    const c: Choice = typeof r === "string" ? { value: r } : r;
    if (typeof c?.value !== "string" || c.value.length > MAX_CHOICE_CHARS || seen.has(c.value)) continue;
    // An empty value is only meaningful with a label ("Automatic", "All sessions").
    if (c.value === "" && !c.label) continue;
    seen.add(c.value);
    out.push(c);
    if (out.length >= MAX_CHOICES) break;
  }
  return out;
}

/** The entries of a separated list, trimmed, without empty ones. */
export function splitList(text: string, sep: ListSeparator): string[] {
  return (sep === "comma" ? text.split(/[,\n]/) : text.split(/\s/)).map((t) => t.trim()).filter(Boolean);
}

/** The part of a separated list the person is typing now (after the last separator). */
export function typedPart(text: string, sep: ListSeparator | undefined): string {
  if (!sep) return text.trim();
  const parts = sep === "comma" ? text.split(/[,\n]/) : text.split(/\s/);
  return (parts[parts.length - 1] ?? "").trim();
}

/**
 * Adds a choice to a separated list, or takes it out when it is already there.
 * A half-typed last entry that the choice completes is replaced, so typing "mi" and picking "MIT" gives "MIT".
 */
export function toggleInList(text: string, value: string, sep: ListSeparator): string {
  const glue = sep === "comma" ? ", " : " ";
  const items = splitList(text, sep);
  if (items.includes(value)) return items.filter((x) => x !== value).join(glue);
  const last = typedPart(text, sep);
  if (last && value.toLowerCase().includes(last.toLowerCase())) items.pop();
  return [...items, value].join(glue);
}

/**
 * The choices to show. With `query` empty, or when `browse` is true (the person opened the list with the button or an
 * arrow key), every choice shows; otherwise those whose value, label or detail holds the typed text, best match first.
 */
export function matchChoices(choices: readonly Choice[], query: string, browse: boolean): Choice[] {
  const q = query.trim().toLowerCase();
  if (browse || !q) return choices.slice(0, MAX_SHOWN);
  const rank = (c: Choice): number => {
    const v = c.value.toLowerCase();
    const l = (c.label ?? "").toLowerCase();
    if (v.startsWith(q) || l.startsWith(q)) return 0;
    if (v.includes(q) || l.includes(q)) return 1;
    return (c.detail ?? "").toLowerCase().includes(q) ? 2 : 3;
  };
  return choices
    .map((c, i) => ({ c, i, r: rank(c) }))
    .filter((x) => x.r < 3)
    .sort((a, b) => a.r - b.r || a.i - b.i)
    .slice(0, MAX_SHOWN)
    .map((x) => x.c);
}

/**
 * The next highlighted choice for Down (`+1`) and Up (`-1`): moves and wraps, and the first Down lands on the first
 * choice, the first Up on the last (WAI-ARIA combobox pattern). `-1` means none.
 */
export function moveActive(active: number, by: 1 | -1, count: number): number {
  if (count <= 0) return -1;
  if (active < 0) return by === 1 ? 0 : count - 1;
  return (active + by + count) % count;
}

/** Limits and step of a number box. */
export interface NumberRules {
  min?: number;
  max?: number;
  step?: number;
}

/** Decimal places needed to write a step such as 0.05 without rounding noise. */
function places(step: number): number {
  const s = String(step);
  const e = /e-(\d+)$/.exec(s);
  if (e) return Number(e[1]);
  return s.includes(".") ? s.length - s.indexOf(".") - 1 : 0;
}

/**
 * The value after one press of the plus or minus button. An empty or unreadable box starts from the lower limit (or
 * zero). The result stays inside the limits and carries no floating point noise (0.1 + 0.2 gives 0.3).
 */
export function stepNumber(text: string, by: 1 | -1, rules: NumberRules): string {
  const step = rules.step && rules.step > 0 ? rules.step : 1;
  const n = Number(text.trim());
  if (text.trim() === "" || !Number.isFinite(n)) return String(rules.min ?? 0);
  // The number itself can be finer than the step (0.125 with a step of 0.1), and must not lose its own digits.
  const digits = Math.min(12, Math.max(places(step), places(n)));
  const next = Number((n + by * step).toFixed(digits));
  return String(Math.min(rules.max ?? Infinity, Math.max(rules.min ?? -Infinity, next)));
}

/* ------------------------------------------------------------ Ready-made choices */

/** Common open licences by SPDX id, for models, data and code. Any other id can still be typed. */
export const LICENCES: readonly Choice[] = [
  { value: "MIT", detail: "Permissive" },
  { value: "Apache-2.0", detail: "Permissive, with a patent grant" },
  { value: "BSD-3-Clause", detail: "Permissive" },
  { value: "BSD-2-Clause", detail: "Permissive" },
  { value: "ISC", detail: "Permissive" },
  { value: "CC0-1.0", detail: "No rights reserved" },
  { value: "CC-BY-4.0", detail: "Name the author" },
  { value: "CC-BY-SA-4.0", detail: "Name the author, share alike" },
  { value: "CC-BY-NC-4.0", detail: "Name the author, no commercial use" },
  { value: "ODC-By-1.0", detail: "Data: name the source" },
  { value: "ODbL-1.0", detail: "Data: name the source, share alike" },
  { value: "MPL-2.0", detail: "Share changed files" },
  { value: "LGPL-3.0-only", detail: "Share changes to the library" },
  { value: "GPL-3.0-only", detail: "Share the whole work" },
  { value: "AGPL-3.0-only", detail: "Share the whole work, also over a network" },
];

/** The licence list for a model whose licence may be unknown. */
export const MODEL_LICENCES: readonly Choice[] = [{ value: "", label: "Not known", detail: "Recorded as NOASSERTION" }, ...LICENCES];

/** Context window sizes in tokens. */
export const CONTEXT_SIZES: readonly Choice[] = [
  { value: "2048", label: "2K", detail: "Short questions" },
  { value: "4096", label: "4K", detail: "Everyday chat" },
  { value: "8192", label: "8K", detail: "Longer chats" },
  { value: "16384", label: "16K", detail: "Documents" },
  { value: "32768", label: "32K", detail: "Coding agents" },
  { value: "65536", label: "64K", detail: "Large projects" },
  { value: "131072", label: "128K", detail: "Very large; needs a lot of memory" },
];

/** Temperature, in words. */
export const TEMPERATURES: readonly Choice[] = [
  { value: "0", label: "0", detail: "The same answer each time" },
  { value: "0.2", label: "0.2", detail: "Exact: code and facts" },
  { value: "0.7", label: "0.7", detail: "Balanced" },
  { value: "1", label: "1", detail: "Creative" },
];

/** Top-p, in words. */
export const TOP_PS: readonly Choice[] = [
  { value: "0.5", detail: "Only the likeliest words" },
  { value: "0.9", detail: "Balanced" },
  { value: "1", detail: "No limit" },
];

/** Memory sizes in MiB. `auto` names the empty choice. */
export function memoryMib(auto?: string): Choice[] {
  const gib = [1, 2, 4, 8, 16, 32, 64];
  return [...(auto ? [{ value: "", label: auto }] : []), ...gib.map((g) => ({ value: String(g * 1024), label: `${g} GiB` }))];
}

/** Whole numbers as choices, with an optional name for the empty one. */
export function numberChoices(values: readonly number[], unit = "", auto?: string): Choice[] {
  return [...(auto ? [{ value: "", label: auto }] : []), ...values.map((v) => ({ value: String(v), label: unit ? `${v} ${unit}` : String(v) }))];
}

/** Starting values of a random seed: empty for a new one each time. */
export const SEEDS: readonly Choice[] = [
  { value: "", label: "Random", detail: "A new result each time" },
  { value: "42", label: "42", detail: "Repeatable" },
];

/** What a router can be told a model is good at. */
export const ROUTE_TAGS: readonly Choice[] = [
  { value: "code", detail: "Programming" },
  { value: "chat", detail: "Everyday talk" },
  { value: "fast", detail: "Quick, short answers" },
  { value: "reasoning", detail: "Hard problems" },
  { value: "long", detail: "Long documents" },
  { value: "vision", detail: "Pictures" },
];

/** How long a model stays loaded (Ollama `keep_alive`). */
export const KEEP_ALIVE: readonly Choice[] = [
  { value: "0", label: "Unload at once" },
  { value: "5m", label: "5 minutes" },
  { value: "30m", label: "30 minutes" },
  { value: "2h", label: "2 hours" },
  { value: "24h", label: "24 hours" },
  { value: "-1", label: "Always" },
];

/** Usual test commands, for boxes that ask for one. */
export const CHECK_COMMANDS: readonly Choice[] = [
  { value: "cargo test --workspace", detail: "Rust" },
  { value: "cargo clippy --workspace --all-targets", detail: "Rust, lint" },
  { value: "npm test", detail: "JavaScript and TypeScript" },
  { value: "npm run typecheck", detail: "TypeScript" },
  { value: "python3 -m pytest", detail: "Python" },
  { value: "python3 -m unittest", detail: "Python, built in" },
  { value: "go test ./...", detail: "Go" },
  { value: "make test", detail: "Make" },
];

/** Usual Git ranges, for "what changed since". */
export const GIT_RANGES: readonly Choice[] = [
  { value: "", label: "Changes not committed yet" },
  { value: "HEAD~1..HEAD", label: "The last commit" },
  { value: "HEAD~10..HEAD", label: "The last 10 commits" },
  { value: "main..HEAD", label: "This branch, compared with main" },
  { value: "origin/main..HEAD", label: "Not yet on GitHub's main" },
];

/** Usual Git starting points, for "changes since". */
export const GIT_BASES: readonly Choice[] = [
  { value: "HEAD~1", label: "The last commit" },
  { value: "HEAD~10", label: "The last 10 commits" },
  { value: "main", label: "The main branch" },
  { value: "origin/main", label: "GitHub's main branch" },
];

/** Local engines NEXUS can stand beside, with the address each one uses when nothing was changed. */
export const ENGINES: readonly { label: string; name: string; url: string }[] = [
  { label: "ollama-2", name: "A second Ollama", url: "http://127.0.0.1:11500" },
  { label: "llama-cpp", name: "llama.cpp server (OpenAI clients only)", url: "http://127.0.0.1:8080" },
  { label: "lm-studio", name: "LM Studio (OpenAI clients only)", url: "http://127.0.0.1:1234" },
  { label: "vllm", name: "vLLM (OpenAI clients only)", url: "http://127.0.0.1:8000" },
];

/** Default routing for a P2P gateway (the router checks the selector again, NSR-41). */
export const NETWORK_DEFAULTS: readonly Choice[] = [
  { value: "trust=trusted", detail: "Only trusted computers" },
  { value: "tier=apex|mid", detail: "Only fast and middle computers" },
  { value: "tier=apex", detail: "Only the fastest computers" },
];

/** Model names that well-known clients ask for, to be answered by another model. */
export const ALIAS_PATTERNS: readonly Choice[] = [
  { value: "claude-*", detail: "Claude Code and Claude clients" },
  { value: "gpt-*", detail: "OpenAI clients and Codex" },
  { value: "gemini-*", detail: "Gemini CLI" },
];

/** How two models are mixed. */
export const BLENDS: readonly Choice[] = [
  { value: "0.25", detail: "Mostly the first model" },
  { value: "0.5", detail: "Half and half" },
  { value: "0.75", detail: "Mostly the second model" },
];

/** Descriptions to start from for a voice made from words (Parler). */
export const VOICES: readonly string[] = [
  "A female speaker with a clear, warm voice, speaking at a moderate pace.",
  "A male speaker with a deep, calm voice, speaking slowly.",
  "A cheerful female speaker, speaking quickly and with energy.",
  "A male newsreader with a clear, even voice and no background noise.",
];

/** Publisher names people often file their own model files under; the name is only a folder on this computer. */
export const PUBLISHERS: readonly string[] = ["local", "lmstudio-community", "bartowski", "unsloth", "ggml-org"];
