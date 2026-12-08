/**
 * File: claude-ui/src/lib/confidence.ts
 * Purpose: CAP-358 (fourth mode, Domain IX): per-span confidence colours for a streamed reply. The native runtime
 *          sends `nexus_epistemic` spans next to the text (green = copied verbatim from the context you gave, yellow =
 *          inferred with a high token probability, red = speculative); the shell validates them and passes `epistemic`
 *          events here. This file maps stream positions onto chat turns, keeps a bounded span list per turn, and
 *          cuts a turn's text into coloured segments for the chat view.
 * Inputs: span lists from the shell (already allow-listed there, checked again here) and the turn text.
 * Outputs: plain data (`EpiSpan[]`, `Segment[]`); no HTML is built here, so React escapes all text (CWE-79).
 * Security:
 *  - Untrusted numbers: whole, non-negative, start < end, clipped to the text the turn holds; unknown colour words are
 *    dropped (CWE-20). At most MAX_TURN_SPANS spans per turn, adjacent equal colours merged (CWE-400).
 *  - Positions are Unicode code points, like the rest of the chat controller, so a span never splits a surrogate
 *    pair into broken text.
 * Dependencies: none.
 */

/** Colour class of a span. */
export type Highlight = "green" | "yellow" | "red";

/** One coloured range of a turn's text, in code points of that turn. */
export interface EpiSpan {
  start: number;
  end: number;
  highlight: Highlight;
}

/** A run of text with one colour (or none when the runtime said nothing about it). */
export interface Segment {
  text: string;
  highlight: Highlight | null;
}

/** Most spans one turn keeps (a 1,000,000-character reply split into short spans stays bounded). */
export const MAX_TURN_SPANS = 20_000;

/** Words shown next to each colour (legend, tooltips and the screen-reader text). */
export const HIGHLIGHT_TEXT: Record<Highlight, string> = {
  green: "Copied from the context you gave (checked word for word)",
  yellow: "Inferred by the model with high token probability",
  red: "Speculative: the model was unsure here",
};

const COLOURS = new Set<Highlight>(["green", "yellow", "red"]);

/**
 * Checks one span from the shell.
 * @returns the span, or null when any field is out of the allowed shape.
 */
export function cleanSpan(v: unknown): EpiSpan | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  const { start, end, highlight } = o;
  // SECURITY: whole non-negative numbers and an allow-listed colour only (CWE-20).
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end)) return null;
  if ((start as number) < 0 || (start as number) >= (end as number)) return null;
  if (typeof highlight !== "string" || !COLOURS.has(highlight as Highlight)) return null;
  return { start: start as number, end: end as number, highlight: highlight as Highlight };
}

/**
 * Moves stream positions onto the turn that holds them. A reply can be split into several turns (MPX-5 follow-ups,
 * MPI-12 added messages); `parts` are the turns in order with the stream position where each starts.
 * @param parts turn id and stream start of each part, in stream order.
 * @param spans spans in stream positions.
 * @returns per turn id, the spans in that turn's own positions (a span crossing a part boundary is cut in two).
 */
export function spansByTurn(parts: { turn: string; start: number }[], spans: EpiSpan[]): Map<string, EpiSpan[]> {
  const out = new Map<string, EpiSpan[]>();
  for (const s of spans) {
    for (let i = 0; i < parts.length; i++) {
      const from = parts[i].start;
      const to = i + 1 < parts.length ? parts[i + 1].start : Number.POSITIVE_INFINITY;
      const a = Math.max(s.start, from);
      const b = Math.min(s.end, to);
      if (a >= b) continue;
      const list = out.get(parts[i].turn) ?? [];
      list.push({ start: a - from, end: b - from, highlight: s.highlight });
      out.set(parts[i].turn, list);
    }
  }
  return out;
}

/**
 * Adds spans to a turn's list. A later span wins where it overlaps an earlier one (the runtime re-colours a range
 * green once a copied run is long enough to count as a copy).
 * @returns a new sorted, non-overlapping list with adjacent equal colours merged, at most MAX_TURN_SPANS long.
 */
export function mergeSpans(existing: EpiSpan[] | undefined, added: EpiSpan[]): EpiSpan[] {
  let list = existing ? [...existing] : [];
  for (const s of added) {
    // Fast path while streaming: the new span starts at or after the end of everything coloured so far.
    const tail = list[list.length - 1];
    if (!tail || s.start >= tail.end) {
      if (tail && tail.end === s.start && tail.highlight === s.highlight) list[list.length - 1] = { ...tail, end: s.end };
      else list.push(s);
      continue;
    }
    const next: EpiSpan[] = [];
    for (const e of list) {
      // Keep the parts of the old span outside the new one.
      if (e.end <= s.start || e.start >= s.end) next.push(e);
      else {
        if (e.start < s.start) next.push({ start: e.start, end: s.start, highlight: e.highlight });
        if (e.end > s.end) next.push({ start: s.end, end: e.end, highlight: e.highlight });
      }
    }
    next.push(s);
    list = next;
  }
  list.sort((a, b) => a.start - b.start);
  const merged: EpiSpan[] = [];
  for (const s of list) {
    const last = merged[merged.length - 1];
    if (last && last.end === s.start && last.highlight === s.highlight) last.end = s.end;
    else merged.push({ ...s });
  }
  // SECURITY: bounded per turn (CWE-400); the newest spans are the ones on screen while streaming.
  return merged.length > MAX_TURN_SPANS ? merged.slice(merged.length - MAX_TURN_SPANS) : merged;
}

/** Drops colours past `keep` code points (a rollback took that text back). */
export function trimSpans(spans: EpiSpan[] | undefined, keep: number): EpiSpan[] | undefined {
  if (!spans) return spans;
  return spans.filter((s) => s.start < keep).map((s) => (s.end > keep ? { ...s, end: keep } : s));
}

/**
 * Cuts `text` into segments by the spans. Text no span covers gets `highlight: null`.
 * @param text the turn's text.
 * @param spans the turn's spans (sorted, non-overlapping, as `mergeSpans` returns them).
 */
export function segments(text: string, spans: EpiSpan[] | undefined): Segment[] {
  const chars = Array.from(text);
  if (!spans || spans.length === 0) return chars.length ? [{ text, highlight: null }] : [];
  const out: Segment[] = [];
  let at = 0;
  for (const s of spans) {
    // SECURITY: clip to the text the turn really holds (spans can arrive before or after their text, CWE-20).
    const a = Math.min(Math.max(s.start, at), chars.length);
    const b = Math.min(s.end, chars.length);
    if (a > at) out.push({ text: chars.slice(at, a).join(""), highlight: null });
    if (b > a) out.push({ text: chars.slice(a, b).join(""), highlight: s.highlight });
    at = Math.max(at, b);
  }
  if (at < chars.length) out.push({ text: chars.slice(at).join(""), highlight: null });
  return out;
}

/** Share of the turn's characters in each colour (for the legend line), as whole percentages. */
export function coverage(text: string, spans: EpiSpan[] | undefined): Record<Highlight, number> {
  const n = Array.from(text).length || 1;
  const c: Record<Highlight, number> = { green: 0, yellow: 0, red: 0 };
  for (const seg of segments(text, spans)) if (seg.highlight) c[seg.highlight] += Array.from(seg.text).length;
  return { green: Math.round((100 * c.green) / n), yellow: Math.round((100 * c.yellow) / n), red: Math.round((100 * c.red) / n) };
}
