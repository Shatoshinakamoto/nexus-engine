/**
 * File: claude-ui/src/lib/fuzzy.ts
 * Purpose: Subsequence fuzzy matching and ranking for the command palette and list filters.
 * Inputs: a query typed by the person and candidate labels. Outputs: a score (higher is better) or null.
 * Security: plain string scanning, O(n) per candidate, no regular expressions built from input (CWE-1333).
 */

/** Scores `text` against `query`; null when the query is not a subsequence. */
export function fuzzyScore(query: string, text: string): number | null {
  const q = query.trim().toLowerCase();
  if (q.length === 0) return 0;
  const t = text.toLowerCase();
  const direct = t.indexOf(q);
  if (direct !== -1) return 1000 - direct * 2 - (t.length - q.length) * 0.1 + (direct === 0 ? 200 : 0);
  let score = 0;
  let ti = 0;
  let streak = 0;
  for (const ch of q) {
    const found = t.indexOf(ch, ti);
    if (found === -1) return null;
    streak = found === ti ? streak + 1 : 0;
    const boundary = found === 0 || /[\s\-_/:.]/.test(t[found - 1]);
    score += 10 + streak * 5 + (boundary ? 15 : 0) - (found - ti);
    ti = found + 1;
  }
  return score;
}

/** Filters and sorts items by score; ties keep their original order. */
export function fuzzyFilter<T>(items: T[], query: string, key: (item: T) => string, limit = 50): T[] {
  if (query.trim() === "") return items.slice(0, limit);
  return items
    .map((item, index) => ({ item, index, score: fuzzyScore(query, key(item)) }))
    .filter((r): r is { item: T; index: number; score: number } => r.score !== null)
    .sort((a, b) => b.score - a.score || a.index - b.index)
    .slice(0, limit)
    .map((r) => r.item);
}
