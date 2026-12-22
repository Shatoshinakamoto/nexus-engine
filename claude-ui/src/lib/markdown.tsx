/**
 * File: claude-ui/src/lib/markdown.tsx
 * Purpose: A small Markdown renderer for model replies and help topics that produces React elements directly.
 *          Supports paragraphs, headings, lists, fenced code, pipe tables, block quotes, inline code, bold, italic
 *          and links.
 * Inputs: untrusted text from a model, or Markdown files from this repository bundled at build time.
 * Outputs: React nodes; never HTML strings.
 * Security:
 *  - Text is only ever placed in React text nodes, so markup in model output is shown, not executed (CWE-79).
 *  - External links render as anchors whose click is cancelled and handed to the shell, which opens https links on
 *    an allow-list only, so a model cannot make the window navigate (CWE-601). `javascript:`, `data:` and other
 *    schemes never match the link pattern and stay plain text.
 *  - Relative links (help topics pointing at each other) are only reported to `onDocLink`; the caller decides
 *    whether the target is a bundled topic. Nothing is fetched.
 *  - Parsing is line-based with anchored, non-backtracking patterns, a 200,000-character input cap and caps on
 *    table size (CWE-1333, CWE-400).
 * Dependencies: React only.
 */

import { Fragment, useState, type ReactNode } from "react";
import { Button, CodeBlock, TableWrap } from "../components/ui";

export const MAX_MARKDOWN_CHARS = 200_000;
const MAX_TABLE_ROWS = 400;
const MAX_TABLE_COLS = 16;

export interface MarkdownOptions {
  /** Called with an http(s) URL when a link is clicked; the shell applies its allow-list. */
  onLink?: (url: string) => void;
  /** Called with a relative target (for example `../features/nexus-proxy.md#usage`) when a link is clicked. */
  onDocLink?: (target: string) => void;
  /** "doc" renders heading levels 1–4 as h3–h6 for help pages; the default renders every heading as h4. */
  headings?: "compact" | "doc";
  /**
   * NTI-89: when set, Python / JavaScript / shell blocks get a "Run in sandbox" button. The caller sends the block to
   * the shell's `code.run`, which shows the native approval dialog first and runs only in the sandbox. The result is
   * shown under the block as plain text (CWE-79).
   */
  onRunCode?: (lang: string, code: string) => Promise<RunCodeResult>;
}

/** What a run of a chat code block returned (NTI-89). */
export interface RunCodeResult {
  ok: boolean;
  passed?: boolean;
  exit?: number | null;
  output?: string;
  error?: string;
}

/** Fence tags that `code.run` accepts (the same list as crate::code_runner::Lang::parse). */
export function runnableLang(tag: string): boolean {
  return ["python", "py", "python3", "js", "javascript", "mjs", "node", "sh", "bash", "shell"].includes(tag.trim().toLowerCase());
}

/** A code block with a Run button and its last result (NTI-89). */
function RunnableCode({ lang, code, run }: { lang: string; code: string; run: (lang: string, code: string) => Promise<RunCodeResult> }) {
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<RunCodeResult | null>(null);
  const go = () => {
    setBusy(true);
    run(lang, code)
      .then(setRes, () => setRes({ ok: false, error: "The block could not be run." }))
      .finally(() => setBusy(false));
  };
  return (
    <div className="md-runnable">
      <CodeBlock code={code} label={`${lang} code`} />
      <Button size="sm" variant="ghost" icon="play" label={busy ? "Waiting for your answer…" : "Run in sandbox"} disabled={busy} onClick={go} />
      {res && (
        <div className="md-run-result" role="status">
          {res.ok ? (
            <>
              <span className="muted small">{res.passed ? "Finished" : `Failed (exit ${res.exit ?? "none"})`} · sandbox, no network unless allowed</span>
              {/* SECURITY: output is untrusted text in a text node (CWE-79). */}
              {res.output ? <pre className="code">{res.output}</pre> : null}
            </>
          ) : (
            <span className="muted small">{res.error ?? "Not run."}</span>
          )}
        </div>
      )}
    </div>
  );
}

/** Relative link targets accepted for help topics: no scheme, no spaces, bounded length. */
const RELATIVE_TARGET = /^[A-Za-z0-9._~/#-]{1,500}$/;

/** Splits inline text into code, bold, italic and link tokens. */
export function renderInline(text: string, opts: MarkdownOptions = {}, keyPrefix = "i"): ReactNode[] {
  const out: ReactNode[] = [];
  // One pass, left to right; each alternative is anchored by literal delimiters (no nested quantifiers).
  // A backslash before punctuation shows that character as plain text (CommonMark escapes), so the page the
  // runtime builds from a signed listing reads "Apache-2.0", not "Apache\-2.0" (CSH-PC-3).
  // SECURITY: the escape is the first alternative, so an escaped "[" or "*" can never open a link or emphasis:
  // escaped listing text stays text (CWE-79, CWE-601).
  const pattern =
    /\\([!-/:-@[-`{-~])|(`[^`\n]{1,2000}`)|(\*\*[^*\n]{1,2000}\*\*)|(\*[^*\n]{1,2000}\*|_[^_\n]{1,2000}_)|(\[[^\]\n]{1,500}\]\(((?:https?:\/\/[^\s)]{1,2000})|[A-Za-z0-9._~/#-]{1,500})\))/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let n = 0;
  while ((m = pattern.exec(text)) !== null) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const key = `${keyPrefix}-${n++}`;
    if (m[1] !== undefined) out.push(m[1]);
    else if (m[2]) out.push(<code key={key} className="code-inline">{m[2].slice(1, -1)}</code>);
    else if (m[3]) out.push(<strong key={key}>{m[3].slice(2, -2)}</strong>);
    else if (m[4]) out.push(<em key={key}>{m[4].slice(1, -1)}</em>);
    else if (m[5] && m[6]) {
      const text = m[5].slice(1, m[5].indexOf("]("));
      // A label written as `code` (common in the repo docs) renders as code; other markup in labels stays text.
      const label = text.length > 2 && text.startsWith("`") && text.endsWith("`") ? <code className="code-inline">{text.slice(1, -1)}</code> : text;
      const target = m[6];
      const external = /^https?:\/\//.test(target);
      if (external || (RELATIVE_TARGET.test(target) && opts.onDocLink)) {
        out.push(
          <a
            key={key}
            href={external ? target : "#"}
            onClick={(e) => {
              // SECURITY: never let the webview follow the link; the shell (external) or the Help view (relative)
              // decides what happens.
              e.preventDefault();
              if (external) opts.onLink?.(target);
              else opts.onDocLink?.(target);
            }}
            rel="noreferrer noopener"
          >
            {label}
          </a>,
        );
      } else {
        // A relative link with nowhere to go: keep the label as text.
        out.push(<Fragment key={key}>{label}</Fragment>);
      }
    }
    last = pattern.lastIndex;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

export type Block =
  | { kind: "p"; text: string }
  | { kind: "h"; level: number; text: string }
  | { kind: "ul" | "ol"; items: string[] }
  | { kind: "code"; lang: string; text: string }
  | { kind: "quote"; text: string }
  | { kind: "table"; head: string[]; rows: string[][] }
  | { kind: "hr" };

/** Splits one pipe-table row into trimmed cells; pipes inside backticks stay in the cell. */
export function splitRow(line: string): string[] {
  const cells: string[] = [];
  let cur = "";
  let inCode = false;
  const body = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === "`") inCode = !inCode;
    if (ch === "\\" && body[i + 1] === "|") {
      cur += "|";
      i++;
      continue;
    }
    if (ch === "|" && !inCode) {
      cells.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells.slice(0, MAX_TABLE_COLS);
}

/**
 * True when `line` is a table delimiter row with `cols` cells, such as `|---|:--:|` (GitHub rules: one or more
 * hyphens per cell, optional colons, at least one pipe). Checked cell by cell instead of with one regular
 * expression: a pattern with two `\s*` that can meet backtracks quadratically on long runs of spaces (CWE-1333).
 */
function isTableSeparator(line: string, cols: number): boolean {
  if (!line.includes("|")) return false;
  const cells = splitRow(line);
  return cells.length === cols && cells.every((c) => /^:?-+:?$/.test(c));
}

/** Opening code fence (on a trimmed line): three backticks and an optional language name. */
const FENCE_OPEN = /^```[ \t]*([A-Za-z0-9_+-]{0,32})$/;

/** Parses Markdown text into blocks (exported for tests). */
export function parseBlocks(source: string): Block[] {
  const text = source.length > MAX_MARKDOWN_CHARS ? source.slice(0, MAX_MARKDOWN_CHARS) : source;
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  const blocks: Block[] = [];
  let para: string[] = [];
  const flush = () => {
    if (para.length) blocks.push({ kind: "p", text: para.join(" ") });
    para = [];
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // SECURITY: fences are matched on the trimmed line with patterns that cannot backtrack quadratically (CWE-1333).
    const fence = FENCE_OPEN.exec(line.trim());
    if (fence) {
      flush();
      const body: string[] = [];
      i++;
      while (i < lines.length && lines[i].trim() !== "```") body.push(lines[i++]);
      blocks.push({ kind: "code", lang: fence[1], text: body.join("\n") });
      continue;
    }
    // Pipe table: a row with pipes followed by a separator row (GitHub style).
    if (line.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1], splitRow(line).length)) {
      flush();
      const head = splitRow(line);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && lines[i].includes("|") && lines[i].trim() !== "" && rows.length < MAX_TABLE_ROWS) {
        rows.push(splitRow(lines[i]));
        i++;
      }
      i--;
      blocks.push({ kind: "table", head, rows });
      continue;
    }
    const heading = /^(#{1,4})\s+(.+)$/.exec(line);
    if (heading) {
      flush();
      blocks.push({ kind: "h", level: heading[1].length, text: heading[2].trim() });
      continue;
    }
    if (/^\s*(?:---|\*\*\*|___)\s*$/.test(line)) {
      flush();
      blocks.push({ kind: "hr" });
      continue;
    }
    const bullet = /^\s*[-*+]\s+(.*)$/.exec(line);
    const numbered = /^\s*\d{1,4}[.)]\s+(.*)$/.exec(line);
    if (bullet || numbered) {
      flush();
      const kind = bullet ? "ul" : "ol";
      const items = [(bullet ?? numbered)![1]];
      while (i + 1 < lines.length) {
        const next = kind === "ul" ? /^\s*[-*+]\s+(.*)$/.exec(lines[i + 1]) : /^\s*\d{1,4}[.)]\s+(.*)$/.exec(lines[i + 1]);
        if (!next) break;
        items.push(next[1]);
        i++;
      }
      blocks.push({ kind, items });
      continue;
    }
    const quote = /^>\s?(.*)$/.exec(line);
    if (quote) {
      flush();
      blocks.push({ kind: "quote", text: quote[1] });
      continue;
    }
    // HTML comments in bundled docs are notes for editors, not content.
    if (/^\s*<!--.*-->\s*$/.test(line)) continue;
    if (line.trim() === "") flush();
    else para.push(line.trim());
  }
  flush();
  return blocks;
}

/**
 * Turns heading text into an anchor id the way GitHub does (link labels kept, markup and punctuation removed,
 * lower case, each space becomes "-"), so `#section` links written for GitHub also work inside a help topic.
 * ASCII only: the bundled docs are English.
 */
export function slugify(text: string): string {
  return text
    .replace(/\[([^\]\n]{0,500})\]\([^)\n]{0,2000}\)/g, "$1")
    .replace(/[`*]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9 _-]/g, "")
    .replace(/ /g, "-")
    .slice(0, 80);
}

/** Anchor slugs for every heading block (by block index), made unique the way GitHub does: "setup", "setup-1". */
export function headingSlugs(blocks: readonly Block[]): Map<number, string> {
  const seen = new Map<string, number>();
  const out = new Map<number, string>();
  blocks.forEach((b, i) => {
    if (b.kind !== "h") return;
    const base = slugify(b.text);
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    out.set(i, n === 0 ? base : `${base}-${n}`);
  });
  return out;
}

function Heading({ level, text, opts, k, slug }: { level: number; text: string; opts: MarkdownOptions; k: string; slug?: string }) {
  const content = renderInline(text, opts, k);
  if (opts.headings !== "doc") return <h4>{content}</h4>;
  const id = `md-${slug ?? slugify(text)}`;
  if (level === 1) return <h3 id={id}>{content}</h3>;
  if (level === 2) return <h4 id={id}>{content}</h4>;
  if (level === 3) return <h5 id={id}>{content}</h5>;
  return <h6 id={id}>{content}</h6>;
}

export function Markdown({ text, onLink, onDocLink, headings, onRunCode }: { text: string } & MarkdownOptions) {
  const opts: MarkdownOptions = { onLink, onDocLink, headings };
  const blocks = parseBlocks(text);
  const slugs = headings === "doc" ? headingSlugs(blocks) : null;
  return (
    <>
      {blocks.map((b, i) => {
        const key = `b${i}`;
        switch (b.kind) {
          case "p":
            return <p key={key}>{renderInline(b.text, opts, key)}</p>;
          case "h":
            return <Heading key={key} level={b.level} text={b.text} opts={opts} k={key} slug={slugs?.get(i)} />;
          case "ul":
            return (
              <ul key={key}>
                {b.items.map((it, j) => (
                  <li key={j}>{renderInline(it, opts, `${key}-${j}`)}</li>
                ))}
              </ul>
            );
          case "ol":
            return (
              <ol key={key}>
                {b.items.map((it, j) => (
                  <li key={j}>{renderInline(it, opts, `${key}-${j}`)}</li>
                ))}
              </ol>
            );
          case "code":
            if (onRunCode && runnableLang(b.lang)) return <RunnableCode key={key} lang={b.lang} code={b.text} run={onRunCode} />;
            return <CodeBlock key={key} code={b.text} label={b.lang ? `${b.lang} code` : "Code"} />;
          case "table":
            return (
              <TableWrap key={key} className="md-table">
                <table className="table">
                  <thead>
                    <tr>
                      {b.head.map((h, j) => (
                        <th key={j} scope="col">
                          {renderInline(h, opts, `${key}-h${j}`)}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {b.rows.map((r, j) => (
                      <tr key={j}>
                        {b.head.map((_, c) => (
                          <td key={c}>{renderInline(r[c] ?? "", opts, `${key}-${j}-${c}`)}</td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
            );
          case "quote":
            return (
              <blockquote key={key} className="md-quote">
                {renderInline(b.text, opts, key)}
              </blockquote>
            );
          case "hr":
            return <hr key={key} className="md-hr" />;
          default:
            return <Fragment key={key} />;
        }
      })}
    </>
  );
}
