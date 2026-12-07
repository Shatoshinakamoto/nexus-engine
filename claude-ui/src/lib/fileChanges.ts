/**
 * File: claude-ui/src/lib/fileChanges.ts
 * Purpose: Task cards with diffs (plan DEV-19, like Codex task cards). A Develop model proposes file changes as
 *          fenced blocks; this module reads them so the chat can show each file as a diff with Keep / Discard /
 *          Undo, and lists the checks linked to the chat's board items so they can run after a change is kept.
 *          Block format (the whole new file):  ```nexus-file path="src/x.ts"  …content…  ```  (a longer fence of
 *          four or more backticks is allowed so the content may hold ``` itself).
 * Inputs: model reply text (untrusted), the board.
 * Outputs: proposed changes { path, content }; the check ids to run.
 * Security: model replies are untrusted (OWASP LLM01, CWE-20). Paths must be relative, without `..`, drive letters,
 *           backslashes, control characters or a leading slash (CWE-22); at most MAX_FILES files of MAX_FILE_CHARS
 *           each (CWE-400). Nothing is written here: every save goes through the shell's workspace.apply, which
 *           re-checks the path inside the attached folder, refuses a file changed since review (CWE-367) and asks
 *           the person in a native dialog.
 * Dependencies: bridge develop types only.
 */

import type { DevBoard } from "../bridge/develop-types";

/** Most files one reply may propose. */
export const MAX_FILES = 8;
/** Largest proposed file (characters), the same order as workspace.apply's own cap. */
export const MAX_FILE_CHARS = 256 * 1024;

/** One proposed file. */
export interface FileChange {
  path: string;
  content: string;
}

/** True for a safe workspace-relative path (forward slashes, no `..`, no absolute or drive form). */
export function safeRelPath(p: string): boolean {
  if (!p || p.length > 300 || p.startsWith("/") || /[\\\u0000-\u001f\u007f]/.test(p) || /^[A-Za-z]:/.test(p)) return false;
  return p.split("/").every((seg) => seg !== "" && seg !== "." && seg !== "..");
}

const FILE_FENCE = /(`{3,})nexus-file[ \t]+path="([^"\n]{1,300})"[ \t]*\n([\s\S]*?)\n?\1(?!`)/g;

/** Reads the proposed files of a reply. Later blocks for the same path replace earlier ones; bad paths are dropped. */
export function parseFileChanges(reply: string): { changes: FileChange[]; skipped: string[] } {
  const byPath = new Map<string, string>();
  const skipped: string[] = [];
  for (const m of reply.matchAll(FILE_FENCE)) {
    const path = m[2].trim();
    const content = m[3];
    if (!safeRelPath(path)) skipped.push(`${path.slice(0, 80)}: not a safe path inside the folder`);
    else if (content.length > MAX_FILE_CHARS) skipped.push(`${path}: larger than ${MAX_FILE_CHARS / 1024} KiB`);
    else if (!byPath.has(path) && byPath.size >= MAX_FILES) skipped.push(`${path}: more than ${MAX_FILES} files in one reply`);
    else byPath.set(path, content.endsWith("\n") ? content : `${content}\n`);
  }
  return { changes: [...byPath].map(([path, content]) => ({ path, content })), skipped };
}

/** The answer as shown in the chat: each file block becomes a one-line pointer to the Changes card below it. */
export function stripFileBlocks(reply: string): string {
  return reply.replace(FILE_FENCE, (_m, _f, path: string) => `*Proposed change to ${path.trim().replace(/[`*_[\]]/g, "")}, shown under Changes.*`);
}

/** The system-prompt lines that teach the format (only sent when a folder is attached). */
export const FILE_PROMPT =
  'File changes: to change or create a file in the attached folder, write the WHOLE new file in a block ```nexus-file path="relative/path.ext"\\n<content>\\n``` (use four backticks if the file itself contains ```). At most 8 files per reply. The person reviews each diff and keeps or discards it; nothing is written until they keep it.';

/** Checks linked to the board items this chat works on (items whose threadIds include the chat). */
export function linkedCheckIds(board: DevBoard, threadId: string): string[] {
  const ids = new Set<string>();
  for (const item of board.items) if (item.threadIds.includes(threadId)) for (const c of item.checkIds) ids.add(c);
  return [...ids].filter((id) => board.checks.some((c) => c.id === id));
}
