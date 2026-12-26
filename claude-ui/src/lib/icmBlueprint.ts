/**
 * File: claude-ui/src/lib/icmBlueprint.ts
 * Purpose: Makes the texts of an Interpretable Context Methodology (ICM) folder layout (`AGENTS.md`, `CATALOG.md`,
 *          `01_intake/`, `02_research/`, `03_build/`, `04_verify/`). The layout is a convention: no NEXUS program
 *          reads these folders or stops work that skips a stage, and the texts say so (CWE-451).
 * Security: strict slug & goal validation (CWE-22 no path separators or `..`, CWE-117 no control characters,
 *           length caps). Emits plain text records only; never performs disk writes or executes commands.
 */

export interface IcmBlueprintFile {
  relPath: string;
  content: string;
}

export interface IcmBlueprintResult {
  ok: true;
  projectSlug: string;
  files: IcmBlueprintFile[];
}

export interface IcmBlueprintError {
  ok: false;
  error: string;
}

const SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const MAX_TITLE = 120;
const MAX_GOAL = 2000;

function hasControlChars(s: string): boolean {
  return /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(s);
}

/**
 * Validates project metadata and returns a deterministic ICM folder blueprint.
 * The numbered folders follow the ICM naming; this repository has no program that checks them.
 */
export function buildIcmBlueprint(input: {
  slug: string;
  title: string;
  goal: string;
}): IcmBlueprintResult | IcmBlueprintError {
  const slug = input.slug.trim();
  const title = input.title.trim();
  const goal = input.goal.trim();
  if (!SLUG_RE.test(slug)) {
    return { ok: false, error: "Slug must be 1-64 lowercase letters, digits, '-' or '_' (no slashes or '..')." };
  }
  if (!title || title.length > MAX_TITLE || /[\r\n]/.test(title) || hasControlChars(title)) {
    return { ok: false, error: `Title must be 1-${MAX_TITLE} printable single-line characters.` };
  }
  if (goal.length > MAX_GOAL || hasControlChars(goal)) {
    return { ok: false, error: `Goal must be at most ${MAX_GOAL} printable characters.` };
  }

  const effectiveGoal = goal || "Describe the deliverable and acceptance checks before starting work.";
  const files: IcmBlueprintFile[] = [
    {
      relPath: "AGENTS.md",
      content: [
        `# ${title} — Agent Start Here`,
        "",
        "1. Read [CATALOG.md](CATALOG.md) first to locate the active stage and evidence files.",
        "2. Follow the numbered sequence strictly (`01_intake` -> `02_research` -> `03_build` -> `04_verify`).",
        "3. These stages are a convention; no program enforces them. Ask a person before you move from one stage to the next, and write down who agreed.",
        "4. Never store API keys, tokens, or secrets inside this folder.",
        "",
      ].join("\n"),
    },
    {
      relPath: "CATALOG.md",
      content: [
        `# ${title} (\`${slug}\`) — ICM Catalog`,
        "",
        `Goal: ${effectiveGoal}`,
        "",
        "## Sequence",
        "",
        "1. [01_intake/README.md](01_intake/README.md) — Scope, permissions, budget, and acceptance criteria.",
        "2. [02_research/README.md](02_research/README.md) — Primary sources, verified facts, and open questions.",
        "3. [03_build/README.md](03_build/README.md) — Implementation artifacts and patch notes.",
        "4. [04_verify/README.md](04_verify/README.md) — Test logs, review findings, and approval status.",
        "",
      ].join("\n"),
    },
    {
      relPath: "01_intake/README.md",
      content: `# 01 — Intake\n\nProject: \`${slug}\`\n\n${effectiveGoal}\n\n- Scope:\n- Permissions / tool policy:\n- Acceptance checks:\n`,
    },
    {
      relPath: "02_research/README.md",
      content: `# 02 — Research\n\nRecord verified primary sources, licenses, and unresolved risks here.\n`,
    },
    {
      relPath: "03_build/README.md",
      content: `# 03 — Build\n\nKeep implementation outputs, diffs, and reproducible commands here.\n`,
    },
    {
      relPath: "04_verify/README.md",
      content: `# 04 — Verify\n\nRecord independent test runs, security checks, and human sign-off before completion.\n`,
    },
  ];
  return { ok: true, projectSlug: slug, files };
}
