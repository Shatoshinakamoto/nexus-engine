/**
 * File: claude-ui/src/components/IcmBlueprintCard.tsx
 * Purpose: ICM-04 (Section A-7) — Guided ICM folder blueprint wizard inside Develop › Project.
 *          Reuses `claude-ui/src/lib/icmBlueprint.ts` to validate slug/title/goal (`CWE-22`/`CWE-117`),
 *          choose an optional target folder via native `dialog.pickFolder()` (`UIX-03`), and preview
 *          every generated file (`AGENTS.md`, `CATALOG.md`, `01_intake`..`04_verify`) compatible with
 *          `tools/icm/walk_test.py`.
 * Security: Emits plain text previews only; never writes to disk or runs shell commands directly.
 */
import { useMemo, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { buildIcmBlueprint } from "../lib/icmBlueprint";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Select, TextArea } from "./ui";

const GOAL_TEMPLATES = [
  { value: "", label: "Custom goal…" },
  { value: "Audit repository security boundaries and record evidence-backed findings.", label: "Security audit workspace" },
  { value: "Design, implement, and verify a feature behind fail-closed tests.", label: "Feature engineering pipeline" },
  { value: "Gather verified open-license research sources and synthesize a concise report.", label: "Research & knowledge bundle" },
];

export function IcmBlueprintCard({ defaultSlug, defaultTitle, defaultGoal }: { defaultSlug: string; defaultTitle: string; defaultGoal: string }) {
  const bridge = useBridge();
  const safeDefaultSlug = defaultSlug.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 64) || "nexus-project";
  const [slug, setSlug] = useState(safeDefaultSlug);
  const [title, setTitle] = useState(defaultTitle || "NEXUS Project");
  const [goal, setGoal] = useState(defaultGoal || GOAL_TEMPLATES[2].value);
  const [targetDir, setTargetDir] = useState("");
  const [selectedFile, setSelectedFile] = useState("AGENTS.md");

  const blueprint = useMemo(() => buildIcmBlueprint({ slug, title, goal }), [slug, title, goal]);

  const activeFile = useMemo(() => {
    if (!blueprint.ok) return null;
    return blueprint.files.find((f) => f.relPath === selectedFile) ?? blueprint.files[0] ?? null;
  }, [blueprint, selectedFile]);

  const pickTargetDir = async () => {
    const r = await bridge.dialog.pickFolder();
    if (r.ok && !r.cancelled && r.paths.length > 0) setTargetDir(r.paths[0]);
  };

  return (
    <Card
      title="ICM workspace blueprint (ICM-04)"
      subtitle="Generate a Walk-Test-compatible AGENTS.md + CATALOG.md + 01_intake..04_verify layout"
      actions={blueprint.ok ? <Badge tone="ok">{`${blueprint.files.length} files valid`}</Badge> : <Badge tone="warn">invalid metadata</Badge>}
    >
      <div className="stack">
        <div className="grid cols-2">
          <Field label="Project slug" htmlFor="icm-slug" hint="Lowercase letters, digits, '-' or '_' (no slashes or '..')">
            <Input id="icm-slug" value={slug} onChange={(e) => setSlug(e.target.value)} />
          </Field>
          <Field label="Title" htmlFor="icm-title">
            <Input id="icm-title" value={title} maxLength={120} onChange={(e) => setTitle(e.target.value)} />
          </Field>
        </div>

        <div className="grid cols-2">
          <Field label="Goal template (CCR-3)" htmlFor="icm-template">
            <Select
              id="icm-template"
              value={GOAL_TEMPLATES.some((t) => t.value === goal) ? goal : ""}
              onChange={(e) => {
                if (e.target.value) setGoal(e.target.value);
              }}
              options={GOAL_TEMPLATES}
            />
          </Field>
          <Field label="Target folder (optional preview)" htmlFor="icm-folder">
            <div className="row" style={{ gap: 6 }}>
              <Input id="icm-folder" value={targetDir} placeholder="Choose folder…" onChange={(e) => setTargetDir(e.target.value)} />
              <Button size="sm" onClick={() => void pickTargetDir()}>
                Pick folder
              </Button>
            </div>
          </Field>
        </div>

        <Field label="Project goal" htmlFor="icm-goal">
          <TextArea id="icm-goal" rows={2} value={goal} maxLength={2000} onChange={(e) => setGoal(e.target.value)} />
        </Field>

        {!blueprint.ok ? (
          <Callout tone="warn" title="Blueprint rejected">
            {blueprint.error}
          </Callout>
        ) : (
          <>
            <Field label="Preview file" htmlFor="icm-file-pick">
              <Select
                id="icm-file-pick"
                value={activeFile?.relPath ?? "AGENTS.md"}
                onChange={(e) => setSelectedFile(e.target.value)}
                options={blueprint.files.map((f) => ({ value: f.relPath, label: f.relPath }))}
              />
            </Field>
            {activeFile ? (
              <CodeBlock
                code={activeFile.content}
                label={targetDir ? `${targetDir}/${blueprint.projectSlug}/${activeFile.relPath}` : `${blueprint.projectSlug}/${activeFile.relPath}`}
              />
            ) : null}
          </>
        )}
      </div>
    </Card>
  );
}
