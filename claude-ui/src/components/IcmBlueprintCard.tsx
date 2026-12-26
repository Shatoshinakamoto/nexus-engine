/**
 * File: claude-ui/src/components/IcmBlueprintCard.tsx
 * Purpose: Preview of an ICM folder layout inside Develop › Project. `claude-ui/src/lib/icmBlueprint.ts` checks
 *          slug, title and goal (CWE-22, CWE-117) and makes the texts (`AGENTS.md`, `CATALOG.md`,
 *          `01_intake`..`04_verify`); this card shows them one at a time, to copy.
 * Security: Shows plain text only; never writes to disk or runs shell commands.
 */
import { useMemo, useState } from "react";
import { buildIcmBlueprint } from "../lib/icmBlueprint";
import { Badge, Callout, Card, CodeBlock, Field, Input, Select, TextArea } from "./ui";

const GOAL_TEMPLATES = [
  { value: "", label: "Custom goal…" },
  { value: "Audit repository security boundaries and record evidence-backed findings.", label: "Security audit workspace" },
  { value: "Design, implement, and verify a feature behind fail-closed tests.", label: "Feature engineering pipeline" },
  { value: "Gather verified open-license research sources and synthesize a concise report.", label: "Research & knowledge bundle" },
];

export function IcmBlueprintCard({ defaultSlug, defaultTitle, defaultGoal }: { defaultSlug: string; defaultTitle: string; defaultGoal: string }) {
  const safeDefaultSlug = defaultSlug.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 64) || "nexus-project";
  const [slug, setSlug] = useState(safeDefaultSlug);
  const [title, setTitle] = useState(defaultTitle || "NEXUS Project");
  const [goal, setGoal] = useState(defaultGoal || GOAL_TEMPLATES[2].value);
  const [selectedFile, setSelectedFile] = useState("AGENTS.md");

  const blueprint = useMemo(() => buildIcmBlueprint({ slug, title, goal }), [slug, title, goal]);

  const activeFile = useMemo(() => {
    if (!blueprint.ok) return null;
    return blueprint.files.find((f) => f.relPath === selectedFile) ?? blueprint.files[0] ?? null;
  }, [blueprint, selectedFile]);

  return (
    <Card
      title="Folder layout for a project (ICM)"
      subtitle="Preview only, no files are written. Copy the texts you want into your project."
      actions={blueprint.ok ? <Badge tone="neutral">{`${blueprint.files.length} texts to copy`}</Badge> : <Badge tone="warn">Something is missing or wrong</Badge>}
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

        <Callout tone="info" title="A convention, not a control">
          The stages from intake to verify are a way to keep order. NEXUS does not read these folders and does not stop anyone, person or agent, who
          skips a stage or an approval.
        </Callout>

        <Field label="Goal template" htmlFor="icm-template">
          <Select
            id="icm-template"
            value={GOAL_TEMPLATES.some((t) => t.value === goal) ? goal : ""}
            onChange={(e) => {
              if (e.target.value) setGoal(e.target.value);
            }}
            options={GOAL_TEMPLATES}
          />
        </Field>

        <Field label="Project goal" htmlFor="icm-goal">
          <TextArea id="icm-goal" rows={2} value={goal} maxLength={2000} onChange={(e) => setGoal(e.target.value)} />
        </Field>

        {!blueprint.ok ? (
          <Callout tone="warn" title="Please check the fields above">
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
                label={`${blueprint.projectSlug}/${activeFile.relPath}`}
              />
            ) : null}
          </>
        )}
      </div>
    </Card>
  );
}
