/**
 * File: claude-ui/src/components/PictureMaker.tsx
 * Purpose: Studio's Image card (OGEC-14, roadmap UIX-14): make a new picture, change one from the gallery, or say in
 *          words what to change. What is installed decides what is offered, and everything beyond the description, the
 *          size and the quality sits under "More settings".
 * Inputs: the person's form; `imageOptions` and `galleryList` / `galleryItem` runtime answers; settings of an earlier
 *         picture handed over by the gallery (`preset`).
 * Outputs: `imageStart` runtime tasks; the finished picture; its settings remembered in this window (lib/gallery.ts).
 * Security:
 *  - A photo from outside can show a real person, so it is sent only with a consent record, which the runtime checks
 *    (components/OutsidePhoto.tsx; UNX-SR-22; CWE-862). The photo is never remembered with the settings.
 *  - The runtime checks every value, the words and the finished pixels again, and labels and signs the result.
 *  - Pictures are drawn from checked base64 only; all text is React text (CWE-79).
 * Dependencies: React, the shared component kit, TaskStatus, lib/gallery.ts, lib/desktopTasks.ts.
 */

import { useCallback, useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { imagePart, type ImageDecode } from "../lib/desktopTasks";
import { NEW_PICTURE, needsDetailed, pictureBody, pictureProblem, readGallery, readItem, readOptions, rememberMade, type Output, type Outside, type PictureForm, type PictureOptions, type PictureTask } from "../lib/gallery";
import type { Photo } from "../lib/photos";
import { SEEDS, numberChoices } from "../lib/pickers";
import { useApp } from "../lib/store";
import { NeedsService } from "./NeedsService";
import { OutsidePhoto } from "./OutsidePhoto";
import { planWords, type SizePlan } from "../lib/mediaStudio";
import { PlanLine, sizeOptions, TightDialog, useSizePlans } from "./StudioRecipes";
import { ComboInput, NumberInput } from "./pickers";
import { TaskStatus, useRuntimeTask } from "./TaskStatus";
import { Badge, Button, Callout, Card, Field, KeyValues, Segmented, Select, TextArea, fmtBytes, fmtRelative } from "./ui";

const TASKS: { value: PictureTask; label: string }[] = [
  { value: "create", label: "New picture" },
  { value: "change", label: "Change a picture" },
  { value: "instruct", label: "Say what to change" },
];

const SIDES = [256, 384, 512, 768];

/** Ready-made things to avoid; any other words can be typed. */
const AVOID = ["blurry, low quality", "text, watermark, signature", "extra fingers, deformed hands", "people"];

/** True when the runtime answers. */
export const useRuntimeUp = (): boolean => useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));

/** The picture behind a gallery id, or null while it loads and when it cannot be shown. */
export function usePicture(id: string): string | null {
  const bridge = useBridge();
  const [src, setSrc] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    setSrc(null);
    if (id)
      void bridge.runtime.call("galleryItem", { id }).then((r) => {
        const item = r.ok ? readItem(r.data) : null;
        if (live && item?.kind === "picture") setSrc(item.src);
      });
    return () => {
      live = false;
    };
  }, [bridge, id]);
  return src;
}

/**
 * The Image card.
 * @param preset Settings to start from ("use these settings again", "change this picture"); `key` makes the same
 *        settings count again when they are asked for twice.
 * @param recipesEnded Names the ended jobs of the recipe gallery: each one may have changed the free memory.
 * @param onMade Called when a picture is finished.
 * @param models Changes when a model arrives (UIX-25); the choices are read again and the typed words stay.
 */
export function PictureMaker({
  preset,
  models,
  recipesEnded,
  onMade,
}: {
  preset: { key: number; form: PictureForm } | null;
  models: number;
  recipesEnded: string;
  onMade: () => void;
}) {
  const bridge = useBridge();
  const up = useRuntimeUp();
  const task = useRuntimeTask();
  const [form, setForm] = useState<PictureForm>(NEW_PICTURE);
  const [options, setOptions] = useState<PictureOptions | null>(null);
  const [mine, setMine] = useState<Output[]>([]);
  // What the running or finished task was started with, so the result is described and remembered correctly.
  const [sent, setSent] = useState<{ form: PictureForm; outside: Outside | null } | null>(null);
  // UIX-14: where the picture to change comes from.
  const [place, setPlace] = useState<"mine" | "computer">("mine");
  const [photo, setPhoto] = useState<Photo | null>(null);
  const [consentId, setConsentId] = useState("");
  const set = <K extends keyof PictureForm>(k: K, v: PictureForm[K]) => setForm((f) => ({ ...f, [k]: v }));

  const load = useCallback(async () => {
    const [o, g] = await Promise.all([bridge.runtime.call("imageOptions"), bridge.runtime.call("galleryList")]);
    setOptions(o.ok ? readOptions(o.data) : null);
    if (g.ok) setMine(readGallery(g.data).outputs.filter((x) => x.media === "image"));
  }, [bridge]);
  useEffect(() => {
    if (up) void load();
  }, [up, load, models]);
  useEffect(() => {
    if (!preset) return;
    setForm(preset.form);
    setPlace("mine");
  }, [preset]);

  const running = task.view?.state === "running";
  const picture = imagePart(task.chunks);
  const out = picture?.output ?? {};
  const madeId = typeof out.id === "string" ? out.id : null;
  const outside: Outside | null = form.task !== "create" && place === "computer" ? { base64: photo?.base64 ?? "", consentId } : null;
  const problem = pictureProblem(form, options, outside);
  const detailed = needsDetailed(form, options?.turboSteps ?? 8);
  const from = usePicture(form.task === "create" || outside ? "" : form.from);

  // LTX-E7: what the planner says about each size of the fast model (nothing while its route is off, the default).
  const planned = up && form.task === "create" && !detailed;
  const plans = useSizePlans(planned ? "sd-turbo" : null, SIDES, Number(form.steps.trim()) || 1, form.decode === "preview", `${task.view?.state} ${recipesEnded}`);
  const plan = planned ? plans[form.side] : undefined;
  const [tight, setTight] = useState<SizePlan | null>(null);
  const finished = task.view?.state === "done";
  useEffect(() => {
    if (finished) onMade();
  }, [finished, onMade]);

  // The finished picture joins the gallery; its settings are kept so they can be used again.
  useEffect(() => {
    if (!madeId || !sent || !picture) return;
    rememberMade(madeId, { prompt: sent.form.prompt, picture: { ...sent.form, from: sent.outside ? "" : sent.form.from, seed: picture.seed === null ? sent.form.seed : String(picture.seed), decode: picture.decode } });
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [madeId]);

  const start = (f: PictureForm, from: Outside | null, seed?: number) => {
    setSent({ form: f, outside: from });
    void task.start("imageStart", pictureBody(f, options, seed, from), "Image");
  };
  /** Asks first when the chosen size leaves little memory. */
  const go = () => {
    if (plan && !tight && planWords(plan).ask) return setTight(plan);
    setTight(null);
    start(form, outside);
  };
  const redoFull = () => {
    if (!picture || picture.seed === null || !sent) return;
    start({ ...sent.form, decode: "full" }, sent.outside, picture.seed);
  };

  return (
    <Card title="Image" subtitle="Describe a picture, change one you made, or say in words what should be different">
      <NeedsService to="make pictures" />
      <div className="stack">
        <Segmented label="What to do" value={form.task} onChange={(v) => setForm((f) => ({ ...f, task: v, steps: "" }))} options={TASKS} />
        {options && !options.safetyCheck ? (
          <Callout tone="warn" title="The picture safety check is not installed.">
            The runtime makes no picture without it. Models › Get models lists it as the image safety classifier.
          </Callout>
        ) : null}
        {form.task !== "create" ? (
          <Segmented
            label="Where it is"
            value={place}
            onChange={setPlace}
            options={[
              { value: "mine", label: "Made with NEXUS" },
              { value: "computer", label: "A photo from this computer" },
            ]}
          />
        ) : null}
        {outside ? <OutsidePhoto photo={photo} consent={consentId} up={up} onPhoto={setPhoto} onConsent={setConsentId} /> : null}
        {form.task !== "create" && !outside ? (
          <>
            <Field label="Picture to start from" htmlFor="studio-image-from" hint="Pictures NEXUS made on this computer">
              <Select
                id="studio-image-from"
                value={form.from}
                onChange={(e) => set("from", e.target.value)}
                options={[
                  { value: "", label: mine.length ? "Choose a picture…" : "No pictures yet: make one first" },
                  ...(form.from && !mine.some((m) => m.id === form.from) ? [{ value: form.from, label: form.from }] : []),
                  ...mine.map((m) => ({ value: m.id, label: `${m.model}, ${fmtRelative(Date.parse(m.created), Date.now())} (${m.id.slice(-6)})` })),
                ]}
              />
            </Field>
            {from ? <img src={from} alt="The picture to start from" width={192} style={{ maxWidth: "100%", height: "auto", borderRadius: 8 }} /> : null}
          </>
        ) : null}
        <Field label={form.task === "instruct" ? "What should change?" : "Describe the picture"} htmlFor="studio-image-prompt" hint={form.task === "instruct" ? "For example: make it winter" : "Up to 2000 characters"}>
          <TextArea id="studio-image-prompt" rows={2} value={form.prompt} onChange={(e) => set("prompt", e.target.value)} />
        </Field>
        {form.task === "change" ? (
          <Field label="How much to change" htmlFor="studio-image-strength" hint="0.05 keeps nearly everything, 1 starts over">
            <NumberInput id="studio-image-strength" value={form.strength} onChange={(e) => set("strength", e.target.value)} min={0.05} max={1} step={0.05} choices={[{ value: "0.3", label: "A little" }, { value: "0.6", label: "Clearly" }, { value: "0.85", label: "A lot" }]} />
          </Field>
        ) : null}
        {form.task === "instruct" ? (
          <Field label="How much of the picture to keep" htmlFor="studio-image-keep" hint="1 allows big changes, higher keeps more">
            <NumberInput id="studio-image-keep" value={form.keep} onChange={(e) => set("keep", e.target.value)} min={1} max={options?.keep ?? 5} step={0.1} choices={[{ value: "1.2", label: "Change more" }, { value: "1.5", label: "Balanced" }, { value: "2", label: "Keep more" }]} />
          </Field>
        ) : null}
        {form.task !== "instruct" && !detailed ? (
          <Segmented<ImageDecode>
            label="Decoder"
            value={form.decode}
            onChange={(v) => set("decode", v)}
            options={[
              { value: "preview", label: "Quick preview" },
              { value: "full", label: "Full quality" },
            ]}
          />
        ) : null}
        <Segmented label="Size" value={String(form.side)} onChange={(v) => set("side", Number(v))} options={planned ? sizeOptions(SIDES, plans) : SIDES.map((n) => ({ value: String(n), label: `${n} px` }))} />
        <details>
          <summary>More settings</summary>
          <div className="stack" style={{ marginTop: 8 }}>
            <div className="grid cols-2">
              <Field label="Steps (optional)" htmlFor="studio-image-steps" hint={form.task === "create" ? "Up to 8 uses the fast model; more uses the detailed one" : "More steps take longer"}>
                <NumberInput id="studio-image-steps" placeholder="usual" value={form.steps} onChange={(e) => set("steps", e.target.value)} min={1} max={form.task === "change" ? (options?.turboSteps ?? 8) : (options?.steps ?? 100)} step={1} choices={numberChoices(form.task === "change" ? [2, 4, 8] : form.task === "instruct" ? [10, 20, 40] : options?.multistep ? [1, 4, 20, 40] : [1, 2, 4, 8], "steps", "Usual")} />
              </Field>
              <Field label="Seed (optional)" htmlFor="studio-image-seed" hint="The same seed and settings give the same picture">
                <NumberInput id="studio-image-seed" placeholder="random" value={form.seed} onChange={(e) => set("seed", e.target.value)} min={0} step={1} choices={SEEDS} />
              </Field>
              {form.task !== "change" ? (
                <>
                  <Field label="Avoid (optional)" htmlFor="studio-image-avoid" hint="What should not be in the picture">
                    <ComboInput id="studio-image-avoid" choices={AVOID} value={form.avoid} maxLength={2000} onChange={(e) => set("avoid", e.target.value)} />
                  </Field>
                  <Field label="Follow the words (optional)" htmlFor="studio-image-guidance" hint="Higher follows the words more closely">
                    <NumberInput id="studio-image-guidance" placeholder="usual" value={form.guidance} onChange={(e) => set("guidance", e.target.value)} min={1} max={options?.guidance ?? 20} step={0.5} choices={[{ value: "", label: "Usual" }, { value: "5", label: "Freely" }, { value: "7.5", label: "Balanced" }, { value: "12", label: "Closely" }]} />
                  </Field>
                </>
              ) : null}
              {form.task === "create" ? (
                <Field label="Sampler" htmlFor="studio-image-sampler" hint="The method of the detailed model">
                  <Select id="studio-image-sampler" value={form.sampler} onChange={(e) => set("sampler", e.target.value)} options={[{ value: "", label: "Automatic" }, ...[...new Set([...(options?.samplers ?? []), ...(form.sampler ? [form.sampler] : [])])].map((s) => ({ value: s, label: s }))]} />
                </Field>
              ) : null}
            </div>
            {form.task === "create" ? <StyleAddOns form={form} options={options} set={(v) => set("adapters", v)} /> : null}
            {detailed ? <span className="small muted">These settings use the detailed model: slower than the fast one, always in full quality.</span> : null}
          </div>
        </details>
        {problem ? <span className="small muted">{problem}</span> : null}
        <PlanLine plan={plan} />
        <TightDialog plan={tight} onYes={go} onClose={() => setTight(null)} />
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Button variant="primary" icon="play" busy={task.busy} disabled={!up || !!problem || running || (plan ? planWords(plan).blocked : false)} onClick={go}>
            {form.task === "create" ? "Make picture" : "Change picture"}
          </Button>
          <Button icon="refresh" disabled={running || !picture || picture.decode !== "preview" || picture.seed === null} onClick={redoFull}>
            Full quality, same seed
          </Button>
          <Button icon="stop" disabled={!running} onClick={() => void task.cancel()}>
            Stop
          </Button>
          {picture ? <Badge tone="info">AI-generated</Badge> : null}
          {picture ? <Badge tone={picture.decode === "preview" ? "warn" : "ok"}>{picture.decode === "preview" ? "Preview" : "Full quality"}</Badge> : null}
        </div>
        <TaskStatus task={task} label="Image" showResult={false} />
        {picture ? <img src={picture.src} alt={`Generated picture: ${sent?.form.prompt ?? ""}`} width={sent?.form.side ?? 512} style={{ maxWidth: "100%", height: "auto", borderRadius: 8 }} /> : null}
        {picture ? (
          <>
            <KeyValues
              items={[
                ["Seed", picture.seed === null ? "?" : String(picture.seed)],
                ...(madeId ? ([["Output record", madeId]] as [string, string][]) : []),
                ...(typeof out.backend === "string" ? ([["Made with", out.backend]] as [string, string][]) : []),
              ]}
            />
            {madeId ? (
              <div className="row">
                <Button size="sm" icon="edit" disabled={running} onClick={() => {
                  setPlace("mine");
                  setForm((f) => ({ ...f, task: "change", from: madeId, steps: "", seed: "" }));
                }}>
                  Change this picture
                </Button>
              </div>
            ) : null}
          </>
        ) : null}
      </div>
    </Card>
  );
}

/** Picks installed style add-ons (LoRA adapters) and how strongly each one works. */
function StyleAddOns({ form, options, set }: { form: PictureForm; options: PictureOptions | null; set: (v: PictureForm["adapters"]) => void }) {
  const free = (options?.adapters ?? []).filter((a) => !form.adapters.some((x) => x.name === a.name));
  if (!free.length && !form.adapters.length) return <p className="small muted">Style add-ons (LoRA): none installed. Put .safetensors files in the folder image-adapters inside the models folder.</p>;
  return (
    <div className="stack" style={{ gap: 8 }}>
      <Field label="Style add-ons (LoRA)" htmlFor="studio-image-addon">
        <Select
          id="studio-image-addon"
          value=""
          disabled={!free.length || form.adapters.length >= (options?.maxAdapters ?? 8)}
          onChange={(e) => e.target.value && set([...form.adapters, { name: e.target.value, weight: "1" }])}
          options={[{ value: "", label: free.length ? "Add a style…" : "All are in use" }, ...free.map((a) => ({ value: a.name, label: `${a.name} (${fmtBytes(a.bytes)})` }))]}
        />
      </Field>
      {form.adapters.map((a) => (
        <div className="row nowrap" key={a.name}>
          <span className="truncate" style={{ flex: 1 }} title={a.name}>
            {a.name}
          </span>
          <NumberInput aria-label={`Strength of ${a.name}`} value={a.weight} onChange={(e) => set(form.adapters.map((x) => (x.name === a.name ? { ...x, weight: e.target.value } : x)))} min={0} max={2} step={0.1} choices={[{ value: "0.5", label: "Half" }, { value: "1", label: "Full" }]} style={{ width: 170 }} />
          <Button size="sm" variant="ghost" icon="x" label={`Remove ${a.name}`} onClick={() => set(form.adapters.filter((x) => x.name !== a.name))} />
        </div>
      ))}
    </div>
  );
}
