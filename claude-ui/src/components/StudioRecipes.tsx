/**
 * File: claude-ui/src/components/StudioRecipes.tsx
 * Purpose: Studio's recipe gallery (LTX-D1): every way this computer can make a picture, a clip or music, with a quick
 *          search, what is ready and what is missing. The person picks one, types what they want and gets the result here;
 *          sizes that do not fit in memory are greyed out with the numbers (LTX-E7). Also `useSizePlans`, which the Image
 *          card uses too. Manual: docs/features/studio-recipes.md.
 * Inputs: the runtime's recipe list, plans and queue answers through the bridge; the person's words;
 *         `studioRecipe` in the store (set by a checked `nexus://studio/<recipe>` link).
 * Outputs: `mediaTurnQueue` requests; pictures, clips and sound shown in the page.
 * Security:
 *  - The runtime decides: prompt check, licence gate, picture classifier and marks run there for every job (NIST AC-3).
 *  - All runtime text is React text (CWE-79); files become `data:` URLs only after the checks in lib/mediaStudio.ts.
 *  - A link only preselects a recipe; making something always takes the person's click (CWE-352).
 *  - CWE-400: one job per click, at most 12 per turn, and the page keeps its last 24 jobs.
 * Dependencies: React, the shared component kit, lib/mediaStudio.ts, the browser's Web Audio API.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import {
  engineLoaded,
  newTurn,
  pending,
  planBody,
  planWords,
  readFile,
  readJob,
  readPlan,
  readRecipes,
  recipeProblem,
  recipeSides,
  searchRecipes,
  takesAvoid,
  turnBody,
  TURN_JOBS,
  type SizePlan,
  type StudioJob,
  type StudioRecipe,
} from "../lib/mediaStudio";
import { setState, useApp } from "../lib/store";
import { SEEDS } from "../lib/pickers";
import { NumberInput } from "./pickers";
import { Badge, Button, Callout, Card, Dialog, Field, Input, Meter, Segmented, TextArea } from "./ui";

/** Jobs kept in the page. */
const KEEP = 24;

/** The queue of this window. It outlives the page, so changing pages while a job runs loses nothing. */
const session: { turn: string; sent: number; jobs: StudioJob[] } = { turn: "", sent: 0, jobs: [] };

/**
 * Asks the planner about every offered size of an engine.
 * @param engine a recipe engine id, or null for no question.
 * @param refresh changes when memory may have changed (a job ended).
 * @returns plans by side; empty while the plan route is off (the default) or the runtime does not answer.
 */
export function useSizePlans(engine: string | null, sides: readonly number[], steps: number, preview: boolean, refresh: unknown): Record<number, SizePlan> {
  const bridge = useBridge();
  const [plans, setPlans] = useState<Record<number, SizePlan>>({});
  const wanted = sides.join(",");
  useEffect(() => {
    let live = true;
    setPlans({});
    if (!engine || !wanted) return;
    void (async () => {
      const gen = await bridge.runtime.call<unknown>("generatorsGet");
      const loaded = gen.ok && engineLoaded(gen.data, engine);
      const found: Record<number, SizePlan> = {};
      for (const side of wanted.split(",").map(Number)) {
        const body = planBody(engine, side, steps, loaded, preview);
        if (!body || !live) return;
        const r = await bridge.runtime.call<unknown>("mediaPlan", body);
        // The first refusal means the route is off: ask no more.
        if (!r.ok) return;
        const p = readPlan(r.data);
        if (p) found[side] = p;
      }
      if (live) setPlans(found);
    })();
    return () => {
      live = false;
    };
  }, [bridge, engine, wanted, steps, preview, refresh]);
  return plans;
}

/** One line and a memory bar for the plan of the chosen size; nothing without a plan. */
export function PlanLine({ plan }: { plan: SizePlan | undefined }) {
  if (!plan) return null;
  const w = planWords(plan);
  return (
    <div className="stack" style={{ gap: 4 }} role="status">
      <span className="small">
        <Badge tone={w.tone}>Memory</Badge> {w.line}
      </span>
      {plan.need !== null ? <Meter value={Math.round((plan.need / Math.max(plan.free, 1)) * 100)} label="Share of the free memory this needs, in percent" /> : null}
    </div>
  );
}

/** Options of a size picker: a size that does not fit can't be picked and says why. */
export function sizeOptions(sides: readonly number[], plans: Record<number, SizePlan>) {
  return sides.map((n) => {
    const w = plans[n] ? planWords(plans[n]) : null;
    return { value: String(n), label: `${n} px`, disabled: w?.blocked ?? false, title: w?.line };
  });
}

/** Asks before a job that may run out of memory. */
export function TightDialog({ plan, onYes, onClose }: { plan: SizePlan | null; onYes: () => void; onClose: () => void }) {
  return (
    <Dialog
      open={plan !== null}
      title="Memory is tight"
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={onYes}>
            Start anyway
          </Button>
        </>
      }
    >
      {plan ? <p>{planWords(plan).line} If memory runs out, the system may stop the runtime, and other programs can suffer. A smaller size is the safe choice.</p> : null}
    </Dialog>
  );
}

/** Plays a finished sound once. */
export function PlaySound({ src }: { src: string }) {
  const ctx = useRef<AudioContext | null>(null);
  const [bad, setBad] = useState(false);
  useEffect(() => () => void ctx.current?.close(), []);
  const play = async () => {
    try {
      const raw = atob(src.slice(src.indexOf(",") + 1));
      const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
      ctx.current ??= new AudioContext();
      const node = ctx.current.createBufferSource();
      // Web Audio reads the bytes in memory, so the page's Content-Security-Policy needs no media source.
      node.buffer = await ctx.current.decodeAudioData(bytes.buffer);
      node.connect(ctx.current.destination);
      node.start();
    } catch {
      setBad(true);
    }
  };
  return (
    <div className="row" style={{ gap: 8 }}>
      <Button icon="play" onClick={() => void play()}>
        Play
      </Button>
      {bad ? <span className="small muted">This sound could not be played here. The stored file is unchanged.</span> : null}
    </div>
  );
}

const STATE_WORDS: Record<StudioJob["state"], string> = {
  queued: "Waiting",
  running: "Working",
  completed: "Done",
  failed: "Failed",
  cancelled: "Cancelled",
  interrupted: "Interrupted",
};

/** One job of the page with its result. */
function JobRow({ job }: { job: StudioJob }) {
  const tone = job.state === "completed" ? "ok" : pending(job) ? "info" : "danger";
  return (
    <div className="stack" style={{ gap: 6 }}>
      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        <Badge tone={tone}>{STATE_WORDS[job.state]}</Badge>
        <strong>{job.title}</strong>
        <span className="small muted">{job.prompt}</span>
        {job.file ? <Badge tone="info">AI-generated</Badge> : null}
      </div>
      {job.error ? <span className="small">{job.error}</span> : null}
      {job.file?.kind === "picture" ? <img src={job.file.src} alt={`${job.title}: ${job.prompt}`} style={{ maxWidth: "min(100%, 512px)", height: "auto", borderRadius: 8 }} /> : null}
      {job.file?.kind === "sound" ? <PlaySound src={job.file.src} /> : null}
      {job.state === "completed" && job.output ? <span className="small muted">{`Stored as ${job.output}`}</span> : null}
    </div>
  );
}

/** The form of the picked recipe. */
function RecipeFormCard({ recipe, pictures, refresh, onQueued }: { recipe: StudioRecipe; pictures: Pick<StudioJob, "output" | "prompt">[]; refresh: unknown; onQueued: (job: StudioJob) => void }) {
  const bridge = useBridge();
  const [prompt, setPrompt] = useState("");
  const [avoid, setAvoid] = useState("");
  const [seed, setSeed] = useState("");
  const [side, setSide] = useState<number | null>(recipe.side);
  const [picture, setPicture] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tight, setTight] = useState<SizePlan | null>(null);
  const sides = useMemo(() => recipeSides(recipe), [recipe]);
  const plans = useSizePlans(sides.length ? recipe.engine : null, sides, recipe.steps ?? 1, false, refresh);
  const plan = side === null ? undefined : plans[side];
  const chosen = picture ?? pictures[0]?.output ?? null;
  const form = { prompt, avoid, seed, side, picture: chosen };
  const problem = recipeProblem(recipe, form);
  const blocked = plan ? planWords(plan).blocked : false;

  const send = async () => {
    setTight(null);
    setBusy(true);
    setError(null);
    if (!session.turn || session.sent >= TURN_JOBS) {
      session.turn = newTurn();
      session.sent = 0;
    }
    session.sent += 1;
    const { turn } = session;
    const r = await bridge.runtime.call<unknown>("mediaTurnQueue", turnBody(turn, `job-${session.sent}`, recipe, form));
    setBusy(false);
    const job = r.ok ? readJob(r.data) : null;
    if (!job) {
      setError(r.ok ? "The runtime's answer could not be read." : r.error);
      return;
    }
    onQueued({ ...job, turn, recipe: recipe.id, title: recipe.title, prompt: prompt.trim(), file: null });
  };
  const go = () => {
    if (plan && planWords(plan).ask) setTight(plan);
    else void send();
  };

  return (
    <div className="stack">
      <Field label={recipe.media === "audio" ? "Describe the music" : recipe.needsPicture ? "Say what the picture becomes" : "Describe it"} htmlFor="studio-recipe-prompt" hint={recipe.about}>
        <TextArea id="studio-recipe-prompt" rows={2} value={prompt} onChange={(e) => setPrompt(e.target.value)} />
      </Field>
      {recipe.needsPicture && pictures.length ? (
        <Segmented
          label="Picture to change"
          value={chosen ?? ""}
          onChange={setPicture}
          options={pictures.slice(0, 6).map((p) => ({ value: p.output ?? "", label: p.prompt.length > 28 ? `${p.prompt.slice(0, 27)}…` : p.prompt }))}
        />
      ) : null}
      {sides.length ? <Segmented label="Size" value={String(side)} onChange={(v) => setSide(Number(v))} options={sizeOptions(sides, plans)} /> : null}
      <div className="grid cols-2">
        {takesAvoid(recipe.engine) ? (
          <Field label="Avoid (optional)" htmlFor="studio-recipe-avoid" hint="What it must not show">
            <Input id="studio-recipe-avoid" value={avoid} onChange={(e) => setAvoid(e.target.value)} />
          </Field>
        ) : null}
        <Field label="Seed (optional)" htmlFor="studio-recipe-seed" hint="The same seed and words give the same result">
          <NumberInput id="studio-recipe-seed" placeholder="random" value={seed} min={0} step={1} choices={SEEDS} onChange={(e) => setSeed(e.target.value)} />
        </Field>
      </div>
      <PlanLine plan={plan} />
      {problem && prompt ? <span className="small muted">{problem}</span> : null}
      {error ? <Callout tone="warn">{error}</Callout> : null}
      <div className="row" style={{ gap: 8 }}>
        <Button variant="primary" icon="play" busy={busy} disabled={!recipe.ready || !!problem || blocked || busy} onClick={go}>
          Make it
        </Button>
      </div>
      <TightDialog plan={tight} onYes={() => void send()} onClose={() => setTight(null)} />
    </div>
  );
}

/**
 * The gallery card.
 * @param onEnded told which jobs have ended whenever one ends, so that the Image card asks for its memory plan again.
 * @param change a stored picture that was picked to be changed (LTX-D2): opens the first ready recipe for that with the
 *        picture in place. A new object opens it again.
 * @param onCanChange told whether the list has a recipe that changes a picture.
 */
export function StudioRecipes({
  onEnded,
  change,
  onCanChange,
}: {
  onEnded?: (ended: string) => void;
  change?: { output: string; prompt: string } | null;
  onCanChange?: (can: boolean) => void;
}) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const linked = useApp((s) => s.studioRecipe);
  const [recipes, setRecipes] = useState<StudioRecipe[] | null>(null);
  const [off, setOff] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [picked, setPicked] = useState<string | null>(null);
  const [jobs, setJobs] = useState<StudioJob[]>(session.jobs);

  const keep = useCallback((next: StudioJob[]) => {
    session.jobs = next.slice(0, KEEP);
    setJobs(session.jobs);
  }, []);

  useEffect(() => {
    if (!runtimeUp) return;
    let live = true;
    void bridge.runtime.call<unknown>("mediaRecipes").then((r) => {
      if (!live) return;
      setRecipes(r.ok ? readRecipes(r.data) : null);
      setOff(r.ok ? null : r.status === 404 ? "off" : r.error);
    });
    return () => {
      live = false;
    };
  }, [bridge, runtimeUp]);

  // A link preselects a recipe once the list is here; an unknown name changes nothing.
  useEffect(() => {
    if (!linked || !recipes) return;
    if (recipes.some((r) => r.id === linked)) setPicked(linked);
    setState({ studioRecipe: null });
  }, [linked, recipes]);

  // A stored picture to change: the first recipe that takes a picture, a ready one if there is any.
  const forPictures = useMemo(() => {
    const takes = (recipes ?? []).filter((r) => r.needsPicture);
    return (takes.find((r) => r.ready) ?? takes[0])?.id ?? null;
  }, [recipes]);
  useEffect(() => onCanChange?.(forPictures !== null), [onCanChange, forPictures]);
  useEffect(() => {
    if (change && forPictures) setPicked(forPictures);
  }, [change, forPictures]);
  // The form is far above the picture that was picked, so the person is taken there.
  useEffect(() => {
    if (change) document.getElementById("studio-recipe-prompt")?.focus();
  }, [change, picked]);

  // Follows unfinished jobs every two seconds, and fetches the file of a job when it is done.
  const open = jobs.some((j) => pending(j) || (j.state === "completed" && j.output && !j.file && !j.error));
  useEffect(() => {
    if (!open || !runtimeUp) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      for (const j of session.jobs) {
        if (!pending(j) && (j.state !== "completed" || !j.output || j.file || j.error)) continue;
        const r = await bridge.runtime.call<unknown>("mediaTurnGet", { turn: j.turn, number: j.number });
        const now = r.ok ? readJob(r.data) : null;
        const file = r.ok ? readFile(r.data) : null;
        if (!live) return;
        if (!now) continue;
        // A finished job whose file can't be shown says so once, and is not asked for again.
        const unseen = now.state === "completed" && !file ? "The result is stored, but it can't be shown here." : null;
        const seen = { ...j, ...now, file, error: now.error ?? unseen };
        // Replaced by its name, because the person may have queued another job while this round ran.
        keep(session.jobs.map((k) => (k.turn === j.turn && k.number === j.number ? seen : k)));
      }
      // One round after the other: a slow answer never makes two rounds run at once.
      timer = setTimeout(() => void tick(), 2000);
    };
    timer = setTimeout(() => void tick(), 1000);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [bridge, keep, open, runtimeUp]);

  const shown = recipes ? searchRecipes(recipes, query) : [];
  const recipe = recipes?.find((r) => r.id === picked) ?? null;
  const made = jobs.filter((j) => j.output && j.file?.kind === "picture" && !j.file.src.startsWith("data:image/gif"));
  const pictures = change ? [change, ...made.filter((j) => j.output !== change.output)] : made;
  // Names, not a count: the list has a limit, so the count stops growing.
  const ended = jobs.filter((j) => !pending(j)).map((j) => `${j.turn}/${j.number}`).join(" ");
  useEffect(() => onEnded?.(ended), [onEnded, ended]);

  return (
    <Card title="Recipes" subtitle="Ready-made ways to make a picture, a clip or music. Pick one and say what you want">
      {!runtimeUp ? <Callout tone="warn">Start the NEXUS runtime (Home, or Settings › Services) to see the recipes.</Callout> : null}
      {runtimeUp && off === "off" ? (
        <Callout tone="info" title="Recipes are switched off">
          They are new and off by default. Set the environment variable NEXUS_MEDIA_STUDIO=1 on this computer, then start NEXUS Desktop and its runtime again.
        </Callout>
      ) : null}
      {runtimeUp && off && off !== "off" ? <Callout tone="warn">{off}</Callout> : null}
      {recipes ? (
        <div className="stack">
          <Input aria-label="Search recipes" placeholder="Search: picture, music, large, edit" value={query} onChange={(e) => setQuery(e.target.value)} />
          <div className="grid cols-3" role="list" aria-label="Recipes">
            {shown.map((r) => (
              <div key={r.id} role="listitem">
                <button type="button" className="recipe-tile" aria-pressed={r.id === picked} onClick={() => setPicked(r.id === picked ? null : r.id)}>
                  <span className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                    <strong>{r.title}</strong>
                    <Badge tone={r.ready ? "ok" : "neutral"}>{r.ready ? "Ready" : "Not ready"}</Badge>
                    {r.own ? <Badge tone="info">Yours</Badge> : null}
                  </span>
                  <span className="small muted">{r.about}</span>
                </button>
              </div>
            ))}
          </div>
          {!shown.length ? <span className="small muted">No recipe has these words.</span> : null}
          {recipe ? (
            <div className="stack">
              <h4>{recipe.title}</h4>
              {recipe.missing.length ? (
                <Callout tone="info" title="Still needed on this computer">
                  <ul>
                    {recipe.missing.map((m) => (
                      <li key={m}>{m}</li>
                    ))}
                  </ul>
                </Callout>
              ) : null}
              <span className="small muted">
                {`Licence: ${recipe.licences.map((l) => l.id).join(", ") || "not stated"}.`} {recipe.licences.map((l) => l.notice).filter(Boolean).join(" ")}
              </span>
              <RecipeFormCard key={`${recipe.id} ${change?.output ?? ""}`} recipe={recipe} pictures={pictures} refresh={ended} onQueued={(j) => keep([j, ...session.jobs])} />
            </div>
          ) : null}
        </div>
      ) : null}
      {jobs.length ? (
        <div className="stack" aria-label="Your jobs" role="region">
          <h4>Your jobs</h4>
          {jobs.map((j) => (
            <JobRow key={`${j.turn}-${j.number}`} job={j} />
          ))}
        </div>
      ) : null}
    </Card>
  );
}
