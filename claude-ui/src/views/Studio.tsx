/**
 * File: claude-ui/src/views/Studio.tsx
 * Purpose: Studio page (owner request 2026-12-01): make music (MusicGen small, OGEC-4 streaming) and speech
 *          (Parler-TTS tiny, OGEC-6 streaming) with the native NEXUS runtime, which until now was reachable only over
 *          HTTP or the command line. Audio plays while it is still being generated: each streamed 16-bit PCM chunk is
 *          scheduled on the Web Audio clock at its clip time (`t_ms`), and the whole clip can be played again.
 * Inputs: the person's prompt / text; runtime task chunks (`start`, `chunk`, `done` lines of the OGEC stream).
 * Outputs: `musicStart` / `speechStart` / `imageStart` runtime tasks; audio through the speakers; the picture; the
 *          runtime's stored output record.
 * OGEC-14 (2026-12-07): an Image card (SD-Turbo) with the decoder choice: "Quick preview" (TAESD tiny decoder, about
 *          3x faster per 512 px picture end to end on a cloud CPU, lower detail) or "Full quality".
 * LTX-D1 / LTX-E7 (2026-12-26): the recipe gallery (components/StudioRecipes.tsx) at the top, and the memory plan in the
 *          Image card: a size that does not fit is greyed out with its numbers, a tight one asks first.
 * DSV-50..57 (2027-01-02): the media tools card (components/MediaTools.tsx): edit sound, speech and pictures.
 * LTX-D2 (2026-12-26): the stored files at the end of the page (components/StudioAssets.tsx).
 * Security:
 *  - The runtime runs the same checks as its public routes (limits, consent, prompt content gate) before any audio,
 *    labels the stream AI-generated and stores a signed, marked WAV (EU AI Act Art. 50, OGEC-SR-5); this page shows
 *    that label.
 *  - Playback uses Web Audio buffers built in memory, so the page's Content-Security-Policy is unchanged (no blob:
 *    media source). Base64 is decoded as data only (CWE-94); chunk memory is bounded by the runtime's task cap
 *    (CWE-400). Runtime text is rendered as React text (CWE-79).
 *  - Honest status: when a model is not installed the runtime refuses with how to install it; nothing is faked.
 * Dependencies: React, the shared component kit, TaskStatus, lib/desktopTasks.ts, the browser's Web Audio API.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { Badge, Button, Callout, Card, Field, Input, KeyValues, Page, Segmented, TextArea } from "../components/ui";
import { MediaTools } from "../components/MediaTools";
import { StudioAssets, type ChosenPicture } from "../components/StudioAssets";
import { PlanLine, sizeOptions, StudioRecipes, TightDialog, useSizePlans } from "../components/StudioRecipes";
import { planWords, type SizePlan } from "../lib/mediaStudio";
import { TaskStatus, useRuntimeTask, type RuntimeTask } from "../components/TaskStatus";
import {
  audioParts,
  IMAGE_SIDES,
  imageBody,
  imagePart,
  imageProblem,
  joinPcm,
  musicProblem,
  pcmFromBase64,
  speechBody,
  speechProblem,
  type AudioChunk,
  type ImageDecode,
  type SpeechEngine,
} from "../lib/desktopTasks";
import { listenForSpeech, type Listener } from "../lib/bargeIn";
import { useBridge } from "../lib/bridge-context";
import { useApp } from "../lib/store";

/** Float samples for Web Audio from 16-bit PCM. */
function toFloat(pcm: Int16Array): Float32Array<ArrayBuffer> {
  const f = new Float32Array(new ArrayBuffer(pcm.length * 4));
  for (let i = 0; i < pcm.length; i++) f[i] = pcm[i] / 32768;
  return f;
}

/** Live playback controls: replay the clip, stop all sound now, and how long until the scheduled sound ends. */
interface Playback {
  replay: () => void;
  /** OGEC-14 barge-in: stops every playing or scheduled buffer and ignores later chunks of this task. */
  silence: () => void;
  /** Milliseconds until the last scheduled buffer ends (0 when nothing is playing). */
  remainingMs: () => number;
  seconds: number;
}

/** Plays a task's audio chunks as they arrive, each at its clip time. */
function useLivePlayback(task: RuntimeTask, enabled: boolean): Playback {
  const ctxRef = useRef<AudioContext | null>(null);
  const startAt = useRef(0);
  const played = useRef(new Set<number>());
  const sources = useRef(new Set<AudioBufferSourceNode>());
  const muted = useRef(false);
  const endsAt = useRef(0);
  const parts = audioParts(task.chunks);
  const rate = parts.start?.sample_rate ?? 0;
  const seconds = rate ? parts.audio.reduce((n, c) => n + c.samples, 0) / rate : 0;

  // A new task starts a new clock.
  const taskId = task.view?.id ?? null;
  useEffect(() => {
    played.current = new Set();
    startAt.current = 0;
    muted.current = false;
    endsAt.current = 0;
  }, [taskId]);

  useEffect(() => {
    if (!enabled || !rate || typeof AudioContext === "undefined") return;
    const ctx = ctxRef.current ?? new AudioContext();
    ctxRef.current = ctx;
    for (const c of parts.audio) {
      if (muted.current) break;
      if (played.current.has(c.seq)) continue;
      played.current.add(c.seq);
      schedule(ctx, c, rate);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [parts.audio.length, rate, enabled]);

  const schedule = (ctx: AudioContext, c: AudioChunk, sr: number) => {
    const pcm = pcmFromBase64(c.pcm_base64);
    if (!pcm.length) return;
    const buf = ctx.createBuffer(1, pcm.length, sr);
    buf.copyToChannel(toFloat(pcm), 0);
    const src = track(ctx, buf);
    // The first chunk sets the clock; later ones play at their clip time, or right away if they arrive late.
    if (startAt.current === 0) startAt.current = ctx.currentTime + 0.15 - c.t_ms / 1000;
    const at = Math.max(ctx.currentTime, startAt.current + c.t_ms / 1000);
    src.start(at);
    endsAt.current = Math.max(endsAt.current, at + buf.duration);
  };

  /** A source node that removes itself from the playing set when it ends. */
  const track = (ctx: AudioContext, buf: AudioBuffer): AudioBufferSourceNode => {
    const src = ctx.createBufferSource();
    src.buffer = buf;
    src.connect(ctx.destination);
    sources.current.add(src);
    src.onended = () => sources.current.delete(src);
    return src;
  };

  const silence = () => {
    muted.current = true;
    for (const src of sources.current) {
      try {
        src.stop();
      } catch {
        // A source that has not started yet or already ended: nothing to stop.
      }
    }
    sources.current.clear();
    endsAt.current = 0;
  };

  const remainingMs = () => {
    const ctx = ctxRef.current;
    if (!ctx || !endsAt.current) return 0;
    return Math.max(0, (endsAt.current - ctx.currentTime) * 1000);
  };

  const replay = () => {
    if (!rate || typeof AudioContext === "undefined") return;
    const ctx = ctxRef.current ?? new AudioContext();
    ctxRef.current = ctx;
    const pcm = joinPcm(parts.audio);
    if (!pcm.length) return;
    const buf = ctx.createBuffer(1, pcm.length, rate);
    buf.copyToChannel(toFloat(pcm), 0);
    muted.current = false;
    track(ctx, buf).start();
    endsAt.current = ctx.currentTime + buf.duration;
  };

  useEffect(
    () => () => {
      void ctxRef.current?.close();
      ctxRef.current = null;
    },
    [],
  );
  return { replay, silence, remainingMs, seconds };
}

/** What the done line reports about the stored clip. */
function DoneInfo({ task }: { task: RuntimeTask }) {
  const { start, done } = audioParts(task.chunks);
  if (!done) return null;
  const out = (done.output ?? {}) as Record<string, unknown>;
  const rep = (done.report ?? {}) as Record<string, unknown>;
  const items: [string, string][] = [];
  // Field names follow the runtime's OutputRecord (media_output_registry.rs) and the backends' reports; found
  // 2026-12-01 by the real click-through (the first version read fields the runtime never sends).
  if (start?.model) items.push(["Model", String(start.model)]);
  if (typeof out.file_name === "string") items.push(["Stored as", out.file_name]);
  if (typeof out.id === "string") items.push(["Output record", out.id]);
  if (typeof out.output_sha256 === "string") items.push(["SHA-256", out.output_sha256]);
  if (typeof out.signed === "boolean") items.push(["Signed mark", out.signed ? "yes" : "no"]);
  const first = typeof rep.first_chunk_ms === "number" ? rep.first_chunk_ms : typeof rep.first_audio_ms === "number" ? rep.first_audio_ms : null;
  if (first !== null) items.push(["First audio after", `${Math.round(first)} ms`]);
  return items.length ? <KeyValues items={items} /> : null;
}

/** One generator card (music or speech). */
function Generator({ kind, onMade }: { kind: "music" | "speech"; onMade: () => void }) {
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const bridge = useBridge();
  const task = useRuntimeTask();
  const finished = task.view?.state === "done";
  useEffect(() => {
    if (finished) onMade();
  }, [finished, onMade]);
  // OGEC-6c / OGEC-14: the fast built-in voice by default; Parler when the person wants to describe a voice.
  const [engine, setEngine] = useState<SpeechEngine>("vits");
  const [speed, setSpeed] = useState("");
  const [bargeIn, setBargeIn] = useState(false);
  const listener = useRef<Listener | null>(null);
  const [live, setLive] = useState(true);
  const [prompt, setPrompt] = useState(kind === "music" ? "calm lo-fi piano with soft drums" : "Hello! This voice was made on this computer by NEXUS.");
  const [voice, setVoice] = useState("A female speaker with a clear, warm voice, speaking at a moderate pace.");
  const [seconds, setSeconds] = useState("8");
  const [seed, setSeed] = useState("");
  const playback = useLivePlayback(task, live);
  const problem = kind === "music" ? musicProblem(prompt, seconds) : speechProblem(prompt, voice, engine, speed);
  const running = task.view?.state === "running";
  const { start } = audioParts(task.chunks);

  /** Ends barge-in listening and closes the microphone window in the shell. */
  const stopListening = () => {
    if (!listener.current) return;
    listener.current.stop();
    listener.current = null;
    void bridge.voice.arm(false);
  };
  /** Stop: cancel generation, silence what is playing, drop what is queued (OGEC-5 behaviour in the window). */
  const stopAll = () => {
    stopListening();
    playback.silence();
    if (task.view?.state === "running") void task.cancel();
  };
  // Listening ends on its own once the task is over and the last scheduled audio has played.
  useEffect(() => {
    if (running || !listener.current) return;
    const t = window.setTimeout(stopListening, playback.remainingMs() + 500);
    return () => window.clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running, playback.seconds]);
  useEffect(() => () => stopListening(), []); // eslint-disable-line react-hooks/exhaustive-deps

  /** Opens the microphone (after the shell's consent) and stops the speech when the person starts talking. */
  const armBargeIn = async () => {
    stopListening();
    const armed = await bridge.voice.arm(true);
    if (!armed.ok) return;
    try {
      listener.current = await listenForSpeech(stopAll);
    } catch {
      void bridge.voice.arm(false);
    }
  };

  const go = () => {
    if (problem) return;
    const seedN = /^\d{1,15}$/.test(seed.trim()) ? Number(seed.trim()) : undefined;
    if (kind === "music") {
      void task.start("musicStart", { prompt, duration_secs: Number(seconds), ...(seedN !== undefined ? { seed: seedN } : {}) }, "Music");
    } else {
      void task.start("speechStart", speechBody(prompt, voice, engine, speed, seedN), "Speech");
      if (bargeIn) void armBargeIn();
    }
  };

  return (
    <Card
      title={kind === "music" ? "Music" : "Speech"}
      subtitle={
        kind === "music"
          ? "MusicGen small, streamed: the first seconds play while the rest is made"
          : "Streamed: speech starts before the whole text is done. The fast voice (VITS) starts in about a third of a second; Parler takes a described voice"
      }
    >
      {!runtimeUp ? <Callout tone="warn">Start the NEXUS runtime (Home, or Settings › Services) to make audio.</Callout> : null}
      <div className="stack">
        <Field label={kind === "music" ? "Describe the music" : "Text to speak"} htmlFor={`studio-${kind}-prompt`} hint={kind === "music" ? "Up to 1000 characters" : "Up to 600 characters"}>
          <TextArea id={`studio-${kind}-prompt`} rows={3} value={prompt} onChange={(e) => setPrompt(e.target.value)} />
        </Field>
        {kind === "speech" ? (
          <Segmented
            label="Voice engine"
            value={engine}
            onChange={setEngine}
            options={[
              { value: "vits", label: "Fast voice (VITS)" },
              { value: "parler", label: "Describe a voice (Parler)" },
            ]}
          />
        ) : null}
        <div className="grid cols-2">
          {kind === "music" ? (
            <Field label="Length (seconds)" htmlFor="studio-music-seconds" hint="1 to 30">
              <Input id="studio-music-seconds" value={seconds} onChange={(e) => setSeconds(e.target.value)} />
            </Field>
          ) : engine === "parler" ? (
            <Field label="Voice" htmlFor="studio-speech-voice" hint="Describe the voice in words (optional, up to 300 characters)">
              <Input id="studio-speech-voice" value={voice} onChange={(e) => setVoice(e.target.value)} />
            </Field>
          ) : (
            <Field label="Speed" htmlFor="studio-speech-speed" hint="0.5 (slow) to 2 (fast); empty is normal speed">
              <Input id="studio-speech-speed" placeholder="1" value={speed} onChange={(e) => setSpeed(e.target.value)} />
            </Field>
          )}
          <Field label="Seed (optional)" htmlFor={`studio-${kind}-seed`} hint="The same seed and text give the same audio">
            <Input id={`studio-${kind}-seed`} placeholder="random" value={seed} onChange={(e) => setSeed(e.target.value)} />
          </Field>
        </div>
        <Segmented label="Play while generating" value={live ? "live" : "after"} onChange={(v) => setLive(v === "live")} options={[{ value: "live", label: "Play as it streams" }, { value: "after", label: "Play when I press Play" }]} />
        {kind === "speech" ? (
          <Segmented
            label="Stop when I start talking"
            value={bargeIn ? "on" : "off"}
            onChange={(v) => setBargeIn(v === "on")}
            options={[
              { value: "off", label: "Off" },
              { value: "on", label: "On (uses the microphone while speech plays)" },
            ]}
          />
        ) : null}
        {problem ? <span className="small muted">{problem}</span> : null}
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Button variant="primary" icon="play" busy={task.busy} disabled={!runtimeUp || !!problem || running} onClick={go}>
            {kind === "music" ? "Make music" : "Speak"}
          </Button>
          <Button icon="refresh" disabled={!playback.seconds} onClick={playback.replay}>
            Play
          </Button>
          <Button icon="stop" disabled={!running && !playback.seconds} onClick={stopAll}>
            Stop
          </Button>
          {start?.ai_generated ? <Badge tone="info">AI-generated</Badge> : null}
          {playback.seconds ? <span className="small muted">{`${playback.seconds.toFixed(1)} s received`}</span> : null}
        </div>
        <TaskStatus task={task} label={kind === "music" ? "Music" : "Speech"} showResult={false} />
        <DoneInfo task={task} />
      </div>
    </Card>
  );
}

/**
 * OGEC-14: the Image card (SD-Turbo) with the quick-preview decoder toggle.
 * @param recipesEnded names the ended jobs of the recipe gallery: each one may have changed the free memory.
 * @param onMade called when a picture is finished.
 */
function ImageGenerator({ recipesEnded, onMade }: { recipesEnded: string; onMade: () => void }) {
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const task = useRuntimeTask();
  const finished = task.view?.state === "done";
  useEffect(() => {
    if (finished) onMade();
  }, [finished, onMade]);
  const [prompt, setPrompt] = useState("a lighthouse on a cliff at sunset, oil painting");
  const [decode, setDecode] = useState<ImageDecode>("preview");
  const [side, setSide] = useState<number>(512);
  const [steps, setSteps] = useState("");
  const [seed, setSeed] = useState("");
  const problem = imageProblem(prompt, steps);
  const running = task.view?.state === "running";
  const picture = imagePart(task.chunks);
  const out = picture?.output ?? {};
  // LTX-E7: what the planner says about each size (nothing while its route is off, which is the default).
  const plans = useSizePlans(runtimeUp ? "sd-turbo" : null, IMAGE_SIDES, Number(steps.trim()) || 1, decode === "preview", `${task.view?.state} ${recipesEnded}`);
  const plan = plans[side];
  const [tight, setTight] = useState<SizePlan | null>(null);

  const go = () => {
    if (problem) return;
    if (plan && !tight && planWords(plan).ask) {
      setTight(plan);
      return;
    }
    setTight(null);
    const seedN = /^\d{1,15}$/.test(seed.trim()) ? Number(seed.trim()) : undefined;
    void task.start("imageStart", imageBody(prompt, side, decode, steps, seedN), "Image");
  };
  /** Same prompt and seed at full quality: the same picture with the full decoder. */
  const redoFull = () => {
    if (!picture || picture.seed === null) return;
    setDecode("full");
    void task.start("imageStart", imageBody(prompt, side, "full", steps, picture.seed), "Image");
  };

  return (
    <Card title="Image" subtitle="SD-Turbo on this computer. Quick preview decodes about 3x faster with less detail; the same seed at full quality gives the finished picture">
      {!runtimeUp ? <Callout tone="warn">Start the NEXUS runtime (Home, or Settings › Services) to make pictures.</Callout> : null}
      <div className="stack">
        <Field label="Describe the picture" htmlFor="studio-image-prompt" hint="Up to 2000 characters">
          <TextArea id="studio-image-prompt" rows={2} value={prompt} onChange={(e) => setPrompt(e.target.value)} />
        </Field>
        <Segmented
          label="Decoder"
          value={decode}
          onChange={setDecode}
          options={[
            { value: "preview", label: "Quick preview" },
            { value: "full", label: "Full quality" },
          ]}
        />
        <Segmented
          label="Size"
          value={String(side)}
          onChange={(v) => setSide(Number(v))}
          options={sizeOptions(IMAGE_SIDES, plans)}
        />
        <div className="grid cols-2">
          <Field label="Steps (optional)" htmlFor="studio-image-steps" hint="1 to 4; empty is 1">
            <Input id="studio-image-steps" placeholder="1" value={steps} onChange={(e) => setSteps(e.target.value)} />
          </Field>
          <Field label="Seed (optional)" htmlFor="studio-image-seed" hint="The same seed and prompt give the same picture">
            <Input id="studio-image-seed" placeholder="random" value={seed} onChange={(e) => setSeed(e.target.value)} />
          </Field>
        </div>
        {problem ? <span className="small muted">{problem}</span> : null}
        <PlanLine plan={plan} />
        <TightDialog plan={tight} onYes={go} onClose={() => setTight(null)} />
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Button variant="primary" icon="play" busy={task.busy} disabled={!runtimeUp || !!problem || running || (plan ? planWords(plan).blocked : false)} onClick={go}>
            Make picture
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
        {picture ? <img src={picture.src} alt={`Generated picture: ${prompt}`} width={side} style={{ maxWidth: "100%", height: "auto", borderRadius: 8 }} /> : null}
        {picture ? (
          <KeyValues
            items={[
              ["Seed", picture.seed === null ? "?" : String(picture.seed)],
              ...(typeof out.id === "string" ? ([["Output record", out.id]] as [string, string][]) : []),
              ...(typeof out.backend === "string" ? ([["Made with", out.backend]] as [string, string][]) : []),
            ]}
          />
        ) : null}
      </div>
    </Card>
  );
}

/** The Studio page. */
export function StudioView() {
  const [recipesEnded, setRecipesEnded] = useState("");
  // The list of stored files is read again when anything on this page is finished.
  const [made, setMade] = useState(0);
  const onMade = useCallback(() => setMade((n) => n + 1), []);
  const [edited, setEdited] = useState(0);
  const [change, setChange] = useState<ChosenPicture | null>(null);
  const [canChange, setCanChange] = useState(false);
  return (
    <Page title="Studio" description="Make music, speech and pictures on this computer with the native NEXUS runtime. Everything is labelled AI-generated and the runtime keeps a signed copy.">
      <Callout tone="info" title="Models">
        Music needs musicgen-small; speech needs vits-ljs (fast voice) or parler-tts-tiny (described voice) in the runtime's models folder
        (scripts/real/fetch_models.py fetches them under their licences). Pictures need sd-turbo plus the image safety classifier, and taesd for
        the quick preview. Without them the runtime says so and makes nothing.
      </Callout>
      <StudioRecipes onEnded={setRecipesEnded} change={change} onCanChange={setCanChange} />
      <Generator kind="music" onMade={onMade} />
      <Generator kind="speech" onMade={onMade} />
      <ImageGenerator recipesEnded={recipesEnded} onMade={onMade} />
      <MediaTools onStored={() => setEdited((n) => n + 1)} />
      <StudioAssets refresh={`${made} ${recipesEnded} ${edited}`} onChange={canChange ? setChange : undefined} />
    </Page>
  );
}

export default StudioView;
