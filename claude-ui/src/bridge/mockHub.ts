/**
 * File: claude-ui/src/bridge/mockHub.ts
 * Purpose: the demo (browser preview / tests) side of LM Studio-style model management (plan NTI-31..37): canned
 *          Hugging Face answers, a download queue that "progresses" on a timer with pause / resume / cancel / retry,
 *          a small shelf, per-model settings kept in memory, a fake RAM/CPU readout and an "Add to NEXUS" link
 *          reader with the same refusals as the shell's (crate::mcp_link).
 * Inputs: calls from the views. Outputs: demo values only; nothing leaves the page.
 * Security: demo only; the real checks live in claude-rust/core/src/hub*.rs and mcp_link.rs. The link reader still
 *           drops environment values and never saves (same rule as the shell), so the UI cannot rely on the mock
 *           being looser than the real thing.
 * Dependencies: ./hub-types.
 */

import type { HubBridgeParts, HubJob, HubVariant, LinkDraft, ModelLoadSettings, ShelfEntry, StudioModel } from "./hub-types";

const GIB = 1024 ** 3;

function fitOf(size: number, available: number) {
  const need = size * 1.1 + 256 * 1024 ** 2;
  const verdict = need <= available * 0.7 ? "fits" : need <= available * 0.85 ? "tight" : "wont-fit";
  const badge = verdict === "fits" ? "Fits this PC" : verdict === "tight" ? "Tight fit" : "Likely too large";
  return { verdict, badge, basis: "file-size", ctx: 4096 } as const;
}

const DEMO_AVAILABLE = 12 * GIB;

function demoVariants(repo: string): HubVariant[] {
  const base = repo.split("/")[1]?.replace(/-GGUF$/i, "").toLowerCase() ?? "model";
  const rows: [string, number][] = [["Q2_K", 0.34], ["Q4_K_M", 0.46], ["Q8_0", 0.63], ["F16", 1.18]];
  const scale = /14b/i.test(repo) ? 28 : /7b/i.test(repo) ? 14 : /1\.5b/i.test(repo) ? 3 : 1;
  const out: HubVariant[] = rows.map(([q, gb]) => ({
    id: `gguf:${base}-${q.toLowerCase()}.gguf`,
    label: q,
    kind: "gguf",
    name: `${base}-${q.toLowerCase()}.gguf`,
    sizeBytes: Math.round(gb * scale * GIB),
    files: [{ path: `${base}-${q.toLowerCase()}.gguf`, size: Math.round(gb * scale * GIB), sha256: "a".repeat(64) }],
    loadable: true,
    note: null,
    fit: fitOf(gb * scale * GIB, DEMO_AVAILABLE),
    recommended: false,
  }));
  const fits = out.filter((v) => v.fit?.verdict === "fits");
  if (fits.length) fits[fits.length - 1].recommended = true;
  out.push({ id: "pickle:pytorch_model.bin", label: "pickle", kind: "pickle", name: "pytorch_model.bin", sizeBytes: 2 * GIB, files: [{ path: "pytorch_model.bin", size: 2 * GIB, sha256: "b".repeat(64) }], loadable: false, note: "Pickle file: NEXUS never loads these (they can run code).", fit: null, recommended: false });
  return out;
}

const SHELF: ShelfEntry[] = [
  ["Qwen/Qwen2.5-0.5B-Instruct-GGUF:Q4_K_M", "chat", 0.5, 0.46],
  ["Qwen/Qwen2.5-Coder-7B-Instruct-GGUF:Q4_K_M", "code", 7.6, 4.36],
  ["Qwen/Qwen3-8B-GGUF:Q4_K_M", "chat", 8.2, 4.68],
  ["Qwen/Qwen3-14B-GGUF:Q4_K_M", "chat", 14.8, 8.38],
  ["nomic-ai/nomic-embed-text-v1.5-GGUF:Q8_0", "embedding", 0.14, 0.14],
].map(([id, task, p, gb]) => ({
  id: id as string,
  repo: (id as string).split(":")[0],
  revision: "0".repeat(40),
  label: (id as string).split(":")[1],
  task: task as string,
  family: "demo",
  paramsB: p as number,
  license: "apache-2.0",
  why: "Demo shelf entry.",
  sizeBytes: Math.round((gb as number) * GIB),
  fileCount: 1,
  fit: fitOf((gb as number) * GIB, DEMO_AVAILABLE),
}));

/** Demo rows for Studio's models: the same titles, sizes and licences as claude-rust/core/model-shelf/studio-models.json. */
const STUDIO: StudioModel[] = ([
  ["sd-turbo", "pictures", "Fast pictures", "Makes a picture from words in one to four steps.", "stabilityai-community", "Free for research and private use. A business must register with Stability AI first, and needs its paid licence above one million US dollars of yearly revenue.", 5_161_556_395, "stabilityai/sd-turbo"],
  ["vit-nsfw-image", "pictures", "Picture safety check", "Checks every picture before it is shown. Needed to make pictures.", "apache-2.0", null, 343_225_055, "Falconsai/nsfw_image_detection"],
  ["taesd", "pictures", "Quick preview", "Shows a rough picture while the full one is still being made.", "mit", null, 9_791_809, "madebyollin/taesd"],
  ["musicgen-small", "music", "Music", "Makes short pieces of music from a description.", "cc-by-nc-4.0", "Not for commercial use. Name Meta's MusicGen when you share what you made.", 2_367_653_472, "facebook/musicgen-small"],
  ["vits-ljs", "speech", "Fast voice", "One English voice that speaks almost at once.", "mit", null, 148_959_392, "kakao-enterprise/vits-ljs"],
  ["whisper-base", "speech", "Understand speech", "Turns what you say into text, for Dictate and Talk. Knows many languages.", "apache-2.0", null, 294_776_748, "openai/whisper-base"],
  ["trocr-base-printed", "text", "Text from a picture", "Reads printed text in a photo or a scan, line by line. It writes capital letters.", "mit", null, 1_334_745_844, "microsoft/trocr-base-printed"],
] as const).map(([id, group, title, why, license, terms, sizeBytes, repo]) => ({
  id, group, title, why, license, terms, sizeBytes,
  folder: id === "vit-nsfw-image" ? `safety/${id}` : id,
  repos: [repo],
  page: `https://huggingface.co/${repo}`,
  installed: id === "taesd",
}));

/** Bidi and control characters the shell strips from link names. */
const UNSAFE_NAME = /[\u0000-\u001f\u007f‎‏‪-‮⁦-⁩]/g;
const SHELLS = /^(?:.*[\\/])?(?:bash|sh|zsh|dash|fish|cmd|cmd\.exe|powershell|pwsh|sudo|doas|su|rm|del)$/i;

/**
 * Reads an "Add to NEXUS" link the way the shell does (crate::mcp_link): nexus:// or lmstudio:// add_mcp, base64 JSON,
 * environment values dropped, shells / sudo / inline code refused. Exported for tests.
 */
export function readLinkDemo(link: string):
  | { ok: true; kind: "local"; draft: LinkDraft; warnings: string[] }
  | { ok: true; kind: "remote"; name: string; url: string; host: string; warnings: string[] }
  | { ok: false; error: string; code: "E_BAD_REQUEST" } {
  const bad = (error: string) => ({ ok: false as const, error, code: "E_BAD_REQUEST" as const });
  if (link.length > 16 * 1024) return bad("The link is too long.");
  let u: URL;
  try {
    u = new URL(link.trim());
  } catch {
    return bad("This is not an Add to NEXUS link.");
  }
  if (u.protocol !== "nexus:" && u.protocol !== "lmstudio:") return bad("Only nexus://add_mcp links (or lmstudio://add_mcp links) can be read here.");
  if (u.hostname !== "add_mcp" || (u.pathname !== "" && u.pathname !== "/")) return bad("This link does not add an MCP server.");
  const name = (u.searchParams.get("name") ?? "").replace(UNSAFE_NAME, "").trim().slice(0, 80);
  if (!name) return bad("The link has no server name.");
  let cfg: Record<string, unknown>;
  try {
    const raw = (u.searchParams.get("config") ?? "").replace(/-/g, "+").replace(/_/g, "/");
    cfg = JSON.parse(atob(raw));
  } catch {
    return bad("The link's configuration is not valid base64 JSON.");
  }
  if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) return bad("The link's configuration must be a JSON object.");
  const warnings = ["Links can come from any web page. Read the command below before you add it."];
  if (typeof cfg.url === "string") {
    const r = new URL(cfg.url);
    if (r.protocol !== "https:" || r.username || r.password) return bad("Remote MCP servers must use an https address without a user name or password.");
    return { ok: true, kind: "remote", name, url: r.href, host: r.hostname, warnings };
  }
  if (typeof cfg.command !== "string") return bad("The configuration has neither a command nor a url.");
  const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
  const argv = [cfg.command, ...args];
  if (SHELLS.test(cfg.command) || args.some((a) => a === "-c" || a === "-e" || a === "/c")) return bad("Local connectors start a program directly: no shells, sudo or inline code (-c / -e).");
  const env = cfg.env && typeof cfg.env === "object" ? Object.keys(cfg.env as object).slice(0, 32) : [];
  if (env.length) warnings.push("Values the link set for environment variables were dropped: pick each key yourself.");
  const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 24) || "link";
  return { ok: true, kind: "local", draft: { id: `stdio-${slug}`, name, argv, env: env.map((v) => ({ var: v, key: "" })), folders: [], network: true }, warnings };
}

/** The demo hub parts. `audit` writes to the demo activity log. */
export function createMockHub(audit: (action: string, target: string, decision: string, detail: string) => void): HubBridgeParts {
  const jobs: HubJob[] = [];
  const prefs: Record<string, ModelLoadSettings> = {};
  // Demo of models that both services hold (name -> unload time in ms, 0 = stays until ejected).
  const loaded = new Map<string, number>([["qwen2.5-0.5b.nxm", 0], ["mistral-7b", Date.now() + 1_500_000]]);
  const ollamaLoaded = new Set<string>(["llama3.2:latest"]);
  let cpu = 12;
  const tick = setInterval(() => {
    for (const j of jobs) {
      if (j.state !== "running") continue;
      j.doneBytes = Math.min(j.totalBytes, j.doneBytes + Math.max(1, j.totalBytes / 20));
      if (j.doneBytes >= j.totalBytes) {
        j.state = "done";
        j.files = j.files.map((f) => ({ ...f, verified: true }));
      }
    }
    const next = jobs.find((j) => j.state === "queued");
    if (next && !jobs.some((j) => j.state === "running")) next.state = "running";
  }, 400);
  // Node test runs must not be kept alive by the demo timer.
  (tick as unknown as { unref?: () => void }).unref?.();

  const enqueue = (repo: string, label: string, size: number, files: HubJob["files"]) => {
    const id = Math.random().toString(16).slice(2, 18).padEnd(16, "0");
    jobs.push({ id, repo, revision: "main", label, state: "queued", doneBytes: 0, totalBytes: size, files, error: null, mismatch: false, resumes: 0, restarts: 0 });
    audit("hub.download", `${repo} ${label}`, "allowed", "Approved in dialog (demo)");
    return id;
  };

  return {
    hub: {
      async search(text, _format, _sort, opts) {
        const t = text.trim();
        // NTI-120 demo: Ollama is pulled by name only.
        if (opts?.source === "ollama") {
          const m = /^([a-z0-9][\w.-]*)(?::([\w.-]+))?$/.exec(t);
          if (!m) return { ok: false, error: "Ollama models are pulled by name, for example qwen2.5:0.5b." };
          return { ok: true, items: [], open: { source: "ollama", repo: `library/${m[1]}`, revision: m[2] ?? "latest", file: null } };
        }
        // NTI-125 demo: the Cloud tab (the shell reads OpenRouter's real public catalog).
        if (opts?.source === "cloud") {
          const rows = [
            { id: "qwen/qwen3-8b", name: "Qwen3 8B", contextLength: 40960, pricePromptPerM: 0, priceCompletionPerM: 0, inputs: ["text"], outputs: ["text"], tools: true, reasoning: true, openWeight: true, hfRepo: "Qwen/Qwen3-8B" },
            { id: "vendor/closed-model", name: "Closed model", contextLength: 200000, pricePromptPerM: 3, priceCompletionPerM: 15, inputs: ["text", "image"], outputs: ["text"], tools: true, reasoning: false, openWeight: false, hfRepo: null },
          ].filter((r) => (!opts.openWeight || r.openWeight) && (!opts.free || (r.pricePromptPerM === 0 && r.priceCompletionPerM === 0)) && `${r.id} ${r.name}`.toLowerCase().includes(t.toLowerCase()));
          return { ok: true, hidden: 0, connection: { name: "OpenRouter", baseUrl: "https://openrouter.ai/api/v1", keyName: "OPENROUTER_API_KEY" }, items: rows.map((r) => ({ ...r, source: "cloud" as const, author: r.id.split("/")[0], likes: 0, downloads: 0, updatedAt: "", task: "", gated: false, formats: [], license: "", url: `https://openrouter.ai/${r.id}` })) };
        }
        // NTI-123 demo: Kaggle Models (search and link-out only; the shell reads Kaggle's public list).
        if (opts?.source === "kaggle") {
          const all = [
            { id: "google/gemma-3", name: "Gemma 3", author: "google", description: "Lightweight open models", licences: ["Gemma"], frameworks: ["GGUF", "Transformers"], gguf: [{ variation: "gemma-3-1b-it-q4", bytes: 806058240 }], likes: 512 },
            { id: "metaresearch/llama-3.2", name: "Llama 3.2", author: "metaresearch", description: "Small multilingual models", licences: ["Llama 3.2 Community"], frameworks: ["PyTorch"], gguf: [], likes: 300 },
          ];
          const words = t.toLowerCase().split(/\s+/).filter(Boolean);
          const rows = all.filter((r) => words.every((w) => `${r.id} ${r.name} ${r.description}`.toLowerCase().includes(w)));
          return { ok: true, hidden: 0, items: rows.map((r) => ({ ...r, source: "kaggle" as const, downloads: 0, updatedAt: "", task: "", gated: false, formats: [], license: r.licences.join(", "), downloadable: false, url: `https://www.kaggle.com/models/${r.id}` })) };
        }
        // NTI-124 demo: the LocalAI gallery collection (the shell searches the real, pinned copy offline).
        if (opts?.source === "localai") {
          const all = [
            { id: "Qwen/Qwen2.5-0.5B-Instruct-GGUF", name: "qwen2.5-0.5b-instruct", file: "qwen2.5-0.5b-instruct-q4_k_m.gguf", description: "Small chat model", sizeBytes: 491400032 },
            { id: "nomic-ai/nomic-embed-text-v1.5-GGUF", name: "nomic-embed-text-v1.5", file: "nomic-embed-text-v1.5.Q8_0.gguf", description: "Text embeddings", sizeBytes: 146146432 },
          ];
          const words = t.toLowerCase().split(/\s+/).filter(Boolean);
          const rows = all.filter((r) => words.every((w) => `${r.id} ${r.name} ${r.description}`.toLowerCase().includes(w)));
          return { ok: true, hidden: 0, items: rows.map((r) => ({ ...r, source: "huggingface" as const, collection: "LocalAI gallery", revision: "9217f5db79a29953eb74d5343926648285ec7e67", author: r.id.split("/")[0], likes: 0, downloads: 0, updatedAt: "", task: "", gated: false, formats: ["gguf"], license: "apache-2.0", url: `https://huggingface.co/${r.id}` })) };
        }
        // NTI-122 demo: Civitai image models (the shell screens real answers with the content filter).
        if (opts?.source === "civitai") {
          const m = /^https:\/\/civitai\.com\/models\/(\d{1,12})/.exec(t);
          if (m) return { ok: true, items: [], open: { source: "civitai", repo: `civitai/${m[1]}`, revision: "main", file: null } };
          const ids = ["civitai/83761", "civitai/120096"];
          return { ok: true, lockedHidden: 3, items: ids.map((id) => ({ id, source: "civitai" as const, author: "demo", likes: 9, downloads: 12000, updatedAt: "", task: "text-to-image", gated: false, formats: ["safetensors", "lora"], license: "", url: `https://civitai.com/models/${id.split("/")[1]}` })) };
        }
        // NTI-121 demo: Docker Hub ai/ models.
        if (opts?.source === "dockerhub") {
          if (/^ai\/[\w.-]+$/.test(t)) return { ok: true, items: [], open: { source: "dockerhub", repo: t, revision: "main", file: null } };
          const ids = ["ai/smollm2", `ai/${t || "qwen3"}`];
          return { ok: true, items: ids.map((id) => ({ id, source: "dockerhub" as const, author: "ai", likes: 40, downloads: 1238026, updatedAt: "2026-08-12T00:00:00.000Z", task: "", gated: false, formats: [], license: "", url: `https://hub.docker.com/r/${id}` })) };
        }
        // NTI-118/119 demo: ModelScope rows carry their source; the real search runs in the shell.
        if (opts?.source === "modelscope") {
          if (!t) return { ok: false, error: "Type a model name or owner/model to search ModelScope." };
          if (/^[A-Za-z0-9][\w.-]*\/[A-Za-z0-9][\w.-]*$/.test(t)) return { ok: true, items: [], open: { source: "modelscope", repo: t, revision: "master", file: null } };
          const ids = [`Qwen/${t}3-0.6B-GGUF`, `Embedding-GGUF/${t}-embed-GGUF`];
          return { ok: true, items: ids.map((id) => ({ id, source: "modelscope" as const, author: id.split("/")[0], likes: 7, downloads: 8183, updatedAt: "2026-10-02T00:00:00.000Z", task: "text-generation", gated: false, formats: ["gguf"], license: "apache-2.0", url: `https://www.modelscope.cn/models/${id}` })) };
        }
        if (!t && opts?.author) {
          const ids = [`${opts.author}/Demo-1.5B-GGUF`, `${opts.author}/Demo-7B-GGUF`];
          return { ok: true, items: ids.map((id) => ({ id, author: opts.author ?? "", likes: 10, downloads: 1000, updatedAt: "2026-10-02T00:00:00.000Z", task: opts.capability === "vision" ? "image-text-to-text" : "text-generation", gated: false, formats: ["gguf"], license: "apache-2.0", url: `https://huggingface.co/${id}` })) };
        }
        if (!t) return { ok: false, error: "Type a model name, owner/model, or paste a Hugging Face address." };
        const m = /^https:\/\/huggingface\.co\/([^/]+\/[^/]+)(?:\/(?:blob|resolve)\/([^/]+)\/(.+))?$/.exec(t);
        if (m) return { ok: true, items: [], open: { repo: m[1], revision: m[2] ?? "main", file: m[3] ?? null } };
        if (/^[A-Za-z0-9][\w.-]*\/[A-Za-z0-9][\w.-]*$/.test(t)) return { ok: true, items: [], open: { repo: t, revision: "main", file: null } };
        const ids = [`Qwen/${t}2.5-0.5B-Instruct-GGUF`, `bartowski/${t}-7B-Instruct-GGUF`, `unsloth/${t}-14B-GGUF`];
        const params = [494e6, 7.6e9, 14.8e9];
        const all = ids.map((id, i) => ({ id, author: id.split("/")[0], likes: [171, 88, 40][i], downloads: [757812, 120554, 48012][i], updatedAt: "2026-10-02T00:00:00.000Z", task: "text-generation", gated: false, formats: ["gguf"], license: ["apache-2.0", "apache-2.0", "cc-by-nc-4.0"][i], url: `https://huggingface.co/${id}`, params: params[i], estQ4Bytes: Math.round(params[i] * 0.606), fit: (params[i] * 0.606 * 1.1 <= DEMO_AVAILABLE * 0.7 ? "fits" : params[i] * 0.606 * 1.1 <= DEMO_AVAILABLE * 0.85 ? "tight" : "wont-fit") as "fits" | "tight" | "wont-fit" }));
        // NTI-127 demo of the shell's post-filters (claude-rust/core/src/discover_filters.rs does it for real).
        const items = all.filter((r) =>
          (!opts?.commercial || r.license !== "cc-by-nc-4.0") &&
          (!opts?.licences?.length || opts.licences.includes(r.license)) &&
          (opts?.paramsMin === undefined || r.params >= opts.paramsMin * 1e9) &&
          (opts?.paramsMax === undefined || r.params <= opts.paramsMax * 1e9) &&
          (!opts?.fits || r.fit === "fits" || (opts.fits === "tight" && r.fit === "tight")));
        return { ok: true, items, hidden: all.length - items.length };
      },
      async repo(repo) {
        return { ok: true, repo: { id: repo, likes: 171, downloads: 757812, updatedAt: "2026-10-02T00:00:00.000Z", task: "text-generation", gated: false, license: "apache-2.0", baseModel: null, commit: "0".repeat(40), url: `https://huggingface.co/${repo}` }, revision: "main", variants: demoVariants(repo), memory: { memTotal: 16 * GIB, memAvailable: DEMO_AVAILABLE, cpuPercent: cpu, cores: 8 } };
      },
      async licences() {
        return { ok: true, licences: [{ id: "apache-2.0", spdx: "Apache-2.0", flags: ["permissive", "commercial-allowed"], commercial: true }, { id: "mit", spdx: "MIT", flags: ["permissive", "commercial-allowed"], commercial: true }, { id: "cc-by-nc-4.0", spdx: "CC-BY-NC-4.0", flags: ["non-commercial"], commercial: false }, { id: "ltx-2-community", spdx: "LicenseRef-LTX-2-Community", flags: ["use-restrictions", "distill-derivative"], commercial: false, notice: "Free for organisations below USD 10,000,000 annual revenue; above that Lightricks asks for a paid licence." }] };
      },
      async publishers() {
        return { ok: true, publishers: [{ name: "lmstudio-community", about: "GGUF and MLX conversions picked for LM Studio" }, { name: "ggml-org", about: "llama.cpp project's reference GGUFs" }, { name: "bartowski", about: "Wide range of GGUF quantisations" }] };
      },
      async modelYaml(text) {
        // Demo: the shell parses for real; here only `model:` and Hugging Face `user`/`repo` pairs are picked out.
        const model = /^model:\s*(\S+)/m.exec(text)?.[1] ?? "";
        if (!/^[\w.-]+\/[\w.-]+$/.test(model)) return { ok: false, error: "model.yaml needs `model: organization/name`." };
        const users = [...text.matchAll(/user:\s*(\S+)\s*\n\s*repo:\s*(\S+)/g)];
        return { ok: true, model, description: "", sources: users.map((u) => ({ key: `${u[1]}/${u[2]}`, repo: `${u[1]}/${u[2]}`, url: `https://huggingface.co/${u[1]}/${u[2]}` })), indirectBase: null, metadata: { domain: "llm", architectures: [], formats: [], params: [], minMemoryBytes: null, contextLengths: [], toolUse: null, vision: null }, settings: {}, ignored: [] };
      },
      async card(repo) {
        return { ok: true, text: `# ${repo}\n\nDemo model card. The real app shows the repository's README as plain text.` };
      },
      async download(req) {
        if ("studio" in req) {
          const m = STUDIO.find((s) => s.id === req.studio);
          if (!m) return { ok: false, error: "Unknown Studio model." };
          // The same refusal as the shell: no download before the licence is accepted.
          if (m.terms && !req.acceptLicence) return { ok: false, error: "Read what the licence asks and accept it first." };
          return { ok: true, id: enqueue(m.repos[0], m.title, m.sizeBytes, [{ path: "model.safetensors", size: m.sizeBytes, sha256: "d".repeat(64), verified: false }]) };
        }
        if ("shelf" in req) {
          const e = SHELF.find((s) => s.id === req.shelf);
          if (!e) return { ok: false, error: "Unknown shelf entry." };
          return { ok: true, id: enqueue(e.repo, e.label, e.sizeBytes, [{ path: `${e.label}.gguf`, size: e.sizeBytes, sha256: "c".repeat(64), verified: false }]) };
        }
        const v = demoVariants(req.repo).find((x) => x.id === req.variant);
        if (!v) return { ok: false, error: "That variant is not in this repository." };
        if (!v.loadable) return { ok: false, error: "Pickle files are never downloaded: they can run code when loaded." };
        return { ok: true, id: enqueue(req.repo, v.label, v.sizeBytes, v.files.map((f) => ({ ...f, verified: false }))) };
      },
      async downloads() {
        return { ok: true, jobs: jobs.map((j) => ({ ...j })) };
      },
      async control(id, action) {
        const j = jobs.find((x) => x.id === id);
        if (!j) return { ok: false, error: "Unknown download." };
        if (action === "pause" && (j.state === "running" || j.state === "queued")) j.state = "paused";
        else if ((action === "resume" || action === "retry") && (j.state === "paused" || j.state === "failed")) {
          j.state = "queued";
          if (j.doneBytes > 0) j.resumes += 1;
        } else if (action === "cancel" && j.state !== "done" && j.state !== "cancelled") {
          j.state = "cancelled";
          j.doneBytes = 0;
        } else if (action === "remove" && (j.state === "done" || j.state === "cancelled" || j.state === "failed")) jobs.splice(jobs.indexOf(j), 1);
        else return { ok: false, error: `A ${j.state} download cannot be told to ${action}.` };
        return { ok: true };
      },
      async fit(repo, _revision, variant, contextLength) {
        const v = demoVariants(repo).find((x) => x.id === variant);
        if (!v || v.kind !== "gguf") return { ok: false, error: "Exact fit reads GGUF headers only." };
        if (!(contextLength >= 1 && contextLength <= 1_048_576)) return { ok: false, error: "Context length must be 1 to 1,048,576." };
        // Demo numbers: Q8_0-transcoded weights about 1.35x the file, 112 KiB of f32 KV per token.
        const residentBytes = Math.round(v.sizeBytes * 1.35);
        const kvBytesPerToken = 114_688;
        const need = residentBytes * 1.1 + kvBytesPerToken * contextLength + 256 * 1024 ** 2;
        const verdict = need <= DEMO_AVAILABLE * 0.7 ? "fits" : need <= DEMO_AVAILABLE * 0.85 ? "tight" : "wont-fit";
        const badge = verdict === "fits" ? "Fits this PC" : verdict === "tight" ? "Tight fit" : "Likely too large";
        return { ok: true, fit: { verdict, badge, basis: "gguf-header", ctx: contextLength }, facts: { arch: "qwen2", params: Math.round(v.sizeBytes * 1.7), residentBytes, kvBytesPerToken, kvBytesAtCtx: kvBytesPerToken * contextLength, headerBytesRead: 5_950_000 } };
      },
      async shelf() {
        const got = (m: StudioModel) => m.installed || jobs.some((j) => j.label === m.title && j.state === "done");
        return { ok: true, studio: STUDIO.map((m) => ({ ...m, installed: got(m) })), entries: SHELF, packs: [8, 16, 32, 64].map((g) => ({ memoryGiB: g, title: `${g} GB pack`, entries: SHELF.filter((e) => fitOf(e.sizeBytes, g * GIB).verdict === "fits").map((e) => e.id).slice(-3) })), recommended: SHELF.filter((e) => e.fit?.verdict === "fits").map((e) => e.id).slice(-3), memory: { total: 16 * GIB, available: DEMO_AVAILABLE } };
      },
    },
    modelPrefs: {
      async get() {
        return { ok: true, models: { ...prefs } };
      },
      async set(model, settings) {
        if (settings.ttlSeconds !== undefined && settings.ttlSeconds !== 0 && settings.ttlSeconds < 60) return { ok: false, error: "ttlSeconds must be 0 (never) or at least 60." };
        const clean = Object.fromEntries(Object.entries(settings).filter(([, v]) => v !== undefined && v !== "")) as ModelLoadSettings;
        if (Object.keys(clean).length === 0) delete prefs[model];
        else prefs[model] = clean;
        return { ok: true, settings: clean };
      },
    },
    runtimeModels: {
      async load(model) {
        const ttl = prefs[model]?.ttlSeconds ?? 0;
        loaded.set(model, ttl ? Date.now() + ttl * 1000 : 0);
        return { ok: true, data: { model, done_reason: "load" } };
      },
      async eject(model, source) {
        if (source === "ollama") ollamaLoaded.delete(model);
        else loaded.delete(model);
        return { ok: true, data: { model, done_reason: "unload" } };
      },
      async loaded() {
        // Shape of claude-rust/core/src/loaded_models.rs.
        const models = [
          ...[...loaded].map(([name, exp]) => ({ name, size: GIB / 2, expires_at: exp ? new Date(exp).toISOString() : "", nexus_source: "runtime" as const, nexus_kind: "text", nexus_in_use: false, nexus_idle_secs: 0, nexus_memory: { estimated_bytes: GIB, private_bytes: 0 } })),
          ...[...ollamaLoaded].map((name) => ({ name, size: 3_100_000_000, size_vram: 0, expires_at: new Date(Date.now() + 240_000).toISOString(), nexus_source: "ollama" as const })),
        ];
        const nexus_memory = { budget_bytes: Math.round(16 * GIB * 0.6), total_bytes: 16 * GIB, available_bytes: DEMO_AVAILABLE - loaded.size * GIB, process_bytes: loaded.size * GIB };
        return { ok: true, data: { models, nexus_memory, nexus_sources: { runtime: { state: "ok" as const }, ollama: { state: "ok" as const } } } };
      },
      async estimate(path, contextLength) {
        const ctx = contextLength ?? 4096;
        return { ok: true, data: { path, fit: { badge_label: "Fits in memory", reason: "Estimate: fits inside usable system RAM.", assumed_context_tokens: ctx, total_estimated_bytes: 900 * 1024 ** 2 + ctx * 24_576 } } };
      },
      async importFiles(mode, publisher, model) {
        // Demo: one GGUF imported, one pickle file skipped (the real bridge asks natively first).
        const pub = publisher || "local";
        const name = model || "my-model-q4_k_m";
        return {
          ok: true,
          imported: [{ name: `${name}.gguf`, dest: `~/.cache/nexus/models/imported/${pub}/${name}/${name}.gguf`, repo: `${pub}/${name}`, format: "gguf", size: 1_100_000_000, sha256: mode === "copy" ? "ab".repeat(32) : null }],
          skipped: [{ name: "model.bin", reason: "Only .gguf and .safetensors files can be imported (pickle formats can run code when loaded)." }],
        };
      },
    },
    system: {
      async stats() {
        cpu = Math.max(2, Math.min(95, cpu + (Math.random() * 10 - 5)));
        return { memTotal: 16 * GIB, memAvailable: DEMO_AVAILABLE - (loaded.size * GIB), cpuPercent: Math.round(cpu * 10) / 10, cores: 8 };
      },
    },
  };
}
