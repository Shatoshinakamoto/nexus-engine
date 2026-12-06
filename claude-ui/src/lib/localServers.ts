/**
 * File: claude-ui/src/lib/localServers.ts
 * Purpose: Presets for model servers that run on this computer (owner request 2026-12-06: what LM Studio,
 *          AnythingLLM and similar apps connect to). Each speaks the OpenAI API on its usual default port. Picking
 *          one fills the Connections form with kind "local"; change the address when the server runs on another
 *          machine of your network or on another port.
 * Inputs: none (static data). Ports from each project's documentation (checked 2026-12-06).
 * Security: data only. The shell accepts kind "local" only on loopback or private-network addresses and refuses a
 *           key over plain http to another machine (connections::check_local_url, CWE-319, CWE-918).
 */

export interface LocalServerPreset {
  id: string;
  name: string;
  baseUrl: string;
  note?: string;
}

export const LOCAL_SERVERS: LocalServerPreset[] = [
  { id: "lmstudio", name: "LM Studio", baseUrl: "http://127.0.0.1:1234/v1", note: "Start the server in LM Studio's Developer tab." },
  { id: "ollama", name: "Ollama", baseUrl: "http://127.0.0.1:11434/v1", note: "NEXUS already lists Ollama's models through its own proxy; add this only to reach another Ollama." },
  { id: "llamacpp", name: "llama.cpp server", baseUrl: "http://127.0.0.1:8080/v1", note: "llama-server's default port." },
  { id: "localai", name: "LocalAI", baseUrl: "http://127.0.0.1:8080/v1" },
  { id: "koboldcpp", name: "KoboldCpp", baseUrl: "http://127.0.0.1:5001/v1" },
  { id: "jan", name: "Jan", baseUrl: "http://127.0.0.1:1337/v1", note: "Turn on Jan's local API server first." },
  { id: "vllm", name: "vLLM", baseUrl: "http://127.0.0.1:8000/v1" },
  { id: "textgen", name: "text-generation-webui", baseUrl: "http://127.0.0.1:5000/v1", note: "Start it with --api." },
  { id: "gpt4all", name: "GPT4All", baseUrl: "http://127.0.0.1:4891/v1", note: "Turn on the local API server in GPT4All's settings." },
  { id: "anythingllm", name: "AnythingLLM", baseUrl: "http://127.0.0.1:3001/api/v1/openai", note: "Needs an AnythingLLM developer API key (Settings › Keys)." },
];
