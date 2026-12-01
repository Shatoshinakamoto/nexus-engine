#!/usr/bin/env python3
"""Generate site/api.html — the full developer API reference for NEXUS Engine.

Route inventory is parsed live from the repository so the page always matches
the code (crates/nexus-proxy/src/server.rs, crates/nexus-runtime/src/server.rs),
using the same regex as scripts/coverage-audit.py. Descriptions are concise,
accurate summaries of each route's purpose.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROUTE_RE = re.compile(r'\.route\(\s*"([^"]+)"\s*,\s*(get|post|put|delete)\(')

import subprocess

def _main_text(rel):
    """Read a file from origin/main via git so the route inventory always
    reflects the latest committed source (the working tree may be behind)."""
    return subprocess.check_output(
        ["git", "-C", str(ROOT), "show", f"origin/main:{rel}"], text=True)

def routes(rel):
    return sorted(set((m.group(2).upper(), m.group(1)) for m in ROUTE_RE.finditer(_main_text(rel))))

proxy = routes("crates/nexus-proxy/src/server.rs")
runtime = routes("crates/nexus-runtime/src/server.rs")

DESC = {
    # ---- proxy ----
    "GET /api/ps": "List the models currently loaded in the upstream Ollama process.",
    "GET /api/tags": "List every model available in the upstream Ollama store.",
    "GET /api/version": "Report the proxy service name and version.",
    "GET /health": "Liveness probe for the proxy and its middleware.",
    "GET /nexus/artifacts": "List archived Data Airlock artifacts with metadata.",
    "GET /nexus/config": "Read the current proxy configuration (tuning, policies).",
    "GET /nexus/events": "Live server event stream (turns, cache hits, failures).",
    "GET /nexus/failures": "List failure-memory entries that block repeated broken calls.",
    "GET /nexus/graph": "Read the task state graph (nodes, edges, facts).",
    "GET /nexus/memories": "List episodic memories from the state store.",
    "GET /nexus/metrics/tokens": "Cumulative token-usage metrics for the proxy.",
    "GET /nexus/offline": "Read the proxy Offline Mode state.",
    "GET /nexus/p2p/profile": "Read the P2P-AI node profile (advert/probe identity).",
    "GET /nexus/sessions/fs-root": "Read the filesystem root bound to a session.",
    "GET /nexus/state/details": "Detailed task-state snapshot (active, completed, failed).",
    "GET /nexus/state/summary": "Compact task-state summary for the context packer.",
    "GET /nexus/tools": "List registered MCP ToolCards with capability tags.",
    "GET /nexus/tools/route": "Hybrid tool routing query (FTS5 BM25 + vector cosine).",
    "GET /v1/models": "OpenAI-shaped model list (proxied).",
    "POST /api/chat": "Ollama-shaped chat completion, forwarded upstream (JSON + SSE).",
    "POST /api/embed": "Compute embeddings (forwarded to the upstream).",
    "POST /api/generate": "Text generation (forwarded to the upstream).",
    "POST /api/pull": "Pull a model into the upstream store (forwarded).",
    "POST /api/show": "Show model metadata for a model (forwarded).",
    "POST /nexus/airlock/ingest": "Archive a large tool output into the Data Airlock.",
    "POST /nexus/airlock/query": "Extract a structural excerpt from an archived artifact.",
    "POST /nexus/config/reset": "Reset proxy configuration to its defaults.",
    "POST /nexus/failures/clear": "Clear failure-memory entries.",
    "POST /nexus/memories/delete": "Delete an episodic memory by id.",
    "POST /nexus/packer/preview": "Preview the token-budgeted context prefix before a turn.",
    "POST /nexus/state/prune": "Prune completed/superseded task state.",
    "POST /nexus/tools/execute": "Execute a routed tool call through the middleware.",
    "POST /nexus/workflows/execute": "Run a declarative multi-step tool workflow in one turn.",
    "POST /v1/chat/completions": "OpenAI chat completions through the proxy middleware.",
    "POST /nexus/shutdown": "Process-wide graceful stop for the supervisor.",
    "POST /api/nexus/sessions/:id/inject": "Inject a message/state into a proxy session by id.",

    # ---- runtime: compatibility & generation ----
    "GET /api/tags": "List models known to the native runtime.",
    "GET /api/version": "Report the native runtime service name and version.",
    "GET /health": "Liveness probe for the native runtime.",
    "GET /v1/models": "OpenAI-shaped list of models the runtime can serve.",
    "GET /api/ps": "List the models currently loaded in the native runtime process.",
    "POST /api/embed": "Compute embeddings on the native runtime.",
    "POST /api/chat": "Ollama-shaped chat completion on the native runtime.",
    "POST /api/generate": "Native text generation.",
    "POST /api/pull": "Stage a model for the native runtime.",
    "POST /api/show": "Show metadata for a native model.",
    "POST /v1/chat/completions": "OpenAI chat completions on the native runtime.",
    "POST /v1/completions": "OpenAI text completions on the native runtime.",
    "POST /v1/embeddings": "Compute embeddings on the native runtime.",
    "POST /v1/messages": "Anthropic-messages-shaped completion on the native runtime.",
    "POST /v1/responses": "OpenAI responses-shaped completion on the native runtime.",
    "POST /v1/rerank": "Re-rank documents with the runtime's rerank path.",
    "POST /sdapi/v1/txt2img": "Stable-Diffusion-WebUI txt2img compatibility route.",
    "POST /v1/audio/speech": "OpenAI audio speech synthesis (backend-contract route).",
    "POST /v1/audio/transcriptions": "OpenAI audio transcription (backend-contract route).",
    "POST /v1/audio/translations": "OpenAI audio translation (backend-contract route).",
    "POST /v1/nexus/audio/generate/stream": "Streaming audio generation (realtime `OGEC-3`).",
    "POST /v1/nexus/audio/vad": "Voice-activity detection over a WAV (`UNX-RUN-06`).",
    "POST /v1/nexus/audio/voice-clone": "Consent-gated voice cloning (management token).",
    "POST /v1/nexus/speech/generate/stream": "Native streaming text-to-speech (`OGEC-6`).",

    # ---- runtime: models / backends / conversion ----
    "GET /nexus/generation/schema": "Schema for the generation record format.",
    "GET /nexus/hardware/profile": "Read the runtime's hardware profile.",
    "GET /nexus/models/explain": "Explain a model's architecture and routing plan.",
    "GET /nexus/models/fit": "Evaluate whether a model fits a device profile.",
    "GET /nexus/models/inspect": "Inspect a model's metadata (headers, topology).",
    "GET /nexus/models/list": "List models available to the runtime.",
    "GET /nexus/models/stores": "List read-only store layouts discovered on disk.",
    "GET /nexus/p2p/profile": "Read the runtime P2P-AI node profile.",
    "GET /v1/nexus/backends": "List configured helper backends.",
    "GET /v1/nexus/backends/catalog": "Catalog of installable backends.",
    "GET /v1/nexus/backends/conformance": "Conformance status for installed backends.",
    "GET /v1/nexus/backends/installed": "List installed backends with their state.",
    "GET /v1/nexus/dialects": "List worker dialects the backend protocol speaks.",
    "POST /v1/nexus/dialects": "Register/declare a worker dialect.",
    "POST /v1/nexus/backends/install-plan": "Plan the install of a backend.",
    "POST /v1/nexus/backends/load-plan": "Plan loading a backend into isolation.",
    "POST /nexus/models/convert": "Convert a model into a NEXUS container format.",
    "POST /nexus/models/label": "Apply a capability/label pass to a model record.",
    "POST /v1/nexus/adapters/validate": "Validate a LoRA adapter's fit against its base.",
    "POST /v1/nexus/adapters/bind": "Bind a validated adapter to its base model.",
    "POST /v1/nexus/adapters/bindings/remove": "Remove a bound adapter.",
    "POST /v1/nexus/adapters/merge": "Merge adapter deltas into a base model.",
    "GET /v1/nexus/adapters": "List installed chat adapters and their bindings.",
    "POST /v1/nexus/converter/sandboxed": "Run a conversion in a sandboxed helper process.",
    "POST /v1/nexus/cogentic": "Run the Cogentic proof-discovery orchestration kernel.",
    # ---- runtime: supervisor & process lifecycle (new in current main) ----
    "GET /v1/nexus/supervisor": "List supervised helper processes and their state.",
    "POST /v1/nexus/supervisor/start": "Start a supervised helper process.",
    "POST /v1/nexus/supervisor/stop": "Stop a supervised helper process.",
    "POST /v1/nexus/supervisor/sweep": "Run a sweep over supervised helper processes.",
    "POST /v1/nexus/shutdown": "Process-wide graceful-stop latch (needs management token + local Origin).",
    "POST /v1/nexus/updates/inspect": "Inspect a pending update bundle (reads local files; management token).",
    "POST /v1/nexus/updates/verify": "Verify a `.nxu` update against a `.nexus` model (management token).",
    # ---- runtime: direct load & retrieval (new in current main) ----
    "GET /v1/nexus/direct-load": "Read the direct-loading setting (NFL-1).",
    "GET /v1/nexus/direct-load/models": "List local models eligible for direct load (management read).",
    "GET /v1/nexus/retrieval/settings": "Read the machine-wide retrieval settings and whether they are saved.",
    "POST /v1/nexus/retrieval/resolve": "Resolve a retrieval query to the best sources/citations.",
    # ---- runtime: training (new in current main) ----
    "GET /v1/nexus/training/passive": "Read the passive-training scheduler, policy and listed models.",
    "POST /v1/nexus/training/passive": "Turn passive training on/off for a listed model (management token).",
    "GET /v1/nexus/training/runs": "List the last 32 passive-training outcomes.",
    # ---- runtime: images (new in current main) ----
    "POST /v1/images/generations": "OpenAI-shaped image generation onto the SD-Turbo backend.",
    # ---- runtime: session injection (new in current main) ----
    "POST /v1/nexus/sessions/:id/inject": "Inject a message/state into a running session by id.",

    # ---- runtime: jobs ----
    "GET /v1/nexus/jobs": "List job records with their state.",
    "GET /v1/nexus/jobs/:job_id": "Fetch a single job record by id.",
    "GET /v1/nexus/jobs/events": "Event stream for job progress.",
    "POST /v1/nexus/jobs/:job_id/cancel": "Cooperatively cancel a running job.",
    "POST /v1/nexus/jobs/:job_id/resume": "Resume an interrupted job under the same id.",
    "POST /v1/nexus/jobs/:job_id/limits/check": "Check a job's limits before it runs.",
    "POST /v1/nexus/jobs/array": "Create a batched array-generation job.",
    "POST /v1/nexus/jobs/audio": "Create an audio-generation job.",
    "POST /v1/nexus/jobs/connector": "Create a connector-training job.",
    "POST /v1/nexus/jobs/convert": "Create a conversion job.",
    "POST /v1/nexus/jobs/download": "Create a verified, resumable download job.",
    "POST /v1/nexus/jobs/image": "Create an image-generation job.",
    "POST /v1/nexus/jobs/media-adapter": "Create a media-adapter job.",
    "POST /v1/nexus/jobs/merge": "Create a model-merge job.",
    "POST /v1/nexus/jobs/preview": "Preview what a job would do before it runs.",
    "POST /v1/nexus/jobs/production": "Create a model-production job.",
    "GET /v1/nexus/jobs/:job_id/result": "Fetch the recorded result of a completed job.",
    "POST /v1/nexus/jobs/native": "Submit a native compute job (merge, LoRA, grow, quant-convert).",
    "POST /v1/nexus/jobs/fuse": "Desktop 'Fuse & merge' step as a runtime job.",
    "POST /v1/nexus/jobs/aggregate": "Combine received `.nxu` updates into one signed `.nxu`.",
    "POST /v1/nexus/jobs/grow": "Grow a GGUF model (depth, widen, MoE) as a runtime job.",
    "POST /v1/nexus/jobs/lora-train": "Native LoRA training of a `.nexus` model as a runtime job.",
    "POST /v1/nexus/jobs/quant-convert": "Create a quantisation/conversion job.",
    "POST /v1/nexus/jobs/queue/policy": "Set the queue policy for job admission.",
    "POST /v1/nexus/jobs/scan": "Create a bounded local-store scan job.",
    "POST /v1/nexus/jobs/text-adapter": "Create a text-adapter job.",
    "POST /v1/nexus/jobs/video": "Create a video-generation job.",
    "POST /v1/nexus/jobs/voice-finetune": "Create a voice-finetune job.",

    # ---- runtime: media / safeguards / consent / provenance ----
    "GET /v1/nexus/media/consent": "List consent records (ids only, never secret).",
    "GET /v1/nexus/media/fetch": "Fetch a generated-media artefact by digest.",
    "GET /v1/nexus/media/generation-record": "Read a generation/provenance record.",
    "GET /v1/nexus/media/safeguards": "Read the media safeguard registry and locked core.",
    "POST /v1/nexus/media/consent": "Create a written, per-person, per-purpose consent record.",
    "POST /v1/nexus/media/consent/revoke": "Revoke a consent record.",
    "POST /v1/nexus/media/generation-record": "Attach a generation record to an output.",
    "POST /v1/nexus/media/generation-record/verify": "Verify a record's digest against its output.",
    "POST /v1/nexus/media/job-check": "Run the media job gate (consent/face/voice checks).",
    "POST /v1/nexus/media/safeguards/preset": "Apply a media safeguard preset (core re-enforced).",
    "POST /v1/nexus/media/safeguards/toggle": "Toggle a configurable media rule (never the core).",
    "POST /v1/nexus/media/upload": "Upload a generated-media artefact for recording.",

    # ---- runtime: modality contracts ----
    "GET /v1/nexus/audio/contract": "Speech-to-text / TTS backend contract.",
    "GET /v1/nexus/av/contract": "Audio+video generation backend contract.",
    "GET /v1/nexus/image/contract": "Image-generation backend contract (A1111 sampler set).",
    "GET /v1/nexus/video/contract": "Video-generation backend contract.",
    "GET /v1/nexus/vision/contract": "Vision/zero-shot backend contract.",
    "GET /v1/nexus/realtime/contract": "Realtime voice transport contract.",
    "GET /v1/nexus/speech/contract": "Speech backend contract (whisper/piper dialect).",
    "GET /v1/nexus/speech/protocol": "Speech worker protocol descriptors.",
    "GET /v1/nexus/voice/cascade": "Voice-cascade orchestration plan (transcribe→generate→synthesize).",
    "POST /v1/nexus/audio/generate": "Create an audio-generation request (refuses without backend).",
    "POST /v1/nexus/av/plan": "Plan an audio+video generation run.",
    "POST /v1/nexus/image/generate": "Create an image-generation request (refuses without backend).",
    "POST /v1/nexus/video/generate": "Create a video-generation request (refuses without backend).",
    "POST /v1/nexus/vision/zero-shot": "Run a vision zero-shot classification request.",
    "POST /v1/nexus/realtime/channel": "Open a realtime voice channel (barge-in state machine).",
    "GET /v1/nexus/speech/reports": "List published speech metrics reports (WER/CER/RTF).",
    "POST /v1/nexus/speech/reports": "Publish a speech metrics report (WER/CER/RTF).",
    "POST /v1/nexus/speech/score": "Score a speech output against a reference.",
    "POST /v1/nexus/voice/cascade": "Execute a voice-cascade stage plan.",

    # ---- runtime: documents / memory ----
    "GET /v1/nexus/documents/search": "Full-text search over the ingested document index.",
    "GET /v1/nexus/documents/stats": "Statistics for the ingested document index.",
    "POST /v1/nexus/documents/attach": "Attach embeddings to a document chunk.",
    "POST /v1/nexus/documents/ingest": "Ingest a document into the bounded index.",
    "POST /v1/nexus/documents/remember": "Add a memory record to the document index.",
    "POST /v1/nexus/documents/vector-search": "Cosine top-k vector search over attached embeddings.",
    "GET /v1/nexus/memory/state": "Read the memory arbiter's current state.",
    "POST /v1/nexus/memory/plan": "Plan a memory operation.",
    "POST /v1/nexus/memory/policy": "Set the memory retention/policy.",
    "POST /v1/nexus/memory/release": "Release reserved memory.",
    "POST /v1/nexus/memory/reserve": "Reserve memory for a job.",

    # ---- runtime: state / router / sweeps / tuner ----
    "GET /v1/nexus/state/commits": "List cognitive-git commits on the state tree.",
    "GET /v1/nexus/router/state": "Read the capability router's state.",
    "POST /v1/nexus/state/diff": "Diff the current state tree against a commit.",
    "POST /v1/nexus/state/fork": "Fork the state tree for a branch of work.",
    "POST /v1/nexus/state/merge": "Merge a forked state tree back.",
    "POST /v1/nexus/state/persist": "Persist the current state tree.",
    "POST /v1/nexus/state/revert": "Revert the state tree to a commit.",
    "POST /v1/nexus/router/components": "Register router components.",
    "POST /v1/nexus/router/plan": "Plan a routing decision across components.",
    "POST /v1/nexus/router/policy": "Set the router policy.",
    "POST /v1/nexus/router/surface": "Declare/inspect the router's API surface.",
    "POST /v1/nexus/sweeps/start": "Start a slice sweep run.",
    "POST /v1/nexus/sweeps/step": "Advance a sweep by one step.",
    "GET /v1/nexus/sweeps/certificates": "Read sweep coverage certificates.",
    "POST /v1/nexus/sweep/run": "Run a sweep over data slices (full, cycles, until_answered, incremental).",
    "POST /v1/nexus/tune-for-device": "N9/M9 analytic device-fit preflight (roofline).",
    "POST /v1/nexus/tuner/sla": "Set/check an SLA target for the tuner.",
    "POST /v1/nexus/slices/configure": "Configure M × #B slice allocation.",

    # ---- runtime: production / provenance / eval ----
    "GET /v1/nexus/production/eval-report/:output_digest": "Fetch an eval report by output digest.",
    "GET /v1/nexus/production/modification-record": "Read the EU AI Act modification record.",
    "GET /v1/nexus/production/records": "List production records.",
    "POST /v1/nexus/production/consent-check": "Run a production consent gate check.",
    "POST /v1/nexus/production/consent/quarantine": "Quarantine outputs tied to a revoked consent.",
    "POST /v1/nexus/production/eval-report": "Publish a production eval report.",
    "POST /v1/nexus/production/components": "Register production components.",
    "POST /v1/nexus/production/components/decision": "Record a production-component decision.",
    "POST /v1/nexus/production/datasets/import": "Import a production dataset.",
    "POST /v1/nexus/production/eu-ai-act-export": "Export the EU AI Act modification record.",
    "POST /v1/nexus/production/text": "Generate text with the loaded runtime.",
    "POST /v1/nexus/production/safety-check": "Run the production safety gate on text and return the decision.",
    "POST /v1/nexus/production/verify-output": "Verify a stored output file against its integrity mark.",
    "POST /v1/nexus/production/verify-file": "Verify raw bytes of an exported WAV, PNG or text file.",
    "GET /v1/nexus/production/outputs": "List live and quarantined production output records.",
    "GET /v1/nexus/production/outputs/:id": "Fetch the bytes of one live output, with its mark.",
    "GET /v1/nexus/production/safety-status": "Which production safety classifiers are installed.",
    "GET /v1/nexus/production/signing-key": "Public half of the installation signing key.",
    "POST /v1/nexus/metadata/sanitize": "Sanitize metadata before it enters a record.",

    # ---- runtime: datasets / growth / unlearn ----
    "GET /v1/nexus/datasets/ledger": "Read the dataset ledger (UNX-D17).",
    "POST /v1/nexus/datasets/append": "Append rows to a ledger-bound dataset.",
    "POST /v1/nexus/datasets/import": "Import a dataset into the ledger.",
    "POST /v1/nexus/datasets/ledger-export": "Export selected ledger rows as a dataset.",
    "POST /v1/nexus/datasets/ledger-export/output": "Read an exported dataset's artefact.",
    "POST /v1/nexus/datasets/ledger-export/withdraw": "Withdraw a previously exported dataset.",
    "POST /v1/nexus/datasets/unlearn": "Record/request an unlearn operation on a dataset.",
    "POST /v1/nexus/grow/determined-size": "Determine a growth target size.",
    "POST /v1/nexus/growth/unlearn": "Record a growth-stage unlearn operation.",
    "GET /v1/nexus/growth/limits": "Read the current growth limits.",
    "POST /v1/nexus/grow/scan": "Scan local folders named by the caller to plan a grow (management token).",

    # ---- runtime: composites ----
    "POST /v1/nexus/composites/create": "Create a signed .nxm composite container.",
    "POST /v1/nexus/composites/operate": "Operate a composite (add/remove/replace components).",
    "POST /v1/nexus/composites/verify": "Verify a composite's integrity and digests.",
    "POST /v1/nexus/composites/add-component": "Add a component to a composite.",
    "POST /v1/nexus/composites/remove-component": "Remove a component from a composite.",
    "POST /v1/nexus/composites/relink": "Re-link a composite's components.",
    "POST /v1/nexus/composites/rollback": "Roll a composite back to a prior generation.",
    "POST /v1/nexus/composites/compact": "Compact a composite's store.",
    "POST /v1/nexus/composites/prompt-help/plan": "Plan a prompt-help action for a composite.",

    # ---- runtime: distributed / quorums / governor / graphs / ports ----
    "GET /v1/nexus/distributed/clusters": "List distributed swarm clusters.",
    "GET /v1/nexus/distributed/sweep/peers": "List peers in a distributed sweep.",
    "DELETE /v1/nexus/distributed/sweep/peers/:peer_id": "Remove a peer from a distributed sweep.",
    "POST /v1/nexus/distributed/cluster/configure": "Configure a distributed cluster.",
    "POST /v1/nexus/distributed/grow": "Grow a distributed cluster.",
    "POST /v1/nexus/distributed/nodes/register": "Register a node in the distributed swarm.",
    "POST /v1/nexus/distributed/prompt/execute": "Execute a distributed prompt step.",
    "POST /v1/nexus/distributed/schedule": "Schedule distributed slice work.",
    "POST /v1/nexus/distributed/sweep/plan": "Plan a distributed sweep.",
    "GET /v1/nexus/quorums": "List quorum definitions.",
    "DELETE /v1/nexus/quorums/:quorum_id": "Delete a quorum definition.",
    "POST /v1/nexus/quorums/evaluate": "Evaluate a quorum's vote/attestation.",
    "GET /v1/nexus/governor/config": "Read the governor's configuration.",
    "POST /v1/nexus/governor/evaluate": "Evaluate a governor decision.",
    "POST /v1/nexus/graphs/import": "Import a graph definition.",

    # ---- runtime: peer swarm settings, consent, manager & kill switch (SWM-5/SWM-9) ----
    "GET /v1/nexus/swarm/status": "Read the running swarm manager's live state: networking, peers, swarms, public address, banned peers and bytes downloaded.",
    "GET /v1/nexus/swarm/settings": "Read the effective swarm.json settings and switches.",
    "POST /v1/nexus/swarm/settings": "Update swarm switches; starts or stops the SWM-9 manager (management token required).",
    "POST /v1/nexus/swarm/kill": "Fire the process-wide swarm kill switch; stops the manager and activity and saves enabled:false.",
    "POST /v1/nexus/swarm/fetch": "Look up a swarm at a rendezvous and download a model from up to 8 offering peers into the models folder (SWM-9).",
    # ---- runtime: Neuro-Synaptic gate & expert mass over HTTP (NNS-13) ----
    "GET /v1/nexus/neuro": "Read the gate mode, expert mass, .nxn profile summary and sparse-copy bytes of every loaded model.",
    "POST /v1/nexus/neuro/set": "Change one loaded model's gate mode and expert mass (management token required; NNS-13).",
    "POST /v1/nexus/graphs/run": "Run a graph execution.",
    "POST /v1/nexus/ports/evaluate": "Evaluate a port/backbone experiment.",

    # ---- runtime: capabilities / safeguards / isolation / offline / records / hub / handoff ----
    "GET /v1/nexus/capabilities/checklist": "Read the capability checklist (16,860-entry register).",
    "POST /v1/nexus/capabilities/execute": "Execute a capability-contract dispatch.",
    "GET /v1/nexus/safeguards": "Read the safeguard registry and locked core.",
    "POST /v1/nexus/safeguards/evaluate": "Run a safeguard dry-run evaluation.",
    "POST /v1/nexus/safeguards/profile": "Apply/read a safeguard profile.",
    "POST /v1/nexus/safeguards/toggle": "Toggle a configurable safeguard (never the core).",
    "GET /v1/nexus/isolation": "Read the helper isolation profile.",
    "GET /v1/nexus/offline": "Read the runtime Offline Mode state.",
    "GET /v1/nexus/records/remote": "List provider-declared remote-model records.",
    "POST /v1/nexus/hub/lookup": "Consent-gated, allow-listed Hub model lookup.",
    "GET /v1/nexus/handoff/plan": "Plan a handoff between backends/stages.",
    "GET /v1/nexus/helpers": "List installed helper backends.",
    "GET /v1/nexus/p2p/flows/traces": "Read P2P flow traces.",
    "POST /v1/nexus/p2p/flows/validate": "Validate a P2P flow definition.",

    # ---- runtime: api surface / taxonomy / tools-review / dispatch / auto-configure / speculative / conversions ----
    "GET /v1/nexus/api/surface": "Read the runtime's declared API surface.",
    "GET /v1/nexus/taxonomy": "Read the capability & role taxonomy registry.",
    "GET /v1/nexus/tools/review": "Review tool records (risk, licence, schema).",
    "GET /v1/nexus/tools/review/licence/:tool_id": "Licence detail for a reviewed tool.",
    "POST /v1/nexus/dispatch": "Dispatch a request across the capability router.",
    "POST /v1/nexus/auto-configure": "Auto-configure the runtime from a device profile.",
    "POST /v1/nexus/speculative/preview": "Model-free prompt-lookup drafter preview (AG-01).",
    "POST /v1/nexus/format/verify": "Verify a .nxm/.nexus format's integrity.",
    "GET /v1/nexus/conversions/lineage": "Read conversion lineage entries and fidelity reports.",
    "GET /v1/nexus/runtime/config": "Read the runtime configuration.",
    "POST /v1/nexus/runtime/config/reset": "Reset the runtime configuration to defaults.",
}

def row(method, path):
    desc = DESC.get(f"{method} {path}", "Native runtime endpoint.")
    return f'<tr><td class="path"><span class="method {method.lower()}">{method}</span> {path}</td><td class="desc">{desc}</td></tr>'

def table(rows):
    body = "\n".join(row(m, p) for m, p in rows)
    return ('<table class="route-table"><thead><tr><th style="width:44%">Route</th>'
            '<th>Purpose</th></tr></thead><tbody>\n' + body + "\n</tbody></table>")

# ---- grouping (every route placed exactly once) ----
def in_groups(r, prefixes):
    return any(r[1].startswith(p) for p in prefixes)

proxy_compatible = [r for r in proxy if r[1] in ("/api/ps","/api/tags","/api/version","/api/embed","/health","/v1/models","/v1/chat/completions") or r[1].startswith("/api/")]
proxy_middleware = [r for r in proxy if r not in proxy_compatible]

rt = runtime
g_compat = [r for r in rt if r[1] in ("/api/tags","/api/version","/health","/v1/models","/api/ps","/api/embed","/api/chat","/api/generate","/api/pull","/api/show","/v1/chat/completions","/v1/completions","/v1/embeddings","/v1/messages","/v1/responses","/v1/rerank","/sdapi/v1/txt2img","/v1/audio/speech","/v1/audio/transcriptions","/v1/audio/translations")]
g_models = [r for r in rt if in_groups(r, ("/nexus/models","/nexus/hardware","/nexus/generation","/nexus/p2p/profile","/v1/nexus/backends","/v1/nexus/dialects","/v1/nexus/direct-load","/v1/nexus/retrieval")) or r[1] in ("/v1/nexus/adapters/validate","/v1/nexus/adapters/bind","/v1/nexus/adapters/bindings/remove","/v1/nexus/adapters/merge","/v1/nexus/adapters","/v1/nexus/converter/sandboxed","/v1/nexus/cogentic")]
g_jobs = [r for r in rt if r[1].startswith("/v1/nexus/jobs")]
g_media = [r for r in rt if r[1].startswith("/v1/nexus/media")]
g_modality = [r for r in rt if in_groups(r, ("/v1/nexus/audio","/v1/nexus/av","/v1/nexus/image","/v1/nexus/video","/v1/nexus/vision","/v1/nexus/realtime","/v1/nexus/speech","/v1/nexus/voice")) or r[1] == "/v1/images/generations"]
g_lifecycle = [r for r in rt if in_groups(r, ("/v1/nexus/supervisor","/v1/nexus/updates","/v1/nexus/shutdown")) or r[1].startswith("/v1/nexus/sessions")]
g_training = [r for r in rt if in_groups(r, ("/v1/nexus/training",))]
g_docsmem = [r for r in rt if in_groups(r, ("/v1/nexus/documents","/v1/nexus/memory"))]
g_state = [r for r in rt if in_groups(r, ("/v1/nexus/state","/v1/nexus/router","/v1/nexus/sweeps","/v1/nexus/sweep","/v1/nexus/slices","/v1/nexus/tune-for-device","/v1/nexus/tuner"))]
g_prod = [r for r in rt if in_groups(r, ("/v1/nexus/production","/v1/nexus/metadata"))]
g_datasets = [r for r in rt if in_groups(r, ("/v1/nexus/datasets","/v1/nexus/grow","/v1/nexus/growth"))]
g_composites = [r for r in rt if r[1].startswith("/v1/nexus/composites")]
g_dist = [r for r in rt if in_groups(r, ("/v1/nexus/distributed","/v1/nexus/quorums","/v1/nexus/governor","/v1/nexus/graphs","/v1/nexus/ports"))]
g_swarm = [r for r in rt if in_groups(r, ("/v1/nexus/swarm",))]
g_neuro = [r for r in rt if in_groups(r, ("/v1/nexus/neuro",))]
g_cap = [r for r in rt if in_groups(r, ("/v1/nexus/capabilities","/v1/nexus/safeguards","/v1/nexus/isolation","/v1/nexus/offline","/v1/nexus/records","/v1/nexus/hub","/v1/nexus/handoff","/v1/nexus/helpers","/v1/nexus/p2p"))]
g_misc = [r for r in rt if in_groups(r, ("/v1/nexus/api","/v1/nexus/taxonomy","/v1/nexus/tools","/v1/nexus/conversions","/v1/nexus/runtime","/v1/nexus/dispatch","/v1/nexus/auto-configure","/v1/nexus/speculative","/v1/nexus/format"))]

runtime_groups = [
    ("OpenAI / Ollama & generation compatibility", g_compat),
    ("Models, backends, adapters & conversion", g_models),
    ("Jobs", g_jobs),
    ("Media, safeguards, consent & provenance", g_media),
    ("Modality contracts (speech · image · video · vision · audio · av · realtime)", g_modality),
    ("Supervisor, updates, shutdown & session injection", g_lifecycle),
    ("Passive training & growth", g_training),
    ("Documents & memory", g_docsmem),
    ("State, router, sweeps, slices & tuner", g_state),
    ("Production, provenance & evaluation", g_prod),
    ("Datasets, growth & unlearn", g_datasets),
    ("Composites", g_composites),
    ("Distributed swarm, quorums, governor & graphs", g_dist),
    ("Peer swarm settings, manager, consent & kill switch (SWM-5/SWM-9)", g_swarm),
    ("Neuro-Synaptic gate & expert mass (NNS-13)", g_neuro),
    ("Capabilities, safeguards, isolation, hub & records", g_cap),
    ("API surface, taxonomy, tools, dispatch & lineage", g_misc),
]

placed = [r for _, g in runtime_groups for r in g]
missing = [r for r in rt if r not in placed]
extra = [r for r in placed if r not in rt]
assert not missing, f"unplaced: {missing}"
assert not extra, f"duplicated: {extra}"
assert len(placed) == len(rt)

def render_groups(groups):
    out = []
    for title, rows in groups:
        out.append(f'<div class="group-title"><h3>{title}</h3><span class="count">{len(rows)}</span></div>')
        out.append(table(rows))
    return "\n".join(out)

nav = """<header class="nav" id="top">
  <div class="wrap nav-inner">
    <a class="brand" href="index.html" aria-label="NEXUS Engine home">
      <span class="logo" aria-hidden="true"><svg viewBox="0 0 32 32" width="26" height="26" role="presentation"><path d="M6 25V7l20 18V7" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
      <span class="brand-text">NEXUS <span class="dim">Engine</span></span>
    </a>
    <button class="nav-toggle" id="navToggle" aria-expanded="false" aria-controls="navLinks"><span class="sr">Menu</span><svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg></button>
    <nav class="links" id="navLinks" aria-label="Primary">
      <a href="index.html">Home</a>
      <a href="whitepaper.html">Whitepaper</a>
      <a href="architecture.html">Architecture</a>
      <a href="api.html">API</a>
      <a href="wiki.html">Wiki</a>
      <a href="tutorials.html">Tutorials</a>
      <a href="examples.html">Examples</a>
      <a href="screenshots.html">Screenshots</a>
      <a href="status.html">Status</a>
      <a class="btn ghost small" href="https://github.com/Shatoshinakamoto/nexus-engine" rel="noopener">GitHub</a>
    </nav>
  </div>
</header>"""

footer = """<footer class="footer">
  <div class="wrap footer-inner">
    <div class="footer-brand"><span class="brand-text">NEXUS <span class="dim">Engine</span></span><p>Local-first AI infrastructure &amp; model research.</p></div>
    <div class="footer-links">
      <a href="https://github.com/Shatoshinakamoto/nexus-engine" rel="noopener">GitHub</a>
      <a href="https://github.com/Shatoshinakamoto/nexus-engine/blob/main/README.md" rel="noopener">README</a>
      <a href="https://github.com/Shatoshinakamoto/nexus-engine/tree/main/docs" rel="noopener">Docs</a>
      <a href="https://github.com/Shatoshinakamoto/nexus-engine/blob/main/LICENSE-MIT" rel="noopener">License</a>
    </div>
    <p class="copyright">© 2026 NEXUS Engine Contributors · MIT OR Apache-2.0</p>
  </div>
</footer>"""

html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Developer API reference — NEXUS Engine</title>
  <meta name="description" content="Complete NEXUS Engine developer API reference: every proxy and native-runtime HTTP route, the developer CLI, the MCP gateway and the desktop bridge." />
  <meta name="theme-color" content="#0b1020" />
  <link rel="icon" href="favicon.svg" type="image/svg+xml" />
  <link rel="stylesheet" href="styles.css" />
</head>
<body>
  <a class="skip" href="#main">Skip to content</a>
  {nav}
  <main id="main">
    <section class="page-hero">
      <div class="wrap">
        <nav class="crumbs" aria-label="Breadcrumb"><a href="index.html">Home</a><span class="sep">/</span><span>Developer API</span></nav>
        <h1>Developer API reference</h1>
        <p class="lede">Every HTTP route the project exposes, the developer CLI, the MCP gateway surface
        and the desktop bridge — catalogued from the live source. The proxy speaks Ollama/OpenAI-shaped
        requests plus NEXUS middleware routes; the native runtime adds model, job, media, production and
        research endpoints.</p>
        <div class="tagline-row">
          <span class="tag">{len(proxy)} proxy routes</span>
          <span class="tag subtle">{len(runtime)} runtime routes</span>
          <span class="tag subtle">13 CLI commands</span>
          <span class="tag subtle">MCP gateway + desktop bridge</span>
        </div>
      </div>
    </section>

    <section class="section">
      <div class="wrap docs-layout">
        <aside class="docs-toc" aria-label="API contents">
          <h4>Contents</h4>
          <ul>
            <li><a href="#overview">Overview</a></li>
            <li><a href="#playground">Interactive playground</a></li>
            <li><a href="#proxy">Proxy routes</a></li>
            <li><a href="#runtime">Runtime routes</a></li>
            <li><a href="#cli">Developer CLI</a></li>
            <li><a href="#mcp">MCP gateway</a></li>
            <li><a href="#desktop">Desktop bridge</a></li>
            <li><a href="#conventions">Conventions</a></li>
          </ul>
        </aside>

        <div class="prose">
          <h2 id="overview">Overview</h2>
          <p>NEXUS Engine exposes two HTTP surfaces on the loopback interface. The <strong>proxy</strong>
          (<code>nexus-proxy</code>, <code>127.0.0.1:11435</code>) is the agent-facing middleware: it forwards
          Ollama/OpenAI-shaped requests to a real or mock upstream while adding context packing, tool routing,
          the Data Airlock, caching, failure memory and the task-state graph. The <strong>native runtime</strong>
          (<code>nexus-runtime</code>, <code>127.0.0.1:11436</code>) is the model-facing surface: model inspection,
          conversion, job records, media contracts, production provenance and the research endpoints.</p>
          <p>Both surfaces are <strong>loopback-only</strong> by default and carry strict security headers.
          Routes that depend on an external service (a real Ollama daemon, an isolated helper backend, a model
          download) declare that dependency honestly and refuse the request with a named reason rather than
          pretending to serve it.</p>

          <h2 id="playground">Interactive playground</h2>
          <p>Try any route below. The playground builds the request exactly as a real client would and replays a
          realistic response shape for that route — so you can see the request/response contract without a running
          engine. Pick a method and route, edit the JSON body, then send. Responses are simulated; a live engine
          returns real data.</p>
          <div class="playground" data-playground>
            <div class="pg-head">
              <div><h3>Build &amp; send a request</h3><p>Simulated responses — see the exact contract.</p></div>
            </div>
            <div class="pg-body">
              <div class="pg-col">
                <div class="pg-field">
                  <label for="pg-method">Method</label>
                  <select data-pg-method>
                    <option>GET</option><option>POST</option><option>PUT</option><option>DELETE</option>
                  </select>
                </div>
                <div class="pg-field">
                  <label for="pg-route">Route</label>
                  <select data-pg-route>
                    <option>/health</option>
                    <option>/v1/models</option>
                    <option>/nexus/state/summary</option>
                    <option>/nexus/tools</option>
                    <option>/nexus/config</option>
                    <option>/api/chat</option>
                    <option>/nexus/models/fit</option>
                    <option>/nexus/models/inspect</option>
                    <option>/v1/nexus/jobs</option>
                    <option>/v1/nexus/supervisor</option>
                    <option>/v1/nexus/direct-load</option>
                    <option>/v1/nexus/direct-load/models</option>
                    <option>/v1/nexus/retrieval/settings</option>
                    <option>/v1/nexus/training/passive</option>
                    <option>/v1/nexus/training/runs</option>
                    <option>/v1/nexus/sweep/run</option>
                    <option>/v1/nexus/updates/verify</option>
                    <option>/v1/nexus/production/records</option>
                    <option>/v1/nexus/adapters</option>
                    <option>/v1/images/generations</option>
                  </select>
                </div>
                <div class="pg-field">
                  <label for="pg-body">Request body (JSON)</label>
                  <textarea data-pg-body rows="5">{{&nbsp;&nbsp;}}</textarea>
                </div>
                <button class="btn primary" data-pg-run>Send request</button>
              </div>
              <div class="pg-col">
                <div class="pg-field">
                  <label>Request</label>
                  <div class="pg-req" data-pg-req>—</div>
                </div>
                <div class="pg-field">
                  <label>Response</label>
                  <div class="pg-out" data-pg-out>Send a request to see the response.</div>
                </div>
              </div>
            </div>
          </div>
          <p class="section-note">The playground replays the documented response shapes. For the real, live
          behaviour of each route — including honest refusals for backend-dependent contracts — run the engine
          and call it as shown in the <a class="link" href="tutorials.html">tutorials</a>.</p>

          <h2 id="proxy">Proxy routes — <code>nexus-proxy</code> :11435</h2>
          <p class="group-note">Ollama/OpenAI-compatible routes are forwarded to the upstream (real or mock).
          The <code>/nexus/*</code> routes are the NEXUS middleware surface.</p>
          {render_groups([("Ollama / OpenAI compatibility & health", proxy_compatible), ("NEXUS middleware", proxy_middleware)])}

          <h2 id="runtime">Runtime routes — <code>nexus-runtime</code> :11436</h2>
          <p class="group-note">The native runtime surface. Routes marked <em>contract</em> declare a backend
          protocol and refuse the actual work until an isolated worker is installed and running.</p>
          {render_groups(runtime_groups)}

          <h2 id="cli">Developer CLI — <code>nexus-cli</code></h2>
          <p>The TypeScript CLI inspects the persistent SQLite state, manages MCP tool cards, queries the
          Data Airlock, inspects the task graph and runs benchmarks. It talks to the same loopback surfaces.</p>
          <table class="route-table">
            <thead><tr><th style="width:28%">Command</th><th>Purpose</th></tr></thead>
            <tbody>
              <tr><td class="path"><code>nexus-cli status</code></td><td class="desc">Inspect persistent SQLite database counts and proxy health.</td></tr>
              <tr><td class="path"><code>nexus-cli tools register</code></td><td class="desc">Register MCP tool definitions from a JSON file into <code>tool_cards</code>.</td></tr>
              <tr><td class="path"><code>nexus-cli tools route</code></td><td class="desc">Route tools via hybrid FTS5 BM25 + vector cosine similarity search.</td></tr>
              <tr><td class="path"><code>nexus-cli tools catalog</code></td><td class="desc">Browse popular npx/uvx/npm/python/docker/binary MCP toolkits in the public registry.</td></tr>
              <tr><td class="path"><code>nexus-cli tools add</code></td><td class="desc">Add a popular preset or custom multi-runtime MCP toolkit.</td></tr>
              <tr><td class="path"><code>nexus-cli registry generate</code></td><td class="desc">Validate schemas and regenerate the GitHub MCP/Quorum registry files.</td></tr>
              <tr><td class="path"><code>nexus-cli graph inspect</code></td><td class="desc">Inspect task nodes, subgoals, facts and directed edges.</td></tr>
              <tr><td class="path"><code>nexus-cli airlock query</code></td><td class="desc">Execute structural slice queries (<code>lines:A-B</code>, <code>jsonpath:$.path</code>, <code>section:hdr</code>, <code>regex:pat</code>).</td></tr>
              <tr><td class="path"><code>nexus-cli benchmark</code></td><td class="desc">Measure local HTTP inference endpoints, or explicitly run a synthetic demo.</td></tr>
            </tbody>
          </table>

          <h2 id="mcp">MCP gateway</h2>
          <p>The TypeScript <code>mcp-gateway</code> (<code>packages/mcp-gateway</code>) connects to stdio and
          SSE MCP servers, validates their schemas with <code>zod</code>, enforces operator permissions,
          rate-limits and secret redaction, and compiles each tool into a compact <code>ToolCard</code> record
          in the SQLite store. A loopback HTTP bridge exposes the pool to the proxy, guarded by a static
          server/tool allow-list and bearer auth. Tool names are qualified <code>server:tool</code> and checked
          against both the bare name and the qualified form (CWE-863). The gateway passes
          <code>96/96</code> Gateway (15 Tier-5) suites.</p>

          <h2 id="desktop">Desktop bridge</h2>
          <p>NEXUS Desktop (<code>claude-rust/</code> + <code>claude-ui/</code>) does not call the HTTP
          surfaces directly from the web view. Instead the Tauri shell exposes a single <code>bridge_call</code>
          command that forwards a validated <code>(method, path, body)</code> to the loopback services. The
          core registers <strong>45 runtime actions</strong>, of which <strong>15 are confirmed sensitive</strong>
          and require a native allow-once confirmation dialog whose digest is taken over the exact HTTP call
          that will be sent (so a granted decision cannot be reused for a different request). The approvals
          inbox, the offline mode and the management-token guard all build on this bridge.</p>

          <h2 id="conventions">Conventions</h2>
          <ul>
            <li><strong>Loopback by default.</strong> Both surfaces bind <code>127.0.0.1</code>; the desktop adds a loopback raw-authority SSRF check (CWE-918).</li>
            <li><strong>Named refusals.</strong> A request that cannot be served (missing backend, consent not held, oversized target) returns a structured refusal naming the reason, never a silent failure.</li>
            <li><strong>Honest contract routes.</strong> Backend-dependent routes declare the contract and refuse the render until the isolated worker runs.</li>
            <li><strong>Bounded inputs.</strong> Every parse path is bounded (sizes, counts, field lengths); nine libFuzzer targets replay an 87-seed hostile corpus in CI.</li>
            <li><strong>Provenance.</strong> Composites, conversions and generated media carry digest-verified records; provenance survives copying.</li>
          </ul>
        </div>
      </div>
    </section>

    <section class="section alt">
      <div class="wrap">
        <nav class="page-nav">
          <a href="architecture.html"><span>← Previous</span><strong>Architecture</strong></a>
          <a class="next" href="wiki.html"><span>Next →</span><strong>Wiki</strong></a>
        </nav>
      </div>
    </section>
  </main>
  {footer}
  <script src="main.js" defer></script>
</body>
</html>
"""

out = Path(__file__).resolve().parent / "api.html"
out.write_text(html)
print(f"wrote {out.name} ({len(html)} bytes); proxy={len(proxy)} runtime={len(runtime)} total={len(proxy)+len(runtime)}")
