/**
 * File: claude-ui/src/components/HardwareKvDualLaneCard.tsx
 * Purpose: Picker-first (`CCR-2`, `CCR-3`) Wave N10 Advisor & Dual-Lane Studio Card:
 *   - `FastSingleChat` + `SharedPrefixMultiAgentSwarm` (`4..=64` lightweight `3B-8B` agents)
 *   - Honest analytical crossover table across `1 / 8 / 16 / 64` agents
 *   - `<8 GB`, `8 GB`, `16 GB`, `24 GB`, `48+ GB` x 7 workloads advisor with `FLM-05` `1 GiB` floor
 *     and 4-bucket KV accounting
 *   - Opt-in `LastKV` (`default_enabled: false`) showing `(1.81, 2.50)` prefill penalty range
 *   - Opt-in `Llama-Blood` (`default_enabled: false`, `>= 0.0.30` gate rejecting `<= 0.0.28`)
 *   - Safety guards: Gemma 4 `Q8_0` drift, non-QAT `Q4_0` `0/10` needles, Agnes 3.1 Flash plugin
 *     warning (`CWE-94`), and `KVBits` hard quarantine (`MIT + No-Claude`)
 * Security: renders React text nodes only (`CWE-79`); ZERO background polling (`CCR-1`, `CCR-5`).
 */
import { useMemo, useState } from "react";
import { Badge, Callout, Card, Field, Select, TableWrap } from "./ui";
import {
  BLOOD_VERSION_MIN,
  HARDWARE_TIER_RAM_MIB,
  estimateStandardLaneCrossover,
  recommendHardwareModelKv,
  totalFourBucketBytes,
  validateLlamaBloodCompanion,
  type AdvisorWorkload,
  type HardwareTier,
  type LaneMode,
} from "../shared/hardwareKvDualLane";

const TIER_OPTIONS: { value: HardwareTier; label: string }[] = [
  { value: "under_8gb", label: "<8 GB (Compact)" },
  { value: "gb8", label: "8 GB (Entry)" },
  { value: "gb16", label: "16 GB (Mainstream)" },
  { value: "gb24", label: "24 GB (Enthusiast)" },
  { value: "gb48_plus", label: "48+ GB (Workstation)" },
];

const WORKLOAD_OPTIONS: { value: AdvisorWorkload; label: string }[] = [
  { value: "fast_chat", label: "Fast single chat" },
  { value: "multi_agent_swarm", label: "Multi-agent swarm (4-64)" },
  { value: "long_ctx_rag_100k_1m", label: "Long-context RAG (100k-1M)" },
  { value: "coding", label: "Coding & refactoring" },
  { value: "factual_qa", label: "Factual QA / citations" },
  { value: "web_video_research", label: "Web / video / transcript research" },
  { value: "creative_draft", label: "Creative draft" },
];

const QUANT_OPTIONS = [
  { value: "", label: "Advisor default" },
  { value: "Q4_K_M", label: "Q4_K_M (balanced)" },
  { value: "Q4_0_QAT", label: "Q4_0_QAT (QAT-trained)" },
  { value: "Q4_0", label: "Q4_0 (non-QAT; guarded)" },
  { value: "Q8_0", label: "Q8_0 (high precision)" },
];

const MODEL_OPTIONS = [
  { value: "", label: "Any compatible GGUF / tensors" },
  { value: "gemma-4-27b", label: "Gemma 4 (checks Q8_0 drift)" },
  { value: "agnes-3.1-flash", label: "Agnes 3.1 Flash (GGUF preferred)" },
  { value: "kvbits-2", label: "KVBits (quarantined test)" },
];

const LANE_OPTIONS: { value: LaneMode; label: string }[] = [
  { value: "fast_single_chat", label: "FastSingleChat (1 stream)" },
  { value: "shared_prefix_multi_agent_swarm", label: "SharedPrefixMultiAgentSwarm (4-64 x 3B-8B)" },
];

const BLOOD_VERSION_OPTIONS = [
  { value: BLOOD_VERSION_MIN, label: `v${BLOOD_VERSION_MIN} (minimum safe)` },
  { value: "0.0.28", label: "v0.0.28 (blocked: 15 GHSAs)" },
];

const gib = (bytes: number) => `${(bytes / 1073741824).toFixed(2)} GiB`;

export function HardwareKvDualLaneCard() {
  const [tier, setTier] = useState<HardwareTier>("gb16");
  const [workload, setWorkload] = useState<AdvisorWorkload>("long_ctx_rag_100k_1m");
  const [lane, setLane] = useState<LaneMode>("fast_single_chat");
  const [quant, setQuant] = useState("");
  const [modelId, setModelId] = useState("");
  const [lastKvOptIn, setLastKvOptIn] = useState(false);
  const [bloodOptIn, setBloodOptIn] = useState(false);
  const [bloodVersion, setBloodVersion] = useState(BLOOD_VERSION_MIN);

  const advisor = useMemo(
    () =>
      recommendHardwareModelKv({
        tier,
        workload,
        availableOsRamMib: HARDWARE_TIER_RAM_MIB[tier],
        requestedQuant: quant || undefined,
        requestedModelId: modelId || undefined,
        enableLastKv: lastKvOptIn,
      }),
    [tier, workload, quant, modelId, lastKvOptIn],
  );

  const crossover = useMemo(() => estimateStandardLaneCrossover(4096, 256), []);

  const bloodCheck = useMemo(
    () =>
      validateLlamaBloodCompanion({
        defaultEnabled: false,
        bloodVersion,
        bloodVersionMin: BLOOD_VERSION_MIN,
        requiresLoopbackAuth: true,
        requiresDotnetSealCheck: true,
      }),
    [bloodVersion],
  );

  return (
    <Card
      title="Dual-Lane Swarm, Hardware/Model/KV Advisor & LastKV (Wave N10)"
      subtitle="Picker-first FastSingleChat + SharedPrefixMultiAgentSwarm (4-64 x 3B-8B), 4-bucket KV accounting, FLM-05 1 GiB floor, Blood >= 0.0.30 gate, and LastKV (1.81-2.50x) opt-in"
    >
      <div className="stack" style={{ gap: 12 }}>
        <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Field label="Execution Lane">
            <Select value={lane} onChange={(e) => setLane(e.target.value as LaneMode)} options={LANE_OPTIONS} />
          </Field>
          <Field label="Hardware Tier">
            <Select value={tier} onChange={(e) => setTier(e.target.value as HardwareTier)} options={TIER_OPTIONS} />
          </Field>
          <Field label="Workload">
            <Select value={workload} onChange={(e) => setWorkload(e.target.value as AdvisorWorkload)} options={WORKLOAD_OPTIONS} />
          </Field>
          <Field label="Quantization">
            <Select value={quant} onChange={(e) => setQuant(e.target.value)} options={QUANT_OPTIONS} />
          </Field>
          <Field label="Model Safety Probe">
            <Select value={modelId} onChange={(e) => setModelId(e.target.value)} options={MODEL_OPTIONS} />
          </Field>
          <Field label="Llama-Blood Version (opt-in)">
            <Select value={bloodVersion} onChange={(e) => setBloodVersion(e.target.value)} options={BLOOD_VERSION_OPTIONS} />
          </Field>
        </div>

        <div className="row" style={{ gap: 16, flexWrap: "wrap" }}>
          <label style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <input type="checkbox" checked={lastKvOptIn} onChange={(e) => setLastKvOptIn(e.target.checked)} />
            <span>Enable LastKV opt-in (default OFF · 1.81–2.50x prefill penalty)</span>
          </label>
          <label style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <input type="checkbox" checked={bloodOptIn} onChange={(e) => setBloodOptIn(e.target.checked)} />
            <span>Stage Llama-Blood companion (default OFF · loopback auth + .NET seal)</span>
          </label>
        </div>

        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Badge tone={bloodCheck.ok ? "ok" : "danger"}>
            {bloodCheck.ok ? `Blood >= ${BLOOD_VERSION_MIN} OK (${bloodOptIn ? "staged" : "off"})` : bloodCheck.error}
          </Badge>
          <Badge tone="neutral">KVBits: hard quarantined (MIT + No-Claude)</Badge>
          <Badge tone="info">{`Selected lane: ${lane}`}</Badge>
        </div>

        {!advisor.ok ? (
          <Callout tone="danger" title="Advisor rejected unsafe configuration">
            {advisor.error}
          </Callout>
        ) : (
          <>
            <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
              <Badge tone="ok">{`Model: ${advisor.recommendation.recommendedModelClass}`}</Badge>
              <Badge tone="info">{`Quant: ${advisor.recommendation.recommendedQuant}`}</Badge>
              <Badge tone={advisor.recommendation.flm05Ok ? "ok" : "danger"}>
                {`FLM-05 1 GiB floor: ${advisor.recommendation.flm05Ok ? "OK" : "BREACH"}`}
              </Badge>
              <Badge tone="neutral">{`Weights: ${gib(advisor.recommendation.kvBuckets.weightsBytes)}`}</Badge>
              <Badge tone="neutral">{`SSM: ${gib(advisor.recommendation.kvBuckets.ssmStateBytes)}`}</Badge>
              <Badge tone="neutral">{`Hot KV: ${gib(advisor.recommendation.kvBuckets.hotKvBytes)}`}</Badge>
              <Badge tone="neutral">{`Cold SSD: ${gib(advisor.recommendation.kvBuckets.coldSsdBytes)}`}</Badge>
              <Badge tone="info">{`4-bucket total: ${gib(totalFourBucketBytes(advisor.recommendation.kvBuckets))}`}</Badge>
            </div>

            {advisor.recommendation.lastKv ? (
              <Callout tone="warn" title="LastKV opt-in trade-off (estimated)">
                {`Prefill penalty range: ${advisor.recommendation.lastKv.prefillPenaltyMinX.toFixed(2)}x–${advisor.recommendation.lastKv.prefillPenaltyMaxX.toFixed(2)}x · Hot KV after spill: ${gib(advisor.recommendation.lastKv.projectedKv.hotKvBytes)} (est. -${advisor.recommendation.lastKv.estimatedHotKvSavingsPct}%) · ${advisor.recommendation.lastKv.suiteDKlVisionDriftNote}`}
              </Callout>
            ) : null}

            {advisor.recommendation.warnings.map((w, i) => (
              <Callout key={`adv-warn-${i}`} tone="warn">
                {w}
              </Callout>
            ))}
          </>
        )}

        <TableWrap>
          <table className="table">
            <thead>
              <tr>
                <th>Agents</th>
                <th>FastSingleChat reads</th>
                <th>SharedPrefixSwarm reads</th>
                <th>Est. ratio (unmeasured)</th>
                <th>Suggested lane</th>
              </tr>
            </thead>
            <tbody>
              {crossover.map((row) => (
                <tr key={row.agentCount}>
                  <td>{row.agentCount}</td>
                  <td>{row.fastLaneTokensRead.toLocaleString()}</td>
                  <td>{row.swarmLaneTokensRead.toLocaleString()}</td>
                  <td>{`${row.estimatedReadReductionRatio.toFixed(2)}x`}</td>
                  <td>
                    <Badge tone={row.recommendedMode === "shared_prefix_multi_agent_swarm" ? "ok" : "neutral"}>
                      {row.recommendedMode}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      </div>
    </Card>
  );
}
