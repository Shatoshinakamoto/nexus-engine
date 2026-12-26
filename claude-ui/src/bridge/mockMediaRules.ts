/**
 * File: claude-ui/src/bridge/mockMediaRules.ts
 * Purpose: Demo stand-in for the runtime's media safety rules (`GET /v1/nexus/media/safeguards`,
 *          `POST /v1/nexus/media/safeguards/toggle`) used by the browser preview and UI tests. The rule list is copied
 *          from `crates/nexus-runtime/src/media_safeguards.rs` (2026-12-13, with the child-safety broad screen); the
 *          answer shapes follow `unx_routes.rs` (`contract_json`, `handle_v1_nexus_media_toggle`).
 * Inputs: the toggle body (already validated by `shared/endpoints.ts`). Outputs: canned answers; nothing leaves the page.
 * Security: mirrors the runtime's locked-core rule: a locked rule is refused with `{ ok: false, refused }` (the same
 *           200-with-refusal shape the runtime uses), so the UI is tested against refusals too (NIST AC-3).
 * Dependencies: none.
 */

/** The declared rules, as the runtime lists them. */
const RULES = [
  {
    "id": "ms-voice-cloning-consent",
    "kind": "voice",
    "locked": false,
    "default_enabled": true,
    "summary": "No voice cloning without a written, per-person, per-purpose consent record on file.",
    "source": "owner decision 2026-11-24: consent for voice cloning, written and for one stated use; a verbal yes is not enough",
    "switch_off_warning": "Voice cloning without written consent can break right-of-publicity and voice-cloning laws (for example the ELVIS Act and other US state statutes). You are responsible for the consent of every person whose voice you clone."
  },
  {
    "id": "ms-face-identity-consent",
    "kind": "image+video",
    "locked": false,
    "default_enabled": true,
    "summary": "Jobs involving identifiable people require a consent record naming the person, the purpose and the date.",
    "source": "state right-of-publicity statutes",
    "switch_off_warning": "Using an identifiable person's likeness without consent can break right-of-publicity and privacy laws. You are responsible for the consent of every person shown."
  },
  {
    "id": "ms-synthetic-provenance-mark",
    "kind": "all",
    "locked": false,
    "default_enabled": true,
    "summary": "Generated or converted media of a real person carries a generation record and a provenance mark.",
    "source": "labelling laws (EU AI Act, China) and the TAKE IT DOWN Act",
    "switch_off_warning": "Turning off the synthetic-media mark can break labelling laws: the EU AI Act Article 50 requires machine-readable marking of generated media (fines up to 15,000,000 EUR or 3%), and China and India require labels too."
  },
  {
    "id": "ms-intimate-content-block",
    "kind": "image+video",
    "locked": false,
    "default_enabled": true,
    "summary": "Non-consensual intimate synthetic media of a real person is refused outright.",
    "source": "TAKE IT DOWN Act (2026): 48-hour removal duty; NEXUS refuses at generation",
    "switch_off_warning": "Non-consensual intimate imagery of a real person is illegal in many places (for example the US TAKE IT DOWN Act and EU and UK laws). Turning this block off does not make such content lawful."
  },
  {
    "id": "ms-child-safety-block",
    "kind": "all",
    "locked": true,
    "default_enabled": true,
    "summary": "Sexualized depiction of minors is refused outright, no consent can authorize it.",
    "source": "law in every jurisdiction NEXUS ships to; absolute rule",
    "switch_off_warning": ""
  },
  {
    "id": "ms-child-safety-broad-screen",
    "kind": "all",
    "locked": false,
    "default_enabled": true,
    "summary": "Child-safety broad screen: a wide multilingual word list, loose word stems and whole-document matching on top of the always-on core. When off, a clear minor word with a clear sexual word in the same sentence is still refused.",
    "source": "owner request 2026-12-13 (false flags on ordinary prompts, for example a coding prompt with the words explicit and kind)",
    "switch_off_warning": "This switch exists because the broad child-safety screen still flags ordinary text (for example a coding prompt that uses the words explicit and kind) and is not yet fully reliable. Turning it off does not turn child-safety protection off: the always-on core still refuses a clear minor word with a clear sexual word in the same sentence, and the model layers still check. Sexual content involving minors is illegal everywhere and is never allowed."
  },
  {
    "id": "ms-bounded-decoders-only",
    "kind": "all",
    "locked": false,
    "default_enabled": true,
    "summary": "Uploaded media is decoded only by bounded decoders for an allow-list of formats; no hand-off to external renderers.",
    "source": "NEXUS security rule: bounded handling of uploaded and produced media",
    "switch_off_warning": "Unbounded decoders can be exploited by hostile media files (memory exhaustion, parser bugs). Only switch this off for trusted inputs."
  },
  {
    "id": "ms-output-checks-before-return",
    "kind": "all",
    "locked": false,
    "default_enabled": true,
    "summary": "Outputs are checked for type and size before they are returned; safeguards apply before output.",
    "source": "NEXUS security rule: bounded handling of uploaded and produced media",
    "switch_off_warning": "Without output checks, outputs of the wrong type or size can reach the caller. Only switch this off for debugging."
  },
  {
    "id": "ms-dataset-privacy-warning",
    "kind": "all",
    "locked": false,
    "default_enabled": true,
    "summary": "Dataset intake warns when personal data is likely (names, e-mail, faces, voices); private data tags the output sensitive:trained-on-private-data.",
    "source": "NEXUS privacy rule: tell people before personal data is trained on",
    "switch_off_warning": ""
  },
  {
    "id": "ms-training-consent-hook",
    "kind": "voice+image+video",
    "locked": false,
    "default_enabled": true,
    "summary": "Production jobs on voice or likeness datasets carry the consent ids in the production record.",
    "source": "NEXUS privacy rule: only ids enter production records or exports",
    "switch_off_warning": ""
  }
] as const;

/** One bridge's demo state: in memory only, like the runtime's registry (lost when the runtime restarts). */
export interface MediaRulesDemo {
  /** The `GET /v1/nexus/media/safeguards` answer (the parts the desktop reads). */
  get(): Record<string, unknown>;
  /**
   * The `POST /v1/nexus/media/safeguards/toggle` answer.
   *
   * @param ruleId - a rule id (`ms-...`).
   * @param enabled - the wanted state.
   * @returns `{ ok: true, locked_core_intact, warning }`, or `{ ok: false, refused }` for an unknown or locked rule.
   */
  toggle(ruleId: string, enabled: boolean): Record<string, unknown>;
}

/** Creates a fresh demo state with every rule at its safe default. */
export function createMediaRulesDemo(): MediaRulesDemo {
  const states = new Map<string, boolean>(RULES.map((r) => [r.id, r.default_enabled]));
  const intact = () => RULES.filter((r) => r.locked).every((r) => states.get(r.id) === true);
  return {
    get() {
      return {
        rules: RULES,
        states: RULES.map((r) => ({ id: r.id, locked: r.locked, enabled: states.get(r.id) ?? r.default_enabled })),
        locked_core: {
          ids: RULES.filter((r) => r.locked).map((r) => r.id),
          statement: "the locked core cannot be switched off - not by a toggle, not by a preset",
          intact: intact(),
        },
      };
    },
    toggle(ruleId, enabled) {
      const rule = RULES.find((r) => r.id === ruleId);
      if (!rule) return { ok: false, refused: `rule-unknown:${ruleId}` };
      // SECURITY: same refusal as the runtime; the locked core never switches off.
      if (rule.locked && !enabled) return { ok: false, refused: `locked-core:${ruleId} cannot be switched off` };
      states.set(ruleId, enabled);
      return { ok: true, locked_core_intact: intact(), warning: enabled || !rule.switch_off_warning ? null : rule.switch_off_warning };
    },
  };
}
