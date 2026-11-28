# NEXUS Desktop UI — Legacy Feature Parity & Porting Goals (`UIP-01`..`UIP-12`)

*Maintained alongside [MASTER-UNIFIED-ROADMAP.md](MASTER-UNIFIED-ROADMAP.md), [VERIFICATION-AND-DEBUG-GOALS.md](VERIFICATION-AND-DEBUG-GOALS.md), and [claude-desktop-redesign-plan.md](../architecture/claude-desktop-redesign-plan.md).*

**Mission:** Audit every capability across the legacy desktop applications (`deprecated/nexus-desktop` Studio `studio_*.png` and `deprecated/desktop-electron` Command Center `electron_*.png`), track every forgotten or partially ported functionality, and port them cleanly into the universal Tauri 2 + React 19 NEXUS Desktop app (`claude-ui/` + `claude-rust/`) under strict CSP (`CWE-79`), allow-listed IPC (`CWE-749`), native OS confirmation (`NIST AC-3`), and WCAG 2.2 AA contrast/accessibility rules.

---

## Feature-by-Feature Parity Audit Matrix (Legacy vs. Modern)

| Feature Area | Legacy Reference (`deprecated/*` + screenshots) | Modern Target (`claude-ui/` + `claude-rust/`) | Goal ID | Status |
|---|---|---|---|---|
| Global `Simple \| Advanced` Switch & Layout Customizer | `studio_00_simple_mode.png`, `studio_00b_layout_customizer.png`, `electron_00_simple_mode.png`, `electron_00b_custom_layout.png` | `claude-ui/src/layout/Shell.tsx`, `lib/layoutPrefs.ts` | `UIP-01` | Done (verified) |
| Sidebar Active Mode & Tier Ribbon | `deprecated/nexus-desktop` `#sidebar-mode-ribbon` | `claude-ui/src/layout/Shell.tsx` | `UIP-01` | Done (verified) |
| Chat Quick `4-Mode × Low–Ultra` Auto-Run Bar & Gen Controls | `studio_01_chat_xray.png`, `electron_02b_chat_quick_auto.png` | `claude-ui/src/views/Chat.tsx`, `lib/chat.ts` | `UIP-02` | Done (verified) |
| Chat 5-Stage Pipeline Flow SVG, Per-Turn Sparkline, Vision Attach & CodeBlock Copy Padding | `studio_01_chat_xray.png`, `deprecated/nexus-desktop` | `claude-ui/src/views/Chat.tsx`, `styles/app.css` | `UIP-02` | Done (verified) |
| Models Live `.nxm`/`.nexus` Conversion, Fit/Stores/Backends/Taxonomy & Provenance List | `studio_03_models.png`, `electron_01b_models.png` | `claude-ui/src/views/Models.tsx`, `ModelWorkshop.tsx` | `UIP-03` | Done (verified) |
| Multi-Runtime MCP `.nxmcp.json` Importer, Custom Builder & Publish Readiness | `studio_03b_mcp_public_toolkits.png`, `electron_05_toolkits_quorums.png` | `claude-ui/src/views/Tools.tsx`, `components/McpStudioCard.tsx` | `UIP-04` | Done (verified) |
| Hardware `4×4` Matrix, Context Scaling SVG & Roofline Visuals | `studio_04_benchmarks.png`, `studio_04b_device_tuner_scaling.png` | `claude-ui/src/views/Runtime.tsx`, `components/RuntimeStudioPanels.tsx` | `UIP-05` | Done (verified) |
| Fourth Mode Shared-Trunk vs. Naive RAM SVG, Cortical Slice Heatmap & `nxcert_` Receipt | `studio_05a_fourth_mode_swarm.png` | `claude-ui/src/views/FourthMode.tsx` | `UIP-06` | Done (verified) |
| Safeguards Category Filter & Dry-Run Policy Evaluator (`nxguard_`) | `studio_05c_safeguards_eval.png` | `claude-ui/src/views/Runtime.tsx` | `UIP-07` | Done (verified) |
| Community Quorums Hub Filters, `.nxquorum.json` Importer, SVG Seat Topology & Publish Composer | `studio_05d_quorum_designer.png`, `studio_05e_community_publish.png`, `electron_05_toolkits_quorums.png` | `claude-ui/src/components/QuorumStudio.tsx`, `views/Runtime.tsx` | `UIP-08` | Done (verified) |
| Cognitive Git State Commit Diff & Fork Controls | `studio_05b_fourth_mode_git_ports.png` | `claude-ui/src/views/Runtime.tsx` | `UIP-09` | Done (verified) |
| Dual-Mode Wiki (`Plain-English` vs. `In-Depth`) & Interactive Step-by-Step Tutorials | `studio_06_wiki_tutorials.png`, `electron_03_docs.png` | `claude-ui/src/views/Help.tsx`, `views/help-tutorials.ts` | `UIP-10` | Done (verified) |
| API Playground Family Grouping & Dynamic `/v1/nexus/api/surface` Discovery (`DR-37`) | `studio_07_api_docs_audit.png` | `claude-ui/src/views/Api.tsx`, `shared/playground.ts` | `UIP-11` | Done (verified) |
| Settings WCAG Accent Palette Picker, UI Scale & Tuning Diff vs. Defaults | `studio_08_settings_control.png`, `studio_08b_dev_control_midnight.png`, `electron_04_settings_auto.png` | `claude-ui/src/views/Settings.tsx`, `styles/tokens.css` | `UIP-12` | Done (verified) |

---

## Porting Goals Checklist (`UIP-01`..`UIP-13`)

- [x] **UIP-01** Implement `Simple | Advanced` Display Mode Switch, Layout Customizer Drawer (`Balanced`, `Consumer Simple`, `Model Lab`, `Full Engineering` presets, `↑`/`↓` reorder, Hide/Show tray, Reset), and Sidebar Active Mode & Tier Ribbon in `Shell.tsx` / `lib/layoutPrefs.ts`.
- [x] **UIP-02** Port Chat Quick `4-Mode × Low–Ultra` bar, generation parameter controls (`max_tokens`, `top_p`, `seed`, per-chat `system`), Vision image attach with `"This model may not see images"` warning (`DR-15`), Turn Inspector 5-Stage Pipeline Flow SVG + per-turn sparkline, JSON export, Regenerate, and `.code` right-padding Copy overlap fix.
- [x] **UIP-03** Wire live `modelsConvert` job trigger in `ModelWorkshop.tsx`, `productionRecordsList` Provenance history table, and `modelFit`, `modelStores`, `taxonomyGet`, and `backendsGet` (`Backends & Isolation` tab) in `Models.tsx`.
- [x] **UIP-04** Port `.nxmcp.json` Import/Export, Guided Multi-Runtime MCP Server Builder (`npx`, `uvx`, `uv`, `node`, `python`, `docker`, `binary`) with secret-ref normalization (`${secret:NAME}`), and 4-point Public Package Readiness Checker in `Tools.tsx`.
- [x] **UIP-05** Port interactive `4×4` Hardware Auto-Configurator Matrix (`autoConfigure` preview + confirmed `autoConfigureApply`), Context Memory Scaling SVG (`2K → 1B`), Analytic Roofline Bar SVG & hardware quick presets in `Runtime.tsx`.
- [x] **UIP-06** Port Shared-Trunk vs. Naive `M × #B` RAM SVG Comparison Gauge, Cortical Slice Activation Heatmap SVG, `Step sweep` (`sweepsStep`) with `nxcert_` receipt, and quick Context / `+94% Load Burst` dry-run presets in `FourthMode.tsx`.
- [x] **UIP-07** Port Safeguards Category Filters & Dry-Run Policy Evaluator (`safeguardsEvaluate` returning `nxguard_` receipt) in `Runtime.tsx`.
- [x] **UIP-08** Port Community Quorums Hub search/`#tag` filters, `.nxquorum.json` Import/Export, Graphical Seat Weight/VETO SVG Topology Designer (`quorumsSave`, `quorumsDelete`), Clean vs. Adversarial presets, and 4-point Publish Readiness Composer in `QuorumStudio.tsx`.
- [x] **UIP-09** Port Cognitive Git State Commit Diff (`stateDiff`) and confirmed Branch Fork (`stateFork`) in `Runtime.tsx`.
- [x] **UIP-10** Port Dual-Mode (`Plain-English` vs. `In-Depth`) toggle on Help Guides and Interactive Step-by-Step Tutorials tab with persistent completion progress & quick view navigation in `Help.tsx`.
- [x] **UIP-11** Port API Playground endpoint family filters and dynamic `/v1/nexus/api/surface` (`apiSurface`) discovery panel (`DR-37`) in `Api.tsx`.
- [x] **UIP-12** Port WCAG 2.2 AA verified Accent Color Palette (`indigo`, `emerald`, `cyan`, `amber`, `rose`) & UI Scale controls in `Settings.tsx` / `tokens.css` plus Tuning Diff vs. Defaults summary.
- [x] **UIP-13** Verified strict bridge & Rust core parity (`claude-rust/core` `172/172` tests, `generate-fixtures.ts --check`, release build `EXIT=0`), `claude-ui` (`typecheck`, `check:i18n` `74/74`, `contrast` WCAG 2.2 AA, `165/165` unit tests, `vite build`), live Chromium QA (`http://127.0.0.1:4173/` at `1312×816` viewport with `0` console/page/CSP errors), and refreshed screenshots across `docs/screenshots/` & `site/screenshots/`. (Standalone `ui-smoke.mjs` skipped in Node due to absent local `playwright` package; equivalent live Chromium checks executed directly against `vite preview`.)
