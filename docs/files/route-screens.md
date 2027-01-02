# Every route and where a person reaches it

> Written by `claude-ui/tests/route-screens.test.ts` (plan row UIX-26). Do not edit it by hand: change
> `claude-ui/tests/fixtures/route-reasons.json`, then run
> `UPDATE_ROUTE_SCREENS=1 npx tsx --test tests/route-screens.test.ts` in `claude-ui`.

The test fails when a new route has neither a screen nor a reason. Screens are the pages of NEXUS Desktop; the API page
can also send every allowed call by hand. A reason is an explanation only. It gives no access: the window can call only
the routes in `claude-ui/src/shared/endpoints.ts` (CWE-749).

| Reached | Routes |
|---|---|
| On a screen | 284 |
| A screen uses another route for the same thing | 100 |
| For other programs | 123 |
| For developers | 155 |
| Open: a screen is planned | 61 |

| Route | Service | Screen, or why there is none |
|---|---|---|
| `DELETE /api/nexus/sessions/:id/authors/:author` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `DELETE /v1/nexus/sessions/:id/authors/:author` | proxy | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `GET /api/nexus/sessions/:id/authors` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `GET /api/ps` | proxy | Chat, Router, RuntimeSessions |
| `GET /api/tags` | proxy | Chat, Home, Models, Settings, Swarm |
| `GET /api/version` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `GET /health` | proxy | Help, ModelWorkshop, Runtime |
| `GET /nexus/artifacts` | proxy | Memory |
| `GET /nexus/artifacts/:id/slice` | proxy | a page shows the same facts through another route |
| `GET /nexus/config` | proxy | Chat, Settings |
| `GET /nexus/events` | proxy | a page shows the same facts through another route |
| `GET /nexus/failures` | proxy | Memory |
| `GET /nexus/graph` | proxy | Memory |
| `GET /nexus/memories` | proxy | Memory |
| `GET /nexus/metrics/tokens` | proxy | Router |
| `GET /nexus/offline` | proxy | the app itself uses it when it starts, stops or asks |
| `GET /nexus/p2p/profile` | proxy | Connections |
| `GET /nexus/sessions/fs-root` | proxy | another program sets the folder of its own session, inside folders that the operator named; Chat projects and Develop pick their folder in the app |
| `GET /nexus/state/details` | proxy | Memory |
| `GET /nexus/state/summary` | proxy | Home, Memory |
| `GET /nexus/tools` | proxy | Tools, Workflows |
| `GET /nexus/tools/route` | proxy | Tools |
| `GET /v1/models` | proxy | Api, Chat, Help, Home, ModelWorkshop, Models, Router, Runtime, RuntimeRetrieval, Settings, Setup, Swarm |
| `GET /v1/nexus/artifacts/:id/exists` | proxy | a page shows the same facts through another route |
| `GET /v1/nexus/artifacts/:id/slice` | proxy | a page shows the same facts through another route |
| `GET /v1/nexus/engines` | proxy | Settings |
| `GET /v1/nexus/layer/api-shape/stats` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/audit/verify` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/events` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/metrics` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/openapi.json` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/savepoints` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/spans` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/stats` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/ws` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/mcp/approvals` | proxy | the app itself uses it when it starts, stops or asks |
| `GET /v1/nexus/mcp/tools` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/sessions/:id/authors` | proxy | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `GET /v1/nexus/workflows/:job_id` | proxy | Workflows |
| `GET /v1/nexus/workflows/:job_id/artifacts/:artifact_id` | proxy | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `GET /v1/nexus/workflows/:job_id/events` | proxy | Workflows |
| `POST /api/chat` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/embed` | proxy | ModelWorkshop, Models |
| `POST /api/generate` | proxy | many pages |
| `POST /api/nexus/authors/:author/inject` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/nexus/sessions/:id/authors` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/nexus/sessions/:id/branch` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/nexus/sessions/:id/inject` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/nexus/sessions/:id/params` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/nexus/sessions/:id/rewind` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/nexus/sessions/:id/undo` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/pull` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/show` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /nexus/airlock/ingest` | proxy | Memory |
| `POST /nexus/airlock/query` | proxy | Memory |
| `POST /nexus/config` | proxy | Chat, Settings |
| `POST /nexus/config/reset` | proxy | Settings |
| `POST /nexus/failures/clear` | proxy | Memory |
| `POST /nexus/memories` | proxy | Memory |
| `POST /nexus/memories/delete` | proxy | Memory |
| `POST /nexus/offline` | proxy | the app itself uses it when it starts, stops or asks |
| `POST /nexus/packer/preview` | proxy | Chat, Router |
| `POST /nexus/sessions/fs-root` | proxy | another program sets the folder of its own session, inside folders that the operator named; Chat projects and Develop pick their folder in the app |
| `POST /nexus/shutdown` | proxy | the app itself uses it when it starts, stops or asks |
| `POST /nexus/state/prune` | proxy | Memory |
| `POST /nexus/tools/execute` | proxy | Tools, Workflows |
| `POST /nexus/workflows/execute` | proxy | Workflows |
| `POST /v1/chat/completions` | proxy | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/nexus/airlock/ingest` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/authors/:author/inject` | proxy | a file watcher or another program adds text to a running answer with an id that only it has |
| `POST /v1/nexus/browser-agent/run` | proxy | it only checks a task and starts nothing; a person starts the browser agent in Tools |
| `POST /v1/nexus/context/pack` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/layer/cancel` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/mcp/approvals/decide` | proxy | the app itself uses it when it starts, stops or asks |
| `POST /v1/nexus/mcp/tools/pin` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/mcp/tools/pipe` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/mcp/tools/route` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/mcp/wasi/synthesize` | proxy | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/sessions/:id/authors` | proxy | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `POST /v1/nexus/sessions/:id/branch` | proxy | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `POST /v1/nexus/sessions/:id/inject` | proxy | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `POST /v1/nexus/sessions/:id/params` | proxy | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `POST /v1/nexus/sessions/:id/rewind` | proxy | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `POST /v1/nexus/sessions/:id/undo` | proxy | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `POST /v1/nexus/workflows` | proxy | Workflows |
| `POST /v1/nexus/workflows/:job_id/approvals` | proxy | Workflows |
| `POST /v1/nexus/workflows/:job_id/artifacts` | proxy | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `POST /v1/nexus/workflows/:job_id/cancel` | proxy | Workflows |
| `POST /v1/nexus/workflows/:job_id/tasks/:task_id/claim` | proxy | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `POST /v1/nexus/workflows/:job_id/tasks/:task_id/complete` | proxy | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `POST /v1/nexus/workflows/:job_id/tasks/:task_id/renew` | proxy | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `POST /v1/nexus/workflows/:job_id/tasks/:task_id/revoke` | proxy | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `POST /v1/nexus/workflows/:job_id/verify` | proxy | Workflows |
| `POST /v1/nexus/workflows/artifacts/purge` | proxy | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `POST /v1/nexus/workflows/leases/expire` | proxy | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `DELETE /v1/nexus/distributed/sweep/peers/:peer_id` | runtime | Runtime |
| `DELETE /v1/nexus/quorums/:quorum_id` | runtime | Runtime |
| `DELETE /v1/nexus/sessions/:id/authors/:author` | runtime | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `DELETE /v1/nexus/waits/:id` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `GET /api/ps` | runtime | Chat, Router, RuntimeSessions |
| `GET /api/tags` | runtime | Chat, Home, Models, Settings, Swarm |
| `GET /api/v1/models` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `GET /api/v1/models/download/status/:job_id` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `GET /api/version` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `GET /embedding` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `GET /health` | runtime | Help, ModelWorkshop, Runtime |
| `GET /llm` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `GET /nexus/generation/schema` | runtime | Models |
| `GET /nexus/hardware/profile` | runtime | a page shows the same facts through another route |
| `GET /nexus/models/explain` | runtime | Models |
| `GET /nexus/models/fit` | runtime | Models |
| `GET /nexus/models/inspect` | runtime | a page shows the same facts through another route |
| `GET /nexus/models/list` | runtime | a page shows the same facts through another route |
| `GET /nexus/models/stores` | runtime | Models |
| `GET /nexus/p2p/profile` | runtime | Connections |
| `GET /nexus/p2p/swarm` | runtime | a page shows the same facts through another route |
| `GET /system` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `GET /v1/assistants/:id` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `GET /v1/models` | runtime | Api, Chat, Help, Home, ModelWorkshop, Models, Router, Runtime, RuntimeRetrieval, Settings, Setup, Swarm |
| `GET /v1/nexus/adapters` | runtime | ModelWorkshop |
| `GET /v1/nexus/adapters/draft` | runtime | a helper model that only speeds up answers at temperature 0 outside the shared scheduler; a choice in Chat would promise more than it does |
| `GET /v1/nexus/adapters/generations` | runtime | ModelWorkshop, Swarm |
| `GET /v1/nexus/adapters/library` | runtime | Chat, ModelWorkshop |
| `GET /v1/nexus/api/surface` | runtime | Api |
| `GET /v1/nexus/atlas/map` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/audio/contract` | runtime | a description of a feature for programmers: fields, limits and formats |
| `GET /v1/nexus/av/contract` | runtime | a description of a feature for programmers: fields, limits and formats |
| `GET /v1/nexus/backends` | runtime | Models |
| `GET /v1/nexus/backends/catalog` | runtime | plans for outside programs that would run models; none is packaged yet, so there is nothing to install |
| `GET /v1/nexus/backends/conformance` | runtime | plans for outside programs that would run models; none is packaged yet, so there is nothing to install |
| `GET /v1/nexus/backends/installed` | runtime | plans for outside programs that would run models; none is packaged yet, so there is nothing to install |
| `GET /v1/nexus/bench/pick` | runtime | Swarm |
| `GET /v1/nexus/capabilities/checklist` | runtime | a description of a feature for programmers: fields, limits and formats |
| `GET /v1/nexus/catdb/config` | runtime | ModelWorkshop |
| `GET /v1/nexus/catdb/list` | runtime | ModelWorkshop |
| `GET /v1/nexus/catdb/sites` | runtime | ModelWorkshop, Studio |
| `GET /v1/nexus/contracts/trap` | runtime | a description of a feature for programmers: fields, limits and formats |
| `GET /v1/nexus/conversions/lineage` | runtime | a check of a proof, a record or a release, for tests and audits |
| `GET /v1/nexus/convert/:job_id/scorecard` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `GET /v1/nexus/daemon/events` | runtime | a live stream; the pages read the same facts page by page |
| `GET /v1/nexus/datasets/ledger` | runtime | Memory |
| `GET /v1/nexus/debug/breakpoint/ws` | runtime | a live stream; the pages read the same facts page by page |
| `GET /v1/nexus/diagnostics` | runtime | RuntimeDiagnostics |
| `GET /v1/nexus/diagnostics/decentralized` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/dialects` | runtime | a description of a feature for programmers: fields, limits and formats |
| `GET /v1/nexus/direct-load` | runtime | Chat, Research, Runtime |
| `GET /v1/nexus/direct-load/models` | runtime | Chat, Research, Runtime |
| `GET /v1/nexus/distributed/clusters` | runtime | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `GET /v1/nexus/distributed/sweep/peers` | runtime | Runtime, Swarm |
| `GET /v1/nexus/documents/search` | runtime | a person adds documents, asks and opens the quoted place in Model Workshop, Category database; it keeps them on disk, this index only until the runtime stops |
| `GET /v1/nexus/documents/stats` | runtime | a person adds documents, asks and opens the quoted place in Model Workshop, Category database; it keeps them on disk, this index only until the runtime stops |
| `GET /v1/nexus/embodb/config` | runtime | Tools |
| `GET /v1/nexus/embodb/status` | runtime | Tools |
| `GET /v1/nexus/embodb/tools` | runtime | Tools |
| `GET /v1/nexus/engine/info` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `GET /v1/nexus/epistemic/calibration` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/fit` | runtime | Models, Discover and the model cards show how well a model fits |
| `GET /v1/nexus/gallery` | runtime | Activity, Chat, ModelWorkshop, Runtime, RuntimePublishPreview, Studio |
| `GET /v1/nexus/gallery/:id` | runtime | Activity, Chat, ModelWorkshop, Runtime, RuntimePublishPreview, Studio |
| `GET /v1/nexus/generators` | runtime | Activity, Chat, ModelWorkshop, Runtime, RuntimePublishPreview, Studio |
| `GET /v1/nexus/governor/config` | runtime | FourthMode, Runtime |
| `GET /v1/nexus/gpu/adapters` | runtime | RuntimeGpu |
| `GET /v1/nexus/gpu/inventory` | runtime | RuntimeGpu |
| `GET /v1/nexus/gpu/placement` | runtime | RuntimeGpu |
| `GET /v1/nexus/growth/certificate` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `GET /v1/nexus/growth/limits` | runtime | ModelWorkshop |
| `GET /v1/nexus/growth/schedules` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `GET /v1/nexus/growth/stacktrace/:response_id` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `GET /v1/nexus/handoff/plan` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `GET /v1/nexus/hands/presence` | runtime | Tools |
| `GET /v1/nexus/helpers` | runtime | the app itself uses it when it starts, stops or asks |
| `GET /v1/nexus/heretic/descriptor` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `GET /v1/nexus/image/contract` | runtime | a description of a feature for programmers: fields, limits and formats |
| `GET /v1/nexus/image/options` | runtime | Activity, Chat, ModelWorkshop, Runtime, RuntimePublishPreview, Studio |
| `GET /v1/nexus/isolation` | runtime | a check of a proof, a record or a release, for tests and audits |
| `GET /v1/nexus/jobs` | runtime | Activity |
| `GET /v1/nexus/jobs/:job_id` | runtime | ModelWorkshop |
| `GET /v1/nexus/jobs/:job_id/result` | runtime | ModelWorkshop |
| `GET /v1/nexus/jobs/events` | runtime | a live stream; the pages read the same facts page by page |
| `GET /v1/nexus/jobs/media-turn` | runtime | Activity, Chat, Develop, ModelWorkshop, Runtime, RuntimePublishPreview, Settings, Setup, Studio, Tools, Workflows |
| `GET /v1/nexus/kv-umfs/consent` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `GET /v1/nexus/layer/api-shape/stats` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/audit/verify` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/events` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/metrics` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/openapi.json` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/savepoints` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/spans` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/stats` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/layer/ws` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/media-packs` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `GET /v1/nexus/media/consent` | runtime | Activity, Chat, ModelWorkshop, Runtime, RuntimePublishPreview, Studio |
| `GET /v1/nexus/media/fetch` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `GET /v1/nexus/media/generation-record` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `GET /v1/nexus/media/recipes` | runtime | Activity, Chat, ModelWorkshop, Runtime, RuntimePublishPreview, Studio |
| `GET /v1/nexus/media/safeguards` | runtime | RuntimeMediaRules |
| `GET /v1/nexus/memory/state` | runtime | the runtime plans and reserves memory itself when it loads a model; a person sets the limit in Models, This computer |
| `GET /v1/nexus/mesh/audit` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `GET /v1/nexus/mesh/config` | runtime | RuntimePublishPreview |
| `GET /v1/nexus/mesh/peers` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `GET /v1/nexus/models/manifest` | runtime | a description of a feature for programmers: fields, limits and formats |
| `GET /v1/nexus/network/training` | runtime | ModelWorkshop, Swarm |
| `GET /v1/nexus/neuro` | runtime | RuntimeNeuro |
| `GET /v1/nexus/notify/poll` | runtime | a companion program or an agent registers itself and fetches its messages with its own key; NEXUS Desktop shows its own messages |
| `GET /v1/nexus/nxdb/config` | runtime | ModelWorkshop |
| `GET /v1/nexus/nxdb/list` | runtime | Chat, ModelWorkshop |
| `GET /v1/nexus/offline` | runtime | Models, Settings |
| `GET /v1/nexus/open-knowledge/sources` | runtime | ModelWorkshop |
| `GET /v1/nexus/p2p/control` | runtime | P2pWorkspace, Swarm |
| `GET /v1/nexus/p2p/control/account` | runtime | P2pWorkspace |
| `GET /v1/nexus/p2p/control/account/sessions` | runtime | P2pWorkspace |
| `GET /v1/nexus/p2p/control/files` | runtime | P2pWorkspace |
| `GET /v1/nexus/p2p/control/gateway` | runtime | P2pWorkspace, Swarm |
| `GET /v1/nexus/p2p/control/gateway/keys` | runtime | P2pWorkspace, Swarm |
| `GET /v1/nexus/p2p/control/gateway/nodes` | runtime | P2pWorkspace, Swarm |
| `GET /v1/nexus/p2p/control/node` | runtime | P2pWorkspace, Swarm |
| `GET /v1/nexus/p2p/control/options` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/p2p/control/split` | runtime | P2pWorkspace |
| `GET /v1/nexus/p2p/control/tool-share` | runtime | P2pWorkspace, Tools |
| `GET /v1/nexus/p2p/control/tool-share/local-tools` | runtime | P2pWorkspace, Tools |
| `GET /v1/nexus/p2p/flows/traces` | runtime | Swarm |
| `GET /v1/nexus/packs` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `GET /v1/nexus/packs/llms-txt` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `GET /v1/nexus/physics/bandwidth-fit` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/production/eval-report/:output_digest` | runtime | a check of a proof, a record or a release, for tests and audits |
| `GET /v1/nexus/production/modification-record` | runtime | a check of a proof, a record or a release, for tests and audits |
| `GET /v1/nexus/production/outputs` | runtime | Studio |
| `GET /v1/nexus/production/outputs/:id` | runtime | Develop, Runtime, Settings, Setup, Tools, Workflows |
| `GET /v1/nexus/production/outputs/:id/c2pa` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `GET /v1/nexus/production/records` | runtime | ModelWorkshop, Models |
| `GET /v1/nexus/production/safety-status` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `GET /v1/nexus/production/signing-key` | runtime | a check of a proof, a record or a release, for tests and audits |
| `GET /v1/nexus/public/catdb/:db/extent/:id` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `GET /v1/nexus/public/catdb/:db/manifest` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `GET /v1/nexus/quorums` | runtime | Runtime |
| `GET /v1/nexus/realtime/contract` | runtime | a description of a feature for programmers: fields, limits and formats |
| `GET /v1/nexus/records/remote` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `GET /v1/nexus/retrieval/settings` | runtime | RuntimeRetrieval |
| `GET /v1/nexus/router/state` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/runtime/config` | runtime | Runtime |
| `GET /v1/nexus/safeguards` | runtime | Runtime |
| `GET /v1/nexus/self-train/certificate` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `GET /v1/nexus/self-train/limits` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `GET /v1/nexus/self-train/schedules` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `GET /v1/nexus/self-train/stacktrace/:response_id` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `GET /v1/nexus/sessions/:id/authors` | runtime | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `GET /v1/nexus/slices/telemetry` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `GET /v1/nexus/speech/contract` | runtime | a description of a feature for programmers: fields, limits and formats |
| `GET /v1/nexus/speech/protocol` | runtime | a description of a feature for programmers: fields, limits and formats |
| `GET /v1/nexus/speech/reports` | runtime | a check of a proof, a record or a release, for tests and audits |
| `GET /v1/nexus/staff/bots` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/state/commits` | runtime | Runtime |
| `GET /v1/nexus/storage/audit-policy` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `GET /v1/nexus/storage/reports` | runtime | RuntimeDriveHealth |
| `GET /v1/nexus/supervisor` | runtime | the app itself uses it when it starts, stops or asks |
| `GET /v1/nexus/swarm/bench/record` | runtime | a check of a proof, a record or a release, for tests and audits |
| `GET /v1/nexus/swarm/bench/records` | runtime | a check of a proof, a record or a release, for tests and audits |
| `GET /v1/nexus/swarm/bench/status` | runtime | a check of a proof, a record or a release, for tests and audits |
| `GET /v1/nexus/swarm/peers` | runtime | Swarm |
| `GET /v1/nexus/swarm/settings` | runtime | ModelWorkshop, RuntimeDiagnostics, Swarm |
| `GET /v1/nexus/swarm/share/changes` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/collection` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/fit` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/hardware` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/hub/status` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/installed` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/ipfs/status` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/keep` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/manifest` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/proof` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/publisher` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/publishers` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/related` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/search` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/status` | runtime | Swarm |
| `GET /v1/nexus/swarm/share/votes` | runtime | Swarm |
| `GET /v1/nexus/swarm/status` | runtime | Swarm |
| `GET /v1/nexus/sweeps/:id/certificate` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `GET /v1/nexus/sweeps/:id/heatmap` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `GET /v1/nexus/sweeps/certificates` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `GET /v1/nexus/tasks` | runtime | Activity |
| `GET /v1/nexus/tasks/:task_id` | runtime | many pages |
| `GET /v1/nexus/taxonomy` | runtime | Models |
| `GET /v1/nexus/telemetry/firing` | runtime | RuntimeFiring |
| `GET /v1/nexus/telemetry/firing/stream` | runtime | a live stream; the pages read the same facts page by page |
| `GET /v1/nexus/telemetry/recent` | runtime | RuntimeTelemetry |
| `GET /v1/nexus/telemetry/stream` | runtime | a live stream; the pages read the same facts page by page |
| `GET /v1/nexus/toolchains` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `GET /v1/nexus/tools/review` | runtime | a check of a proof, a record or a release, for tests and audits |
| `GET /v1/nexus/tools/review/licence/:tool_id` | runtime | a check of a proof, a record or a release, for tests and audits |
| `GET /v1/nexus/training/lessons` | runtime | ModelWorkshop |
| `GET /v1/nexus/training/orders` | runtime | Develop, Runtime, Settings, Setup, Tools, Workflows |
| `GET /v1/nexus/training/passive` | runtime | ModelWorkshop |
| `GET /v1/nexus/training/runs` | runtime | ModelWorkshop |
| `GET /v1/nexus/uacl/policy` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `GET /v1/nexus/verify/key` | runtime | a check of a proof, a record or a release, for tests and audits |
| `GET /v1/nexus/video/contract` | runtime | a description of a feature for programmers: fields, limits and formats |
| `GET /v1/nexus/vision/contract` | runtime | a description of a feature for programmers: fields, limits and formats |
| `GET /v1/nexus/voice/cascade` | runtime | Talk in Chat runs the same three steps and shows each of them |
| `GET /v1/nexus/waits` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `GET /v1/nexus/waits/mcp-tools` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `GET /v1/nexus/wire` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `GET /v1/threads/:id/messages` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `GET /v1/threads/:id/runs/:run_id` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/chat` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/embed` | runtime | ModelWorkshop, Models |
| `POST /api/generate` | runtime | many pages |
| `POST /api/pull` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/show` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/v1/chat` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/v1/models/download` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/v1/models/load` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /api/v1/models/unload` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /mcp` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /nexus/models/convert` | runtime | a page shows the same facts through another route |
| `POST /nexus/models/label` | runtime | Models |
| `POST /nexus/p2p/swarm/generate` | runtime | a page shows the same facts through another route |
| `POST /nexus/p2p/swarm/grant` | runtime | a page shows the same facts through another route |
| `POST /nexus/p2p/swarm/revoke` | runtime | a page shows the same facts through another route |
| `POST /sdapi/v1/txt2img` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/assistants` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/audio/speech` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/audio/transcriptions` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/audio/translations` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/chat/completions` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/completions` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/embeddings` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/images/generations` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/messages` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/nexus/adapters` | runtime | ModelWorkshop |
| `POST /v1/nexus/adapters/bind` | runtime | a building block with raw numbers of adapter weights; Model Workshop trains, adds and combines add-ons from files |
| `POST /v1/nexus/adapters/bindings/remove` | runtime | a building block with raw numbers of adapter weights; Model Workshop trains, adds and combines add-ons from files |
| `POST /v1/nexus/adapters/draft` | runtime | a helper model that only speeds up answers at temperature 0 outside the shared scheduler; a choice in Chat would promise more than it does |
| `POST /v1/nexus/adapters/generations` | runtime | ModelWorkshop, Swarm |
| `POST /v1/nexus/adapters/library` | runtime | Chat, ModelWorkshop |
| `POST /v1/nexus/adapters/library/remove` | runtime | ModelWorkshop |
| `POST /v1/nexus/adapters/merge` | runtime | a building block with raw numbers of adapter weights; Model Workshop trains, adds and combines add-ons from files |
| `POST /v1/nexus/adapters/validate` | runtime | a building block with raw numbers of adapter weights; Model Workshop trains, adds and combines add-ons from files |
| `POST /v1/nexus/alternatives` | runtime | several answers from one prompt in one pass, for programs; Chat has no control for it yet |
| `POST /v1/nexus/approval-surface/audit` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/audio/generate` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/audio/generate/stream` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/audio/vad` | runtime | Talk in Chat finds the pauses itself while a person speaks |
| `POST /v1/nexus/audio/voice-clone` | runtime | open, UIX-38: copy a voice with consent; it needs an extra helper program that is only offered for Linux |
| `POST /v1/nexus/authors/:author/inject` | runtime | a file watcher or another program adds text to a running answer with an id that only it has |
| `POST /v1/nexus/auto-configure` | runtime | Runtime |
| `POST /v1/nexus/auto-plan` | runtime | Runtime |
| `POST /v1/nexus/av/plan` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/backends/install-plan` | runtime | plans for outside programs that would run models; none is packaged yet, so there is nothing to install |
| `POST /v1/nexus/backends/load-plan` | runtime | plans for outside programs that would run models; none is packaged yet, so there is nothing to install |
| `POST /v1/nexus/bench/anti-goodhart-gate` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/black-hole/self-cost` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/capabilities/execute` | runtime | a description of a feature for programmers: fields, limits and formats |
| `POST /v1/nexus/catdb/config` | runtime | ModelWorkshop |
| `POST /v1/nexus/catdb/op` | runtime | ModelWorkshop, Studio |
| `POST /v1/nexus/catdb/sites/config` | runtime | Memory, Learn a site changes the settings that are safe to change in a window; the whole file stays with the operator |
| `POST /v1/nexus/catdb/sites/op` | runtime | ModelWorkshop, Studio |
| `POST /v1/nexus/catdb/sites/settings` | runtime | ModelWorkshop, Studio |
| `POST /v1/nexus/chimera/align-vocab` | runtime | joins layers of two models as an experiment; the result has to be trained before it is useful |
| `POST /v1/nexus/chimera/graft` | runtime | joins layers of two models as an experiment; the result has to be trained before it is useful |
| `POST /v1/nexus/cogentic` | runtime | Research |
| `POST /v1/nexus/composites/add-component` | runtime | ModelWorkshop |
| `POST /v1/nexus/composites/compact` | runtime | ModelWorkshop |
| `POST /v1/nexus/composites/create` | runtime | ModelWorkshop |
| `POST /v1/nexus/composites/licence-pool` | runtime | one compose step for programs; Model Workshop, Bundle .nxm makes, opens and changes combined models |
| `POST /v1/nexus/composites/operate` | runtime | one compose step for programs; Model Workshop, Bundle .nxm makes, opens and changes combined models |
| `POST /v1/nexus/composites/prompt-help/plan` | runtime | one compose step for programs; Model Workshop, Bundle .nxm makes, opens and changes combined models |
| `POST /v1/nexus/composites/relink` | runtime | ModelWorkshop |
| `POST /v1/nexus/composites/remove-component` | runtime | ModelWorkshop |
| `POST /v1/nexus/composites/rollback` | runtime | ModelWorkshop |
| `POST /v1/nexus/composites/verify` | runtime | ModelWorkshop |
| `POST /v1/nexus/contracts/grammar` | runtime | a description of a feature for programmers: fields, limits and formats |
| `POST /v1/nexus/contracts/trap` | runtime | a description of a feature for programmers: fields, limits and formats |
| `POST /v1/nexus/contracts/trap/invoke` | runtime | a description of a feature for programmers: fields, limits and formats |
| `POST /v1/nexus/conversion-fidelity/evaluate` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/convert/export-legacy` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/convert/linearize-ssm` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/convert/stream` | runtime | a live stream; the pages read the same facts page by page |
| `POST /v1/nexus/converter/sandboxed` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/daemon/subscribe` | runtime | a live stream; the pages read the same facts page by page |
| `POST /v1/nexus/datasets/append` | runtime | the training run itself adds checked rows, exports them and thins them out; Memory, Training data shows, filters and removes them |
| `POST /v1/nexus/datasets/compact` | runtime | the training run itself adds checked rows, exports them and thins them out; Memory, Training data shows, filters and removes them |
| `POST /v1/nexus/datasets/export-eval` | runtime | the training run itself adds checked rows, exports them and thins them out; Memory, Training data shows, filters and removes them |
| `POST /v1/nexus/datasets/import` | runtime | Memory |
| `POST /v1/nexus/datasets/ledger-export` | runtime | the training run itself adds checked rows, exports them and thins them out; Memory, Training data shows, filters and removes them |
| `POST /v1/nexus/datasets/ledger-export/output` | runtime | the training run itself adds checked rows, exports them and thins them out; Memory, Training data shows, filters and removes them |
| `POST /v1/nexus/datasets/ledger-export/withdraw` | runtime | the training run itself adds checked rows, exports them and thins them out; Memory, Training data shows, filters and removes them |
| `POST /v1/nexus/datasets/unlearn` | runtime | Memory |
| `POST /v1/nexus/debug/breakpoint` | runtime | a live stream; the pages read the same facts page by page |
| `POST /v1/nexus/diagnostics/delete` | runtime | RuntimeDiagnostics |
| `POST /v1/nexus/diagnostics/export` | runtime | RuntimeDiagnostics |
| `POST /v1/nexus/dialects` | runtime | a description of a feature for programmers: fields, limits and formats |
| `POST /v1/nexus/diff-explain/outline` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/direct-load` | runtime | Chat, Research, Runtime |
| `POST /v1/nexus/dispatch` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/distributed/cluster/configure` | runtime | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `POST /v1/nexus/distributed/grow` | runtime | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `POST /v1/nexus/distributed/nodes/register` | runtime | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `POST /v1/nexus/distributed/prompt/execute` | runtime | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `POST /v1/nexus/distributed/schedule` | runtime | called by the workers of a distributed run; the person starts and follows the run on Workflows |
| `POST /v1/nexus/distributed/sweep/peers` | runtime | Runtime, Swarm |
| `POST /v1/nexus/distributed/sweep/plan` | runtime | Runtime, Swarm |
| `POST /v1/nexus/documents/attach` | runtime | a person adds documents, asks and opens the quoted place in Model Workshop, Category database; it keeps them on disk, this index only until the runtime stops |
| `POST /v1/nexus/documents/embed` | runtime | a person adds documents, asks and opens the quoted place in Model Workshop, Category database; it keeps them on disk, this index only until the runtime stops |
| `POST /v1/nexus/documents/ingest` | runtime | a person adds documents, asks and opens the quoted place in Model Workshop, Category database; it keeps them on disk, this index only until the runtime stops |
| `POST /v1/nexus/documents/remember` | runtime | a person adds documents, asks and opens the quoted place in Model Workshop, Category database; it keeps them on disk, this index only until the runtime stops |
| `POST /v1/nexus/documents/vector-search` | runtime | a person adds documents, asks and opens the quoted place in Model Workshop, Category database; it keeps them on disk, this index only until the runtime stops |
| `POST /v1/nexus/embodb/config` | runtime | Tools |
| `POST /v1/nexus/embodb/tool` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/engine/benchmark-tag` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/engine/conformance` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/engrams/build` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/engrams/mount` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/engrams/query` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/engrams/unmount` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/epistemic/observe` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/eval/canary` | runtime | a check of a proof, a record or a release, for tests and audits |
| `POST /v1/nexus/external-models/audit` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/fair-economics/check` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/format/verify` | runtime | Models, Runtime |
| `POST /v1/nexus/frontmatter/ground-signers` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/gallery/remove` | runtime | Studio |
| `POST /v1/nexus/gemini/translate` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/governor/config` | runtime | FourthMode, Runtime |
| `POST /v1/nexus/governor/evaluate` | runtime | FourthMode, Runtime |
| `POST /v1/nexus/gpu/tensors` | runtime | RuntimeGpu |
| `POST /v1/nexus/grants/recompute` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/graphs/import` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/graphs/run` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/grow/determined-size` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/grow/scan` | runtime | ModelWorkshop |
| `POST /v1/nexus/growth/apoptosis` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/growth/bisect` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/growth/compile-rules` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/growth/consolidate` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/growth/limits` | runtime | ModelWorkshop |
| `POST /v1/nexus/growth/mitosis` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/growth/respond` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/growth/schedules/cancel` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/growth/unlearn` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/hands/presence` | runtime | Tools |
| `POST /v1/nexus/harvest/multi-teacher` | runtime | the training run itself adds checked rows, exports them and thins them out; Memory, Training data shows, filters and removes them |
| `POST /v1/nexus/harvest/teacher` | runtime | the training run itself adds checked rows, exports them and thins them out; Memory, Training data shows, filters and removes them |
| `POST /v1/nexus/heretic/plan` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/hub/lookup` | runtime | Models, Discover asks Hugging Face through the app |
| `POST /v1/nexus/hw/evaluate-placement` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/image/generate` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jarvis/turn` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/jobs/:job_id/cancel` | runtime | Activity |
| `POST /v1/nexus/jobs/:job_id/limits/check` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/:job_id/resume` | runtime | Activity |
| `POST /v1/nexus/jobs/aggregate` | runtime | ModelWorkshop |
| `POST /v1/nexus/jobs/array` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/audio` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/connector` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/convert` | runtime | ModelWorkshop, Models |
| `POST /v1/nexus/jobs/download` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/fuse` | runtime | ModelWorkshop, Models |
| `POST /v1/nexus/jobs/grow` | runtime | ModelWorkshop |
| `POST /v1/nexus/jobs/image` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/lora-train` | runtime | ModelWorkshop, Swarm |
| `POST /v1/nexus/jobs/media-adapter` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/media-turn` | runtime | Activity, Chat, Develop, ModelWorkshop, Runtime, RuntimePublishPreview, Settings, Setup, Studio, Tools, Workflows |
| `POST /v1/nexus/jobs/merge` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/native` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/preview` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/production` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/quant-convert` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/queue/policy` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/scan` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/text-adapter` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/video` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/jobs/voice-finetune` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/kv-umfs/consent` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/kv/stride-plan` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/kv/validate-receipt` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/latent/exchange` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `POST /v1/nexus/layer/cancel` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/media/:id/inject` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `POST /v1/nexus/media/consent` | runtime | Activity, Chat, ModelWorkshop, Runtime, RuntimePublishPreview, Studio |
| `POST /v1/nexus/media/consent/revoke` | runtime | Activity, Chat, ModelWorkshop, Runtime, RuntimePublishPreview, Studio |
| `POST /v1/nexus/media/generation-record` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `POST /v1/nexus/media/generation-record/verify` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `POST /v1/nexus/media/job-check` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `POST /v1/nexus/media/plan` | runtime | Activity, Chat, ModelWorkshop, Runtime, RuntimePublishPreview, Studio |
| `POST /v1/nexus/media/recipes/resolve` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `POST /v1/nexus/media/safeguards/preset` | runtime | each rule is switched by itself, with its own warning; one click for all of them would skip those warnings |
| `POST /v1/nexus/media/safeguards/toggle` | runtime | RuntimeMediaRules |
| `POST /v1/nexus/media/upload` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `POST /v1/nexus/memory/plan` | runtime | the runtime plans and reserves memory itself when it loads a model; a person sets the limit in Models, This computer |
| `POST /v1/nexus/memory/policy` | runtime | the runtime plans and reserves memory itself when it loads a model; a person sets the limit in Models, This computer |
| `POST /v1/nexus/memory/release` | runtime | the runtime plans and reserves memory itself when it loads a model; a person sets the limit in Models, This computer |
| `POST /v1/nexus/memory/reserve` | runtime | the runtime plans and reserves memory itself when it loads a model; a person sets the limit in Models, This computer |
| `POST /v1/nexus/mesh/audit` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `POST /v1/nexus/mesh/config` | runtime | RuntimePublishPreview |
| `POST /v1/nexus/mesh/consult` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `POST /v1/nexus/mesh/peers` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `POST /v1/nexus/mesh/sync` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `POST /v1/nexus/mesh/tombstone` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `POST /v1/nexus/metadata/sanitize` | runtime | a check of a proof, a record or a release, for tests and audits |
| `POST /v1/nexus/model-yaml/validate` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/models/carve` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/models/merge-delta` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/models/verify-merkle` | runtime | a check of a proof, a record or a release, for tests and audits |
| `POST /v1/nexus/network/training` | runtime | ModelWorkshop, Swarm |
| `POST /v1/nexus/neuro/set` | runtime | RuntimeNeuro |
| `POST /v1/nexus/notify/devices` | runtime | a companion program or an agent registers itself and fetches its messages with its own key; NEXUS Desktop shows its own messages |
| `POST /v1/nexus/notify/revoke` | runtime | a companion program or an agent registers itself and fetches its messages with its own key; NEXUS Desktop shows its own messages |
| `POST /v1/nexus/nxdb/config` | runtime | ModelWorkshop |
| `POST /v1/nexus/nxdb/context` | runtime | ModelWorkshop |
| `POST /v1/nexus/nxdb/lessons/op` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/nxdb/notebook/op` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/nxdb/op` | runtime | ModelWorkshop |
| `POST /v1/nexus/ocr` | runtime | Activity, Chat, ModelWorkshop, Runtime, RuntimePublishPreview, Studio |
| `POST /v1/nexus/offline` | runtime | Models, Settings |
| `POST /v1/nexus/open-knowledge/search` | runtime | ModelWorkshop |
| `POST /v1/nexus/open-knowledge/sql-check` | runtime | ModelWorkshop |
| `POST /v1/nexus/openlife/controller-evaluate` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/openlife/evaluate` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/openrouter/validate-catalog` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/p2p/control/account/begin` | runtime | P2pWorkspace |
| `POST /v1/nexus/p2p/control/account/cancel` | runtime | P2pWorkspace |
| `POST /v1/nexus/p2p/control/account/sessions/end` | runtime | P2pWorkspace |
| `POST /v1/nexus/p2p/control/account/sign-out` | runtime | P2pWorkspace |
| `POST /v1/nexus/p2p/control/args` | runtime | P2pWorkspace, Swarm |
| `POST /v1/nexus/p2p/control/gateway/join-file` | runtime | P2pWorkspace, Swarm |
| `POST /v1/nexus/p2p/control/gateway/keys/create` | runtime | P2pWorkspace, Swarm |
| `POST /v1/nexus/p2p/control/gateway/keys/delete` | runtime | P2pWorkspace, Swarm |
| `POST /v1/nexus/p2p/control/gateway/keys/update` | runtime | P2pWorkspace, Swarm |
| `POST /v1/nexus/p2p/control/gateway/nodes/approve` | runtime | P2pWorkspace, Swarm |
| `POST /v1/nexus/p2p/control/gateway/nodes/revoke` | runtime | P2pWorkspace, Swarm |
| `POST /v1/nexus/p2p/control/join` | runtime | P2pWorkspace, Swarm |
| `POST /v1/nexus/p2p/control/node/prepare` | runtime | P2pWorkspace, Swarm |
| `POST /v1/nexus/p2p/control/node/start` | runtime | P2pWorkspace, Swarm |
| `POST /v1/nexus/p2p/control/node/stop` | runtime | P2pWorkspace, Swarm |
| `POST /v1/nexus/p2p/control/tool-share/decide` | runtime | P2pWorkspace, Tools |
| `POST /v1/nexus/p2p/control/tool-share/start` | runtime | P2pWorkspace, Tools |
| `POST /v1/nexus/p2p/control/tool-share/stop` | runtime | P2pWorkspace, Tools |
| `POST /v1/nexus/p2p/flows/validate` | runtime | Swarm |
| `POST /v1/nexus/packs/validate-contract` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/packs/validate-custom` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/pipe/execute` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `POST /v1/nexus/pipe/slices` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `POST /v1/nexus/ports/evaluate` | runtime | a description of a feature for programmers: fields, limits and formats |
| `POST /v1/nexus/privacy/broker-draft` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/production/components` | runtime | a training or conversion job records its own result and licence |
| `POST /v1/nexus/production/components/decision` | runtime | a training or conversion job records its own result and licence |
| `POST /v1/nexus/production/consent-check` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `POST /v1/nexus/production/consent/quarantine` | runtime | taking a consent back on the consent page does the same |
| `POST /v1/nexus/production/datasets/import` | runtime | the training run itself adds checked rows, exports them and thins them out; Memory, Training data shows, filters and removes them |
| `POST /v1/nexus/production/eu-ai-act-export` | runtime | a check of a proof, a record or a release, for tests and audits |
| `POST /v1/nexus/production/eval-report` | runtime | a check of a proof, a record or a release, for tests and audits |
| `POST /v1/nexus/production/modification-record` | runtime | a check of a proof, a record or a release, for tests and audits |
| `POST /v1/nexus/production/records` | runtime | ModelWorkshop, Models |
| `POST /v1/nexus/production/safety-check` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `POST /v1/nexus/production/text` | runtime | Studio, Gallery and Photo tools send files, show the finished works with their checks, and ask before a job starts |
| `POST /v1/nexus/production/verify-file` | runtime | Studio |
| `POST /v1/nexus/production/verify-output` | runtime | Activity, Chat, ModelWorkshop, Runtime, RuntimePublishPreview, Studio |
| `POST /v1/nexus/prompts/frame` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/public/catdb/:db/query` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `POST /v1/nexus/quorums` | runtime | Runtime |
| `POST /v1/nexus/quorums/evaluate` | runtime | Runtime |
| `POST /v1/nexus/rattle/validate-contract` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/realtime/channel` | runtime | a description of a feature for programmers: fields, limits and formats |
| `POST /v1/nexus/records/remote` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `POST /v1/nexus/repro/pack` | runtime | a check of a proof, a record or a release, for tests and audits |
| `POST /v1/nexus/resilience/canary-probe` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/resilience/repro-capsule` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/retrieval/model-defaults` | runtime | Chat, RuntimeRetrieval |
| `POST /v1/nexus/retrieval/resolve` | runtime | RuntimeRetrieval |
| `POST /v1/nexus/retrieval/settings` | runtime | RuntimeRetrieval |
| `POST /v1/nexus/router/components` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/router/plan` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/router/policy` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/router/surface` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/runtime/config` | runtime | Runtime |
| `POST /v1/nexus/runtime/config/reset` | runtime | Runtime |
| `POST /v1/nexus/safeguards/evaluate` | runtime | Runtime |
| `POST /v1/nexus/safeguards/profile` | runtime | Runtime |
| `POST /v1/nexus/safeguards/toggle` | runtime | Runtime, RuntimeDiagnostics |
| `POST /v1/nexus/safety/broad-screen-eval` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/security/anomaly-eval` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/security/mcp-poison-scan` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/security/mpa-verify` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/self-train/apoptosis` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/self-train/bisect` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/self-train/compile-rules` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/self-train/consolidate` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/self-train/limits` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/self-train/mitosis` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/self-train/respond` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/self-train/schedules/cancel` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/self-train/unlearn` | runtime | an experimental layer that is not joined to the model that answers in Chat, so a screen would promise an effect it does not have |
| `POST /v1/nexus/sessions/:id/authors` | runtime | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `POST /v1/nexus/sessions/:id/branch` | runtime | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `POST /v1/nexus/sessions/:id/inject` | runtime | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `POST /v1/nexus/sessions/:id/params` | runtime | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `POST /v1/nexus/sessions/:id/rewind` | runtime | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `POST /v1/nexus/sessions/:id/undo` | runtime | a conversation that runs inside the runtime; Chat has undo, going back, branches and settings for its own conversations |
| `POST /v1/nexus/shutdown` | runtime | the app itself uses it when it starts, stops or asks |
| `POST /v1/nexus/skills/approve` | runtime | RuntimePublishPreview |
| `POST /v1/nexus/skills/compose` | runtime | a building block with raw numbers of adapter weights; Model Workshop trains, adds and combines add-ons from files |
| `POST /v1/nexus/skills/export` | runtime | RuntimePublishPreview |
| `POST /v1/nexus/skills/import` | runtime | RuntimePublishPreview |
| `POST /v1/nexus/skills/inspect` | runtime | Shared skills shows every line of the same file |
| `POST /v1/nexus/skills/preview` | runtime | RuntimePublishPreview |
| `POST /v1/nexus/slices/configure` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/slices/pin` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/slices/plan` | runtime | ModelWorkshop, RuntimeDriveHealth |
| `POST /v1/nexus/slices/resize-inflight` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/spec2proj/affected-tests` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/spec2proj/plan` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/spec2proj/scaffold` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/speculative/preview` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/speech/generate/stream` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/speech/reports` | runtime | a check of a proof, a record or a release, for tests and audits |
| `POST /v1/nexus/speech/score` | runtime | a check of a proof, a record or a release, for tests and audits |
| `POST /v1/nexus/square-gate/evaluate` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/staff/bots` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/state/checkout` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/state/context` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/state/db/execute` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/state/db/query` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/state/diff` | runtime | Runtime |
| `POST /v1/nexus/state/fork` | runtime | Runtime |
| `POST /v1/nexus/state/merge` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/state/persist` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/state/registers` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/state/revert` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/state/suspend-idle` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/state/workspace/enable` | runtime | a store of named values for agents that work together; people have projects in Chat for this (UIX-19) |
| `POST /v1/nexus/stream/state-patch` | runtime | a live stream; the pages read the same facts page by page |
| `POST /v1/nexus/supervisor/start` | runtime | the app itself uses it when it starts, stops or asks |
| `POST /v1/nexus/supervisor/stop` | runtime | the app itself uses it when it starts, stops or asks |
| `POST /v1/nexus/supervisor/sweep` | runtime | the app itself uses it when it starts, stops or asks |
| `POST /v1/nexus/swarm/bench/records` | runtime | a check of a proof, a record or a release, for tests and audits |
| `POST /v1/nexus/swarm/chat/completions` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/nexus/swarm/fetch` | runtime | Swarm |
| `POST /v1/nexus/swarm/generate` | runtime | Swarm |
| `POST /v1/nexus/swarm/kill` | runtime | Swarm |
| `POST /v1/nexus/swarm/settings` | runtime | ModelWorkshop, RuntimeDiagnostics, Swarm |
| `POST /v1/nexus/swarm/share/fetch` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/fit` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/hub/fetch` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/hub/publish` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/hub/settings` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/hub/sync` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/ipfs/fetch` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/ipfs/pin` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/keep` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/keep/help` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/keep/stop` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/keepers` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/list` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/needed` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/pack` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/publishers` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/remove` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/report` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/seed` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/space` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/stop` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/use` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/vote` | runtime | Swarm |
| `POST /v1/nexus/swarm/share/votes` | runtime | Swarm |
| `POST /v1/nexus/swarm/validate-board` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/sweep/run` | runtime | Chat, RuntimeRetrieval |
| `POST /v1/nexus/sweep/stream` | runtime | a live stream; the pages read the same facts page by page |
| `POST /v1/nexus/sweeps/:id/:action` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/sweeps/start` | runtime | FourthMode |
| `POST /v1/nexus/sweeps/step` | runtime | FourthMode |
| `POST /v1/nexus/tasks/:task_id/cancel` | runtime | Activity |
| `POST /v1/nexus/tasks/gpu-bench` | runtime | RuntimeGpu |
| `POST /v1/nexus/tasks/gpu-check` | runtime | RuntimeGpu |
| `POST /v1/nexus/tasks/image` | runtime | Activity, Chat, ModelWorkshop, Runtime, RuntimePublishPreview, Studio |
| `POST /v1/nexus/tasks/music` | runtime | Studio |
| `POST /v1/nexus/tasks/nxu-sign` | runtime | ModelWorkshop |
| `POST /v1/nexus/tasks/slice-fuse` | runtime | ModelWorkshop, RuntimeDriveHealth |
| `POST /v1/nexus/tasks/slice-merge` | runtime | called by other computers of a swarm or a mesh, or by the parts of a split model |
| `POST /v1/nexus/tasks/slice-run` | runtime | ModelWorkshop, RuntimeDriveHealth |
| `POST /v1/nexus/tasks/speech` | runtime | Studio |
| `POST /v1/nexus/tee/validate-profile` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/telemetry/firing/capture` | runtime | RuntimeFiring |
| `POST /v1/nexus/tokens/count` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/nexus/toolchains/check-release` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/tools/review` | runtime | a check of a proof, a record or a release, for tests and audits |
| `POST /v1/nexus/training/lessons` | runtime | ModelWorkshop |
| `POST /v1/nexus/training/orders` | runtime | Develop, Runtime, Settings, Setup, Tools, Workflows |
| `POST /v1/nexus/training/passive` | runtime | ModelWorkshop |
| `POST /v1/nexus/tune-for-device` | runtime | Runtime |
| `POST /v1/nexus/tuner/profile` | runtime | Runtime |
| `POST /v1/nexus/tuner/sla` | runtime | checks a target for answer times against numbers that a test run measured |
| `POST /v1/nexus/uacl/policy` | runtime | a building block for programs that run inside NEXUS; it has no meaning on its own for a person |
| `POST /v1/nexus/umfs/validate` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/updates/inspect` | runtime | ModelWorkshop |
| `POST /v1/nexus/updates/pack` | runtime | ModelWorkshop |
| `POST /v1/nexus/updates/unpack` | runtime | ModelWorkshop |
| `POST /v1/nexus/updates/verify` | runtime | ModelWorkshop |
| `POST /v1/nexus/verify/proof` | runtime | a check of a proof, a record or a release, for tests and audits |
| `POST /v1/nexus/video/generate` | runtime | Studio and the Model Workshop start this work as a task that can be followed and stopped |
| `POST /v1/nexus/vision/embed` | runtime | numbers of a picture for search programs; in Chat a person asks about a picture |
| `POST /v1/nexus/vision/mirage` | runtime | numbers of a picture for search programs; in Chat a person asks about a picture |
| `POST /v1/nexus/vision/zero-shot` | runtime | numbers of a picture for search programs; in Chat a person asks about a picture |
| `POST /v1/nexus/voice/cascade` | runtime | Talk in Chat runs the same three steps and shows each of them |
| `POST /v1/nexus/voice/cascade/run` | runtime | Talk in Chat runs the same three steps and shows each of them |
| `POST /v1/nexus/wait-dag/live-step` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/wait-dag/live-wake` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/wait-dag/mcp-call` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/wait-dag/plan` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/wait-dag/select` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/wait-dag/validate-state` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/waits` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/waits/event` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/waits/mcp-call` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/waits/ready` | runtime | open, UIX-40: added on 2026-12-28 to 2027-01-02 with no control on a screen yet |
| `POST /v1/nexus/workspaces/create` | runtime | a store of named values for agents that work together; people have projects in Chat for this (UIX-19) |
| `POST /v1/nexus/workspaces/get` | runtime | a store of named values for agents that work together; people have projects in Chat for this (UIX-19) |
| `POST /v1/nexus/workspaces/put` | runtime | a store of named values for agents that work together; people have projects in Chat for this (UIX-19) |
| `POST /v1/rerank` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/responses` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/threads` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/threads/:id/messages` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
| `POST /v1/threads/:id/runs` | runtime | the standard address other programs use; the Chat, Studio and Models pages offer the same through the app |
