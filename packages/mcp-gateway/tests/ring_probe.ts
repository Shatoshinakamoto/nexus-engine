// Probe used by the Rust CAP-435 test (crates/nexus-proxy/tests/fourth_mode_ring_ipc.rs): a separate Node
// process connects to the runtime's ring directory (argv[2]) and prints one JSON line with what it got.
// Run directly with `node packages/mcp-gateway/tests/ring_probe.ts <ring-dir>` (Node >= 22.18 strips types).
// Security: test-only code, never shipped in a package (NIST SP 800-218 PW.8 developer testing).
import { RingClient } from "../src/ipc/ring.ts";

const dir = process.argv[2];
if (!dir) throw new Error("usage: ring_probe.ts <ring-dir>");
const c = RingClient.connect(dir, "gateway-probe");
try {
  const tags = c.callJson("GET", "/api/tags");
  // The ring is not a way around authentication: a management route without the token must be refused.
  const mgmt = c.callJson("POST", "/v1/nexus/growth/limits", { body: "{}" });
  const abs = c.callJson("GET", "http://evil.example/api/tags");
  // 200 round trips for a latency sample (median in microseconds).
  const lat: number[] = [];
  for (let i = 0; i < 200; i++) {
    const t = process.hrtime.bigint();
    c.callJson("GET", "/api/tags");
    lat.push(Number(process.hrtime.bigint() - t) / 1000);
  }
  lat.sort((a, b) => a - b);
  console.log(JSON.stringify({ tags_status: tags?.status, tags_body: tags?.body, mgmt_status: mgmt?.status, abs_status: abs?.status, p50_us: lat[100], p99_us: lat[198] }));
} finally {
  c.close();
}
