# Notes for 2026-12-08_215319Z_sitelearn_9649fba

## 2026-12-08 21:53 UTC

Reproduce: the script run was:
```bash
#!/usr/bin/env bash
# Live site-learning check through the cloud egress proxy (use_system_proxy + extra_root_ca_file).
set -euo pipefail
B=./target/debug/nexus-sitelearn
D="$(mktemp -d)"
trap 'rm -rf "$D"' EXIT
cat > "$D/sitelearn.json" <<'J'
{"enabled": true, "use_system_proxy": true, "extra_root_ca_file": "/root/.ccr/ca-bundle.crt", "max_pages_per_site": 4, "max_depth": 1, "min_host_delay_ms": 3000, "pages_per_tick": 8}
J
set -x
"$B" --dir "$D" learn https://doc.rust-lang.org/book/ch04-01-what-is-ownership.html --catdb web --by cloud-test
timeout 200 "$B" --dir "$D" run
"$B" --dir "$D" learn https://doc.rust-lang.org/book/ch04-02-references-and-borrowing.html --catdb web --by second-requester
"$B" --dir "$D" status
"$B" --dir "$D" pages 1
./target/debug/nexus-catdb --db "$D/web.catdb" context "what are the ownership rules in rust" | head -c 1500
```
(run from the repository root after cargo build -p nexus-sitelearn -p nexus-catdb; outside this cloud environment drop use_system_proxy/extra_root_ca_file).
