// =============================================================================
// File: crates/nexus-runtime/tests/egress_surface_audit.rs
// @security NIST SP 800-53 SC-7 (boundary protection) / AU-6, CISA Secure-by-Design,
//           CWE-200 (exposure of information) / CWE-359 (privacy) / CWE-918 (SSRF surface)
// Purpose: Roadmap D12 "Zero-Telemetry Network-Socket Audit" (audit item #22, first half — the
//          property-based quantization drift bounds are the second half, PR #507). NEXUS is a
//          local-first engine: by default it opens NO outbound network socket, and network I/O
//          is confined to a small, named set of opt-in modules (the proxy upstreams, router9, the
//          swarm/P2P transport, site-learning fetch, hub lookup, the TLS provider). This test
//          FREEZES that network-I/O surface: it scans every `crates/*/src/**.rs` file and fails if
//          any file that is NOT on the reviewed allowlist uses a network-I/O constructor. A new
//          `reqwest`/`TcpStream`/`UdpSocket`/QUIC call therefore cannot reach a shipping build
//          without a reviewer adding the file to the allowlist here (and to
//          `docs/files/egress-allowlist.md` with a reason) — which is the enforcement point that
//          makes "zero telemetry by default" an auditable property rather than a promise.
//
// This is a DEVELOPMENT/CI regression gate, not product code. It reads source text only; it opens
// no socket itself. It is intentionally conservative (file granularity, substring match): a file
// that merely mentions one of the markers — even in a comment — counts as part of the surface, so
// the audit can never UNDER-report. The trade-off is that a new mention forces a one-line review,
// which is the intended friction. See `docs/files/egress-allowlist.md`.
//
// Inputs:  the workspace source tree (trusted developer input, read-only).
// Outputs: a pass/fail assertion; on failure it names the unexpected or stale files.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Substring markers for an outbound/listening network-I/O construction. Conservative by design:
/// matching any of these marks a file as part of the network surface. Kept in sync with the
/// seeding query documented in `docs/files/egress-allowlist.md`.
///
/// SECURITY (CWE-200/SC-7): these cover the HTTP clients (`reqwest`, `hyper`, `ureq`), raw TCP/UDP
/// (`std`/`tokio`), QUIC (`quinn`) and listeners. A telemetry beacon would have to use one of them,
/// so freezing the set of files that may name them freezes the egress surface.
const NET_IO_MARKERS: &[&str] = &[
    "reqwest::",
    "TcpStream::connect",
    "TcpListener::bind",
    "UdpSocket::",
    "hyper::Client",
    "hyper_util::",
    "ureq::",
    "tokio::net::Tcp",
    "tokio::net::Udp",
    "quinn::",
    // The workspace's own client helpers, so that a file cannot reach the network through them unseen.
    "nexus_tls::http_",
    "nexus_tls::local",
    "LocalClient",
    "RoutedClient",
    "local_agent(",
];

/// The reviewed set of `crates/*/src` files allowed to contain network I/O, workspace-relative with
/// forward slashes. EVERY entry is justified in `docs/files/egress-allowlist.md` (what it talks to
/// and why it is opt-in / local-only). Adding a file here is a security review step: do not add one
/// to silence the test without documenting it there. Keep this list sorted.
///
/// SECURITY (NIST SC-7, CM-3): this is the allow-list; an over-broad entry (e.g. a core inference
/// module) would defeat the audit, so additions must be scrutinised the same way a firewall rule is.
const ALLOWED_NET_IO_FILES: &[&str] = &[
    "crates/nexus-catdb/src/local_http.rs",
    "crates/nexus-catdb/src/model_summary.rs",
    "crates/nexus-catdb/src/notebook.rs",
    "crates/nexus-mesh/src/gossip.rs",
    "crates/nexus-p2p-core/src/account.rs",
    "crates/nexus-p2p-core/src/admin.rs",
    "crates/nexus-p2p-core/src/master_list.rs",
    "crates/nexus-p2p-core/src/tls.rs",
    "crates/nexus-p2p-profile/src/peer_account.rs",
    "crates/nexus-proxy/src/artex.rs",
    "crates/nexus-proxy/src/bin/nexus-artex.rs",
    "crates/nexus-proxy/src/decepticon.rs",
    "crates/nexus-proxy/src/engine_registry.rs",
    "crates/nexus-proxy/src/mcp_nx/browser.rs",
    "crates/nexus-proxy/src/mcp_nx/browser_agent.rs",
    "crates/nexus-proxy/src/offline.rs",
    "crates/nexus-proxy/src/routes/artex.rs",
    "crates/nexus-proxy/src/routes/chat.rs",
    "crates/nexus-proxy/src/routes/embed.rs",
    "crates/nexus-proxy/src/routes/inject.rs",
    "crates/nexus-proxy/src/routes/swarm.rs",
    "crates/nexus-proxy/src/routes/tags.rs",
    "crates/nexus-proxy/src/routes/tools.rs",
    "crates/nexus-proxy/src/server.rs",
    "crates/nexus-proxy/src/upstream.rs",
    "crates/nexus-router9/src/bin/nexus-router9.rs",
    "crates/nexus-router9/src/ollama.rs",
    "crates/nexus-router9/src/orchestra.rs",
    "crates/nexus-router9/src/server.rs",
    "crates/nexus-router9/src/upstream.rs",
    "crates/nexus-runtime/src/catdb_routes.rs",
    "crates/nexus-runtime/src/catdb_snapshot_routes.rs",
    "crates/nexus-runtime/src/fourth_mode_iii_v_closure.rs",
    "crates/nexus-runtime/src/fourth_mode_pcie.rs",
    "crates/nexus-runtime/src/fourth_mode_swe_audit.rs",
    "crates/nexus-runtime/src/fourth_mode_sweep_finish.rs",
    "crates/nexus-runtime/src/front_matter.rs",
    "crates/nexus-runtime/src/hub_lookup.rs",
    "crates/nexus-runtime/src/media_produce.rs",
    "crates/nexus-runtime/src/p2p_node_setup.rs",
    "crates/nexus-runtime/src/p2pg_stage.rs",
    "crates/nexus-runtime/src/p2pg_tls.rs",
    "crates/nexus-runtime/src/server.rs",
    "crates/nexus-runtime/src/share_hub.rs",
    "crates/nexus-runtime/src/share_ipfs.rs",
    "crates/nexus-runtime/src/telemetry_tail.rs",
    "crates/nexus-runtime/src/tool_share_connector.rs",
    "crates/nexus-runtime/src/xiv_layer.rs",
    "crates/nexus-sitelearn/src/fetch.rs",
    "crates/nexus-swarm/src/bin/nexus-stuns.rs",
    "crates/nexus-swarm/src/client.rs",
    "crates/nexus-swarm/src/discovery.rs",
    "crates/nexus-swarm/src/manager.rs",
    "crates/nexus-swarm/src/mdns_discovery.rs",
    "crates/nexus-swarm/src/relay.rs",
    "crates/nexus-swarm/src/responder.rs",
    "crates/nexus-swarm/src/transport.rs",
    "crates/nexus-tls/src/lib.rs",
    "crates/nexus-tls/src/local.rs",
];

/// Workspace root = two levels up from this crate's manifest dir (`crates/nexus-runtime`).
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/<crate>/.. -> workspace root")
        .to_path_buf()
}

/// Recursively collect `*.rs` files under `dir`. Pure std (no walkdir dependency).
fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The set of `crates/*/src` files that currently name a network-I/O marker, workspace-relative
/// with forward slashes.
fn current_net_io_surface(root: &Path) -> BTreeSet<String> {
    let mut surface = BTreeSet::new();
    let crates_dir = root.join("crates");
    let Ok(crate_entries) = fs::read_dir(&crates_dir) else {
        panic!("cannot read {}", crates_dir.display());
    };
    for crate_entry in crate_entries.flatten() {
        // Only the production `src/` tree of each crate — tests/, examples/, benches/ are dev code
        // and may legitimately open sockets; the shipping-build surface is `src/`.
        let src = crate_entry.path().join("src");
        if !src.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        collect_rs(&src, &mut files);
        for file in files {
            let Ok(text) = fs::read_to_string(&file) else {
                continue;
            };
            if NET_IO_MARKERS.iter().any(|m| text.contains(m)) {
                let rel = file
                    .strip_prefix(root)
                    .unwrap_or(&file)
                    .to_string_lossy()
                    .replace('\\', "/");
                surface.insert(rel);
            }
        }
    }
    surface
}

/// The zero-telemetry audit: the live network-I/O surface must equal the reviewed allowlist.
///
/// Fails in two directions (both require a human to update the allowlist with a reason):
/// - a file uses network I/O but is NOT allowlisted → a new, un-reviewed egress site (the thing
///   this gate exists to catch);
/// - an allowlisted file no longer uses network I/O → the allowlist is stale and must be pruned so
///   it keeps reflecting the true surface (NIST CM-3 configuration hygiene).
#[test]
fn network_io_surface_matches_reviewed_allowlist() {
    let root = workspace_root();
    let live = current_net_io_surface(&root);
    let allowed: BTreeSet<String> = ALLOWED_NET_IO_FILES.iter().map(|s| s.to_string()).collect();

    // Guard against an accidentally empty scan (wrong working dir) reporting a false "all clear".
    assert!(
        !live.is_empty(),
        "network-I/O scan found nothing under {} — the test is not reading the source tree",
        root.join("crates").display()
    );

    let unexpected: Vec<&String> = live.difference(&allowed).collect();
    let stale: Vec<&String> = allowed.difference(&live).collect();

    assert!(
        unexpected.is_empty(),
        "UN-AUDITED network I/O in {} file(s) — a shipping module gained an outbound/listening \
         socket without review. Review each for telemetry/SSRF (CWE-200/918), then add it to \
         ALLOWED_NET_IO_FILES and docs/files/egress-allowlist.md with a reason:\n  {}",
        unexpected.len(),
        unexpected
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );

    assert!(
        stale.is_empty(),
        "STALE allowlist entries ({}) no longer use network I/O — prune them from \
         ALLOWED_NET_IO_FILES and docs/files/egress-allowlist.md so the audit keeps reflecting the \
         real surface:\n  {}",
        stale.len(),
        stale
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

/// The allowlist itself must stay sorted and duplicate-free, so reviews produce clean diffs and a
/// file is never silently listed twice.
#[test]
fn allowlist_is_sorted_and_unique() {
    let mut sorted = ALLOWED_NET_IO_FILES.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted.as_slice(),
        ALLOWED_NET_IO_FILES,
        "ALLOWED_NET_IO_FILES must be sorted and free of duplicates"
    );
}
