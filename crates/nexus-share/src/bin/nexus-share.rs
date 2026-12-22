// =============================================================================
// File: crates/nexus-share/src/bin/nexus-share.rs
// Purpose: `nexus-share`, the command-line front of the community sharing hub core (plan rows CSH-1..CSH-7,
//          CSH-11 part 1): compute IPFS-compatible CIDs, pack + sign a share package, verify + install one,
//          describe a LoRA adapter, profile a model, and grade an adapter against a model; keep a local listing
//          index, search it, merge and export signed index snapshots, and show a README preview (CSH-8, CSH-9);
//          seed a package into a block store, fetch one from several block stores with per-block checks and
//          install it, sign provider leases and count availability (CSH-12, CSH-13); sign votes and "works
//          with" reports and tally them with the Wilson lower bound (CSH-25).
//          Docs: docs/commands/nexus-share.md.
// Inputs / trust boundaries: command-line arguments (the local user); package files from anywhere (UNTRUSTED).
// Outputs: JSON on stdout; fixed error codes on stderr; exit 0 ok, 1 refused/failed, 2 usage.
// Security controls:
//   - CWE-732 / NIST SC-12: the publisher key is a PKCS#8 file created owner-only through nexus-pq-sign's
//     key_file helpers (0600 / owner-only DACL), checked private on every load; links refused (CWE-59).
//   - CWE-209 / CWE-532: errors are fixed codes; no key bytes or file contents are printed.
//   - CWE-89 / CWE-74: search filters and text go to `index::Index`, which binds every value and quotes FTS words.
//   - CWE-345: snapshot entries are verified one by one; `--issuer` limits which curators are accepted.
//   - No network access: fetching and seeding are separate rows (CSH-12, CSH-20).
// Dependencies: nexus-share, ring (Ed25519 PKCS#8), nexus-pq-sign (key files, ML-DSA-65).
// =============================================================================

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;

use nexus_pq_sign::hybrid::Policy;
use nexus_pq_sign::key_file;
use nexus_pq_sign::mldsa::{key_path_beside, PqSigningKey};
use nexus_share::blocks::DiskBlocks;
use nexus_share::exchange::{fetch_from, serve, Access, BlockPeer, FetchLimits};
use nexus_share::fit::{grade, profile_model, Reports};
use nexus_share::index::{Index, Query, SortBy};
use nexus_share::kinds::Kind;
use nexus_share::lease::{availability, Lease, DEFAULT_DAYS};
use nexus_share::lineage::{Lineage, Source};
use nexus_share::lora::{inspect_adapter, LoraCompat};
use nexus_share::manifest::verify_bytes;
use nexus_share::manifest::Manifest;
use nexus_share::preview::preview;
use nexus_share::publish::now_utc;
use nexus_share::publish::{export_car, install, stage, PackOptions};
use nexus_share::snapshot;
use nexus_share::unixfs::{add_dir, add_file, NullSink};
use nexus_share::vote::{tally, Vote};

const USAGE: &str = "usage:
  nexus-share cid PATH
  nexus-share pack SRC --out DIR --kind KIND --name NAME --version X.Y.Z --title TEXT --summary TEXT
                   --licence SPDX --key-dir DIR [--pq] [--category C]... [--tag T]... [--readme PATH]
                   [--apply-redaction] [--keep-staged] [--mature] [--parent CID]
                   [--pointer-only --source-url URL]...
  nexus-share verify DIR [--require-pq]
  nexus-share install DIR --to NEWDIR [--require-pq] [--max-bytes N]
  nexus-share inspect-lora PATH
  nexus-share profile MODEL_PATH [--hash]
  nexus-share fit (--adapter PATH | --manifest FILE) --model PATH [--hash] [--lineage FILE]
                  [--reports-ok N --reports-fail N]
  nexus-share index-add MANIFEST... --index FILE [--require-pq]
  nexus-share index-merge PAGE... --index FILE [--issuer KEY]... [--require-pq]
  nexus-share search [TEXT] --index FILE [FILTERS]
  nexus-share index-scores SCORES_JSON --index FILE
  nexus-share show CID --index FILE
  nexus-share snapshot --index FILE --key-dir DIR --out NEWDIR [--pq] [FILTERS]
  nexus-share preview --manifest FILE --content DIR [--results BLOCK_MD]
  nexus-share seed PKGDIR --store DIR [--store-max-bytes N]
  nexus-share fetch --manifest FILE --store DIR --peer-store DIR... --to NEWDIR [--require-pq] [--max-bytes N]
  nexus-share lease --manifest FILE --key-dir DIR --out FILE [--days N] [--node HEX] [--pq]
  nexus-share availability --manifest FILE LEASE_FILE...
  nexus-share vote --manifest FILE --key-dir DIR --out FILE (--works | --broken) [--with LABEL] [--note TEXT] [--pq]
  nexus-share votes --manifest FILE VOTE_FILE...
  nexus-share away --manifest FILE... --key-dir DIR --out FILE [--days N] [--pq]
  nexus-share recruit --manifest FILE... [--lease FILE]... [--away FILE]... [--seeding CID]...
                      [--free-bytes N] [--max-item-bytes N] [--max-items N]
FILTERS: [--kind K] [--category C] [--tag T] [--licence SPDX] [--family F]... [--base SHA256]...
         [--fits-model PATH]... [--max-bytes N] [--publisher KEY]... [--pq-only] [--mature] [--latest]
         [--min-score N] [--type SIG [--min-type-score N]] [--bench-verified]
         [--sort newest|score|type|value] [--limit N] [--offset N]";

fn fail(code: &str) -> ! {
    let _ = writeln!(std::io::stderr(), "error: {code}");
    std::process::exit(1)
}

fn usage() -> ! {
    let _ = writeln!(std::io::stderr(), "{USAGE}");
    std::process::exit(2)
}

struct Args {
    pos: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

const SWITCHES: &[&str] = &[
    "--pq",
    "--apply-redaction",
    "--mature",
    "--pointer-only",
    "--require-pq",
    "--hash",
    "--pq-only",
    "--latest",
    "--keep-staged",
    "--bench-verified",
    "--works",
    "--broken",
];

impl Args {
    fn parse(raw: Vec<String>) -> Args {
        let mut a = Args {
            pos: vec![],
            flags: vec![],
        };
        let mut it = raw.into_iter();
        while let Some(x) = it.next() {
            if x.starts_with("--") {
                if SWITCHES.contains(&x.as_str()) {
                    a.flags.push((x, None));
                } else {
                    let v = it.next().unwrap_or_else(|| usage());
                    a.flags.push((x, Some(v)));
                }
            } else {
                a.pos.push(x);
            }
        }
        a
    }
    fn one(&self, k: &str) -> Option<String> {
        self.flags
            .iter()
            .rev()
            .find(|(f, _)| f == k)
            .and_then(|(_, v)| v.clone())
    }
    fn req(&self, k: &str) -> String {
        self.one(k).unwrap_or_else(|| usage())
    }
    fn many(&self, k: &str) -> Vec<String> {
        self.flags
            .iter()
            .filter(|(f, _)| f == k)
            .filter_map(|(_, v)| v.clone())
            .collect()
    }
    fn has(&self, k: &str) -> bool {
        self.flags.iter().any(|(f, _)| f == k)
    }
}

fn print_json(v: &serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// Loads the publisher's Ed25519 key from `<dir>/share-ed25519.pk8`, creating it owner-only on first use.
fn load_key(dir: &Path) -> Ed25519KeyPair {
    let existed = dir.exists();
    std::fs::create_dir_all(dir).unwrap_or_else(|_| fail("key-folder"));
    key_file::lock_new_dir(dir, existed).unwrap_or_else(|e| fail(&e));
    let path = dir.join("share-ed25519.pk8");
    match std::fs::symlink_metadata(&path) {
        Ok(m) => {
            // SECURITY: a small regular file that only this account can read (CWE-59, CWE-732).
            if !m.is_file() || m.len() > 4096 {
                fail("key-unreadable");
            }
            key_file::check_private(&path).unwrap_or_else(|e| fail(&e));
            let b = std::fs::read(&path).unwrap_or_else(|_| fail("key-unreadable"));
            Ed25519KeyPair::from_pkcs8(&b).unwrap_or_else(|_| fail("key-malformed"))
        }
        Err(_) => {
            let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap_or_else(|_| fail("key-generation"));
            let mut f = key_file::create_private(&path).unwrap_or_else(|e| fail(&e));
            f.write_all(pk.as_ref())
                .unwrap_or_else(|_| fail("key-write-failed"));
            f.sync_all().unwrap_or_else(|_| fail("key-write-failed"));
            Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap_or_else(|_| fail("key-malformed"))
        }
    }
}

fn policy(a: &Args) -> Policy {
    let mut p = Policy::from_env();
    if a.has("--require-pq") {
        p.require_pq = true;
    }
    p
}

/// Builds a search query from the command-line filters.
fn query(a: &Args, text: Option<String>) -> Query {
    let num = |k: &str| {
        a.one(k)
            .map(|v| v.parse::<u32>().unwrap_or_else(|_| usage()))
    };
    let mut q = Query {
        text,
        kind: a
            .one("--kind")
            .map(|k| Kind::parse(&k).unwrap_or_else(|| fail("bad_kind"))),
        category: a.one("--category"),
        tag: a.one("--tag"),
        licence: a.one("--licence"),
        families: a.many("--family"),
        base_sha256: a.many("--base"),
        max_bytes: a
            .one("--max-bytes")
            .map(|v| v.parse().unwrap_or_else(|_| usage())),
        publishers: a.many("--publisher"),
        pq_only: a.has("--pq-only"),
        include_mature: a.has("--mature"),
        latest_only: a.has("--latest"),
        // Benchmark score filters (NBS-26); the index range-checks them again.
        min_universal: num("--min-score"),
        score_type: a.one("--type"),
        min_type_score: num("--min-type-score"),
        bench_verified: a.has("--bench-verified"),
        sort: match a.one("--sort").as_deref() {
            None | Some("newest") => SortBy::Newest,
            Some("score") => SortBy::Universal,
            Some("type") => SortBy::TypeScore,
            Some("value") => SortBy::Value,
            Some(_) => fail("bad_sort"),
        },
        limit: num("--limit").unwrap_or(50),
        offset: num("--offset").unwrap_or(0),
    };
    // "Fits my models": the family and exact digest of each local model.
    for m in a.many("--fits-model") {
        let pr = profile_model(Path::new(&m), true).unwrap_or_else(|e| fail(&e));
        if let Some(f) = pr.family {
            q.families.push(f);
        }
        if let Some(s) = pr.sha256 {
            q.base_sha256.push(s);
        }
    }
    q
}

/// Default seeding cap (plan decision CSH-D3): 20 GB.
const DEFAULT_STORE_BYTES: u64 = 20_000_000_000;

fn open_store(dir: &str, a: &Args) -> DiskBlocks {
    let max = a
        .one("--store-max-bytes")
        .map(|v| v.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(DEFAULT_STORE_BYTES);
    DiskBlocks::open(Path::new(dir), max).unwrap_or_else(|e| fail(&e))
}

/// Another local block store acting as a peer (stands in for a swarm session; same protocol bytes).
struct LocalPeer {
    name: String,
    store: DiskBlocks,
}

impl BlockPeer for LocalPeer {
    fn name(&self) -> String {
        self.name.clone()
    }
    fn request(&self, req: &[u8]) -> Result<Vec<u8>, String> {
        Ok(serve(&self.store, req, Access::Allow))
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn open_index(a: &Args) -> Index {
    Index::open(Path::new(&a.req("--index"))).unwrap_or_else(|e| fail(&e))
}

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = raw.first().cloned() else {
        usage()
    };
    let a = Args::parse(raw[1..].to_vec());
    match cmd.as_str() {
        "cid" => {
            let p = PathBuf::from(a.pos.first().unwrap_or_else(|| usage()));
            let b = if p.is_dir() {
                add_dir(&p, &mut NullSink)
            } else {
                std::fs::File::open(&p)
                    .map_err(|_| "read_failed".to_string())
                    .and_then(|f| add_file(f, &mut NullSink))
            }
            .unwrap_or_else(|e| fail(&e));
            print_json(
                &serde_json::json!({"cid": b.cid.to_string(), "bytes": b.filesize, "tsize": b.tsize}),
            );
        }
        "pack" => {
            let src = PathBuf::from(a.pos.first().unwrap_or_else(|| usage()));
            let out = PathBuf::from(a.req("--out"));
            if out.exists() {
                fail("out_exists");
            }
            let kind = Kind::parse(&a.req("--kind")).unwrap_or_else(|| fail("bad_kind"));
            let o = PackOptions {
                kind,
                name: a.req("--name"),
                version: a.req("--version"),
                title: a.req("--title"),
                summary: a.req("--summary"),
                licence: a.req("--licence"),
                categories: a.many("--category"),
                tags: a.many("--tag"),
                readme: a.one("--readme"),
                publisher: None,
                parent: a.one("--parent"),
                pointer_only: a.has("--pointer-only"),
                source_urls: a.many("--source-url"),
                mature: a.has("--mature"),
                apply_redaction: a.has("--apply-redaction"),
                created_at: String::new(),
            };
            let key_dir = PathBuf::from(a.req("--key-dir"));
            let key = load_key(&key_dir);
            let pq = a.has("--pq").then(|| {
                PqSigningKey::load_or_create_at(&key_path_beside(
                    &key_dir.join("share-ed25519.pk8"),
                ))
                .unwrap_or_else(|e| fail(&e))
            });
            std::fs::create_dir_all(&out).unwrap_or_else(|_| fail("write_failed"));
            let staging = out.join("content");
            let mut s = stage(&src, &staging, &o).unwrap_or_else(|e| {
                let _ = std::fs::remove_dir_all(&out);
                fail(&e)
            });
            let bytes = s
                .manifest
                .sign(&key, pq.as_ref())
                .unwrap_or_else(|e| fail(&e));
            std::fs::write(out.join("manifest.json"), &bytes)
                .unwrap_or_else(|_| fail("write_failed"));
            std::fs::write(out.join("redaction-report.json"), &s.report_json)
                .unwrap_or_else(|_| fail("write_failed"));
            export_car(&staging, &s.root, &out.join("content.car")).unwrap_or_else(|e| fail(&e));
            let v = verify_bytes(&bytes, Policy::default()).unwrap_or_else(|e| fail(&e));
            // The staged copy is unsigned working data; only manifest.json + content.car are the package. Keep it
            // only when asked (to review a redacted copy), so nobody mistakes it for verified content (PC finding
            // CSH-PC-1, 2026-12-21).
            let keep = a.has("--keep-staged");
            if !keep {
                std::fs::remove_dir_all(&staging).unwrap_or_else(|_| fail("write_failed"));
            }
            print_json(&serde_json::json!({
                "manifest_cid": v.manifest_cid.to_string(),
                "root_cid": s.root.to_string(),
                "publisher_key": v.publisher_key,
                "hybrid": v.pq_key_id.is_some(),
                "files": s.manifest.files.len(),
                "redacted": s.report.removed,
                "contains_scripts": s.manifest.labels.contains_scripts,
                "staged_copy": keep.then(|| staging.display().to_string()),
            }));
        }
        "verify" | "install" => {
            let dir = PathBuf::from(a.pos.first().unwrap_or_else(|| usage()));
            let mbytes =
                std::fs::read(dir.join("manifest.json")).unwrap_or_else(|_| fail("read_failed"));
            let car = std::fs::File::open(dir.join("content.car"))
                .unwrap_or_else(|_| fail("read_failed"));
            // CSH-22: limits sized from the signed file sizes (large models fetch without guessing).
            let pre = verify_bytes(&mbytes, policy(&a)).unwrap_or_else(|e| fail(&e));
            let mut lim = nexus_share::licence::limits_for(&pre.manifest);
            if let Some(m) = a.one("--max-bytes") {
                lim.max_total_bytes = m.parse().unwrap_or_else(|_| usage());
                lim.max_blocks =
                    usize::try_from(lim.max_total_bytes / 1024 + 1024).unwrap_or(usize::MAX);
            }
            let (to, keep) = if cmd == "install" {
                (PathBuf::from(a.req("--to")), true)
            } else {
                let t =
                    std::env::temp_dir().join(format!("nexus-share-verify-{}", std::process::id()));
                (t, false)
            };
            let v = install(&mbytes, car, &to, policy(&a), lim).unwrap_or_else(|e| fail(&e));
            if !keep {
                let _ = std::fs::remove_dir_all(&to);
            }
            print_json(&serde_json::json!({
                "ok": true,
                "kind": v.manifest.kind.as_str(),
                "name": v.manifest.name,
                "version": v.manifest.version,
                "publisher_key": v.publisher_key,
                "hybrid": v.pq_key_id.is_some(),
                "manifest_cid": v.manifest_cid.to_string(),
                "installed_to": if keep { Some(to.display().to_string()) } else { None },
            }));
        }
        "inspect-lora" => {
            let p = PathBuf::from(a.pos.first().unwrap_or_else(|| usage()));
            let c = inspect_adapter(&p).unwrap_or_else(|e| fail(&e));
            print_json(&serde_json::to_value(c).unwrap_or_default());
        }
        "profile" => {
            let p = PathBuf::from(a.pos.first().unwrap_or_else(|| usage()));
            let pr = profile_model(&p, a.has("--hash")).unwrap_or_else(|e| fail(&e));
            print_json(&serde_json::json!({
                "format": pr.format, "sha256": pr.sha256, "name": pr.name, "architecture": pr.architecture,
                "family": pr.family, "layers": pr.layers.len(), "compat": pr.to_compat(),
            }));
        }
        "fit" => {
            let adapter: LoraCompat = if let Some(m) = a.one("--manifest") {
                let b = std::fs::read(m).unwrap_or_else(|_| fail("read_failed"));
                let v = verify_bytes(&b, policy(&a)).unwrap_or_else(|e| fail(&e));
                if v.manifest.kind != Kind::Lora {
                    fail("not_a_lora_manifest");
                }
                serde_json::from_value(v.manifest.compat.unwrap_or_default())
                    .unwrap_or_else(|_| fail("bad_compat"))
            } else {
                inspect_adapter(Path::new(&a.req("--adapter"))).unwrap_or_else(|e| fail(&e))
            };
            let model = profile_model(Path::new(&a.req("--model")), a.has("--hash"))
                .unwrap_or_else(|e| fail(&e));
            let lineage = match a.one("--lineage") {
                Some(f) => Lineage::from_json(
                    &std::fs::read_to_string(f).unwrap_or_else(|_| fail("read_failed")),
                )
                .unwrap_or_else(|e| fail(&e)),
                None => Lineage::default(),
            };
            let reports = a.one("--reports-ok").map(|ok| Reports {
                ok: ok.parse().unwrap_or_else(|_| usage()),
                fail: a
                    .one("--reports-fail")
                    .map(|f| f.parse().unwrap_or_else(|_| usage()))
                    .unwrap_or(0),
            });
            // Publisher-asserted lineage edges do not count for "same weights" from the command line.
            let f = grade(&adapter, &model, &lineage, reports, |s| {
                !matches!(s, Source::Publisher(_))
            });
            print_json(&serde_json::to_value(f).unwrap_or_default());
        }
        "index-add" => {
            let mut ix = open_index(&a);
            let now = now_utc();
            let mut out = Vec::new();
            for f in &a.pos {
                let b = std::fs::read(f).unwrap_or_else(|_| fail("read_failed"));
                let r = ix.add(&b, policy(&a), &now);
                out.push(match r {
                    Ok(x) => serde_json::to_value(x).unwrap_or_default(),
                    Err(e) => serde_json::json!({"result": "rejected", "error": e}),
                });
            }
            print_json(&serde_json::Value::Array(out));
        }
        "index-merge" => {
            let mut ix = open_index(&a);
            let issuers = a.many("--issuer");
            let trusted = (!issuers.is_empty()).then_some(issuers.as_slice());
            let now = now_utc();
            let mut out = Vec::new();
            for f in &a.pos {
                let b = std::fs::read(f).unwrap_or_else(|_| fail("read_failed"));
                let rep = ix
                    .merge_snapshot(&b, policy(&a), trusted, &now)
                    .unwrap_or_else(|e| fail(&e));
                out.push(serde_json::to_value(rep).unwrap_or_default());
            }
            print_json(&serde_json::Value::Array(out));
        }
        "index-scores" => {
            // NBS-26: load a `nexus-bench export` scores file (a full snapshot; replaces earlier scores).
            let mut ix = open_index(&a);
            let f = a.pos.first().unwrap_or_else(|| usage());
            // SECURITY: size cap before reading the whole file (CWE-400).
            let len = std::fs::metadata(f)
                .map(|m| m.len())
                .unwrap_or_else(|_| fail("read_failed"));
            if len > 256 * 1024 * 1024 {
                fail("scores_too_large");
            }
            let b = std::fs::read(f).unwrap_or_else(|_| fail("read_failed"));
            let r = ix.set_scores(&b).unwrap_or_else(|e| fail(&e));
            print_json(&serde_json::to_value(r).unwrap_or_default());
        }
        "search" => {
            let ix = open_index(&a);
            let q = query(&a, (!a.pos.is_empty()).then(|| a.pos.join(" ")));
            let r = ix.search(&q).unwrap_or_else(|e| fail(&e));
            print_json(&serde_json::to_value(r).unwrap_or_default());
        }
        "show" => {
            let ix = open_index(&a);
            let cid = a.pos.first().unwrap_or_else(|| usage());
            let b = ix
                .manifest(cid)
                .unwrap_or_else(|e| fail(&e))
                .unwrap_or_else(|| fail("not_found"));
            let v: serde_json::Value =
                serde_json::from_slice(&b).unwrap_or_else(|_| fail("bad_json"));
            print_json(&v);
        }
        "snapshot" => {
            let ix = open_index(&a);
            let out = PathBuf::from(a.req("--out"));
            if out.exists() {
                fail("out_exists");
            }
            let mut q = query(&a, None);
            q.limit = 0;
            let ms = ix.export_manifests(&q).unwrap_or_else(|e| fail(&e));
            let key_dir = PathBuf::from(a.req("--key-dir"));
            let key = load_key(&key_dir);
            let pq = a.has("--pq").then(|| {
                PqSigningKey::load_or_create_at(&key_path_beside(
                    &key_dir.join("share-ed25519.pk8"),
                ))
                .unwrap_or_else(|e| fail(&e))
            });
            let pages =
                snapshot::export(&ms, &now_utc(), &key, pq.as_ref()).unwrap_or_else(|e| fail(&e));
            std::fs::create_dir_all(&out).unwrap_or_else(|_| fail("write_failed"));
            for (i, p) in pages.iter().enumerate() {
                std::fs::write(out.join(format!("page-{:04}.json", i + 1)), p)
                    .unwrap_or_else(|_| fail("write_failed"));
            }
            print_json(&serde_json::json!({"pages": pages.len(), "entries": ms.len()}));
        }
        "preview" => {
            let b = std::fs::read(a.req("--manifest")).unwrap_or_else(|_| fail("read_failed"));
            let v = verify_bytes(&b, policy(&a)).unwrap_or_else(|e| fail(&e));
            let m: &Manifest = &v.manifest;
            let mut p = preview(m, Path::new(&a.req("--content"))).unwrap_or_else(|e| fail(&e));
            // NBS-25: the network's results block (from this node's `nexus-bench block`), when given.
            if let Some(f) = a.one("--results") {
                let mut b = Vec::new();
                std::fs::File::open(&f)
                    .unwrap_or_else(|_| fail("read_failed"))
                    // SECURITY: read at most one byte past the cap so oversize is detected (CWE-400).
                    .take(nexus_share::preview::MAX_RESULTS as u64 + 1)
                    .read_to_end(&mut b)
                    .unwrap_or_else(|_| fail("read_failed"));
                let block = String::from_utf8(b).unwrap_or_else(|_| fail("not_utf8"));
                p.markdown = nexus_share::preview::with_results(&p.markdown, &block)
                    .unwrap_or_else(|e| fail(&e));
            }
            print_json(&serde_json::to_value(p).unwrap_or_default());
        }
        "seed" => {
            let dir = PathBuf::from(a.pos.first().unwrap_or_else(|| usage()));
            // SECURITY / licence (CSH-22): only verified packages whose licence allows full copies are served.
            let mbytes =
                std::fs::read(dir.join("manifest.json")).unwrap_or_else(|_| fail("read_failed"));
            let v = verify_bytes(&mbytes, policy(&a)).unwrap_or_else(|e| fail(&e));
            nexus_share::licence::may_seed(&v.manifest).unwrap_or_else(|e| fail(&e));
            let store = open_store(&a.req("--store"), &a);
            let car = std::fs::File::open(dir.join("content.car"))
                .unwrap_or_else(|_| fail("read_failed"));
            let (root, n) = nexus_share::blocks::seed_car(
                &store,
                std::io::BufReader::new(car),
                nexus_share::car::ReadLimits {
                    max_total_bytes: DEFAULT_STORE_BYTES,
                    max_blocks: 1 << 24,
                },
            )
            .unwrap_or_else(|e| fail(&e));
            print_json(
                &serde_json::json!({"root_cid": root.to_string(), "blocks": n,
                "store_bytes": store.used_bytes()}),
            );
        }
        "fetch" => {
            let mbytes = std::fs::read(a.req("--manifest")).unwrap_or_else(|_| fail("read_failed"));
            let v = verify_bytes(&mbytes, policy(&a)).unwrap_or_else(|e| fail(&e));
            let root = nexus_share::cid::Cid::parse(&v.manifest.root_cid)
                .unwrap_or_else(|_| fail("bad_cid"));
            let mine = open_store(&a.req("--store"), &a);
            let peers: Vec<LocalPeer> = a
                .many("--peer-store")
                .into_iter()
                .enumerate()
                .map(|(i, d)| LocalPeer {
                    name: format!("peer-{}", i + 1),
                    // SECURITY: a peer store is opened read-mostly with a zero write cap.
                    store: DiskBlocks::open(Path::new(&d), 0).unwrap_or_else(|e| fail(&e)),
                })
                .collect();
            if peers.is_empty() {
                usage();
            }
            let refs: Vec<&dyn BlockPeer> = peers.iter().map(|p| p as &dyn BlockPeer).collect();
            // CSH-22: limits sized from the signed file sizes (large models fetch without guessing).
            let mut lim = nexus_share::licence::limits_for(&v.manifest);
            if let Some(m) = a.one("--max-bytes") {
                lim.max_total_bytes = m.parse().unwrap_or_else(|_| usage());
                lim.max_blocks =
                    usize::try_from(lim.max_total_bytes / 1024 + 1024).unwrap_or(usize::MAX);
            }
            let rep = fetch_from(
                &mine,
                root,
                &refs,
                FetchLimits {
                    max_total_bytes: lim.max_total_bytes,
                    max_blocks: lim.max_blocks,
                    per_peer: 8,
                },
            )
            .unwrap_or_else(|e| fail(&e));
            let to = PathBuf::from(a.req("--to"));
            nexus_share::publish::install_from_blocks(&mbytes, &mine, &to, policy(&a), lim)
                .unwrap_or_else(|e| fail(&e));
            print_json(
                &serde_json::json!({"ok": true, "fetch": rep, "installed_to": to.display().to_string()}),
            );
        }
        "lease" => {
            let mbytes = std::fs::read(a.req("--manifest")).unwrap_or_else(|_| fail("read_failed"));
            let v = verify_bytes(&mbytes, policy(&a)).unwrap_or_else(|e| fail(&e));
            let root = nexus_share::cid::Cid::parse(&v.manifest.root_cid)
                .unwrap_or_else(|_| fail("bad_cid"));
            let days = a
                .one("--days")
                .map(|d| d.parse().unwrap_or_else(|_| usage()))
                .unwrap_or(DEFAULT_DAYS);
            let key_dir = PathBuf::from(a.req("--key-dir"));
            let key = load_key(&key_dir);
            let pq = a.has("--pq").then(|| {
                PqSigningKey::load_or_create_at(&key_path_beside(
                    &key_dir.join("share-ed25519.pk8"),
                ))
                .unwrap_or_else(|e| fail(&e))
            });
            let now = now_secs();
            let b = Lease::new(&v.manifest_cid, &root, a.one("--node"), now, days)
                .sign(&key, pq.as_ref(), now)
                .unwrap_or_else(|e| fail(&e));
            let out = PathBuf::from(a.req("--out"));
            if out.exists() {
                fail("out_exists");
            }
            std::fs::write(&out, &b).unwrap_or_else(|_| fail("write_failed"));
            print_json(&serde_json::json!({"ok": true, "days": days.clamp(1, 30)}));
        }
        "availability" => {
            let mbytes = std::fs::read(a.req("--manifest")).unwrap_or_else(|_| fail("read_failed"));
            let v = verify_bytes(&mbytes, policy(&a)).unwrap_or_else(|e| fail(&e));
            let now = now_secs();
            let mut leases = Vec::new();
            let mut rejected = 0u32;
            for f in &a.pos {
                let b = std::fs::read(f).unwrap_or_else(|_| fail("read_failed"));
                match nexus_share::lease::verify(&b, policy(&a), now) {
                    // SECURITY: only leases for exactly this listing and content count.
                    Ok(l)
                        if l.lease.manifest_cid == v.manifest_cid.to_string()
                            && l.lease.root_cid == v.manifest.root_cid =>
                    {
                        leases.push(l)
                    }
                    _ => rejected += 1,
                }
            }
            let av = availability(&leases, &v.publisher_key, now);
            print_json(&serde_json::json!({"availability": av, "rejected": rejected}));
        }
        "vote" => {
            let mbytes = std::fs::read(a.req("--manifest")).unwrap_or_else(|_| fail("read_failed"));
            // SECURITY: only a verified manifest can be voted on, so the vote names a real item version (CWE-345).
            let v = verify_bytes(&mbytes, policy(&a)).unwrap_or_else(|e| fail(&e));
            let works = match (a.has("--works"), a.has("--broken")) {
                (true, false) => true,
                (false, true) => false,
                _ => usage(),
            };
            let key_dir = PathBuf::from(a.req("--key-dir"));
            let key = load_key(&key_dir);
            let pq = a.has("--pq").then(|| {
                PqSigningKey::load_or_create_at(&key_path_beside(
                    &key_dir.join("share-ed25519.pk8"),
                ))
                .unwrap_or_else(|e| fail(&e))
            });
            let now = now_secs();
            // SECURITY: `with` and `note` are checked inside sign (allow-list, no control characters; CWE-20/117).
            let b = Vote::new(
                &v.manifest_cid,
                works,
                a.one("--with"),
                a.one("--note"),
                now,
            )
            .sign(&key, pq.as_ref(), now)
            .unwrap_or_else(|e| fail(&e));
            let out = PathBuf::from(a.req("--out"));
            if out.exists() {
                fail("out_exists");
            }
            std::fs::write(&out, &b).unwrap_or_else(|_| fail("write_failed"));
            print_json(
                &serde_json::json!({"ok": true, "verdict": if works { "works" } else { "broken" }}),
            );
        }
        "votes" => {
            let mbytes = std::fs::read(a.req("--manifest")).unwrap_or_else(|_| fail("read_failed"));
            let v = verify_bytes(&mbytes, policy(&a)).unwrap_or_else(|e| fail(&e));
            let now = now_secs();
            let cid = v.manifest_cid.to_string();
            let mut votes = Vec::new();
            let mut rejected = 0u32;
            for f in &a.pos {
                let b = std::fs::read(f).unwrap_or_else(|_| fail("read_failed"));
                match nexus_share::vote::verify(&b, policy(&a), now) {
                    // SECURITY: only votes for exactly this item version count.
                    Ok(x) if x.vote.manifest_cid == cid => votes.push(x),
                    _ => rejected += 1,
                }
            }
            let t = tally(&votes, &cid, &v.publisher_key);
            print_json(&serde_json::json!({"tally": t, "rejected": rejected}));
        }
        "away" => {
            // CSH-13 publisher-away mode: "keep my items up for N days", only for the signer's own listings.
            let key_dir = PathBuf::from(a.req("--key-dir"));
            let key = load_key(&key_dir);
            let me = hex::encode(ring::signature::KeyPair::public_key(&key).as_ref());
            let mut cids = Vec::new();
            for f in a.many("--manifest") {
                let b = std::fs::read(&f).unwrap_or_else(|_| fail("read_failed"));
                let v = verify_bytes(&b, policy(&a)).unwrap_or_else(|e| fail(&e));
                // SECURITY: nobody can ask others to host someone else's listings (CWE-345).
                if v.publisher_key != me {
                    fail("not_your_listing");
                }
                cids.push(v.manifest_cid);
            }
            if cids.is_empty() {
                usage();
            }
            let pq = a.has("--pq").then(|| {
                PqSigningKey::load_or_create_at(&key_path_beside(
                    &key_dir.join("share-ed25519.pk8"),
                ))
                .unwrap_or_else(|e| fail(&e))
            });
            let days = a
                .one("--days")
                .map(|d| d.parse().unwrap_or_else(|_| usage()))
                .unwrap_or(nexus_share::lease::MAX_DAYS);
            let now = now_secs();
            let b = nexus_share::recruit::Away::new(&cids, now, days)
                .sign(&key, pq.as_ref(), now)
                .unwrap_or_else(|e| fail(&e));
            let out = PathBuf::from(a.req("--out"));
            if out.exists() {
                fail("out_exists");
            }
            std::fs::write(&out, &b).unwrap_or_else(|_| fail("write_failed"));
            print_json(
                &serde_json::json!({"ok": true, "items": cids.len(), "days": days.clamp(1, 30)}),
            );
        }
        "recruit" => {
            // CSH-13 recruit action: which followed items this node should take a lease on.
            let now = now_secs();
            let num = |k: &str, d: u64| {
                a.one(k)
                    .map(|v| v.parse().unwrap_or_else(|_| usage()))
                    .unwrap_or(d)
            };
            let budget = nexus_share::recruit::Budget {
                free_bytes: num("--free-bytes", 20_000_000_000),
                max_item_bytes: num("--max-item-bytes", 4 << 30),
                max_items: usize::try_from(num("--max-items", 3)).unwrap_or(3).min(100),
            };
            let mut leases = Vec::new();
            for f in a.many("--lease") {
                let b = std::fs::read(&f).unwrap_or_else(|_| fail("read_failed"));
                if let Ok(l) = nexus_share::lease::verify(&b, policy(&a), now) {
                    leases.push(l);
                }
            }
            let mut away = Vec::new();
            for f in a.many("--away") {
                let b = std::fs::read(&f).unwrap_or_else(|_| fail("read_failed"));
                if let Ok(x) = nexus_share::recruit::verify_away(&b, policy(&a), now) {
                    away.push(x);
                }
            }
            let seeding = a.many("--seeding");
            let mut cands = Vec::new();
            for f in a.many("--manifest") {
                let b = std::fs::read(&f).unwrap_or_else(|_| fail("read_failed"));
                let v = verify_bytes(&b, policy(&a)).unwrap_or_else(|e| fail(&e));
                let mc = v.manifest_cid.to_string();
                cands.push(nexus_share::recruit::Candidate {
                    manifest_cid: mc.clone(),
                    publisher_key: v.publisher_key.clone(),
                    bytes: v.manifest.files.iter().map(|x| x.bytes).sum(),
                    seedable: nexus_share::licence::may_seed(&v.manifest).is_ok(),
                    followed: true,
                    seeding: seeding.contains(&mc),
                    // SECURITY: only leases for exactly this listing and content count.
                    leases: leases
                        .iter()
                        .filter(|l| {
                            l.lease.manifest_cid == mc && l.lease.root_cid == v.manifest.root_cid
                        })
                        .cloned()
                        .collect(),
                });
            }
            let picks = nexus_share::recruit::pick(&cands, &away, budget, now);
            print_json(&serde_json::json!({"picks": picks, "considered": cands.len()}));
        }
        _ => usage(),
    }
}
