// =============================================================================
// File: crates/nexus-share/src/bin/nexus-share.rs
// Purpose: `nexus-share`, the command-line front of the community sharing hub core (plan rows CSH-1..CSH-7,
//          CSH-11 part 1): compute IPFS-compatible CIDs, pack + sign a share package, verify + install one,
//          describe a LoRA adapter, profile a model, and grade an adapter against a model.
//          Docs: docs/commands/nexus-share.md.
// Inputs / trust boundaries: command-line arguments (the local user); package files from anywhere (UNTRUSTED).
// Outputs: JSON on stdout; fixed error codes on stderr; exit 0 ok, 1 refused/failed, 2 usage.
// Security controls:
//   - CWE-732 / NIST SC-12: the publisher key is a PKCS#8 file created owner-only through nexus-pq-sign's
//     key_file helpers (0600 / owner-only DACL), checked private on every load; links refused (CWE-59).
//   - CWE-209 / CWE-532: errors are fixed codes; no key bytes or file contents are printed.
//   - No network access: fetching and seeding are separate rows (CSH-12, CSH-20).
// Dependencies: nexus-share, ring (Ed25519 PKCS#8), nexus-pq-sign (key files, ML-DSA-65).
// =============================================================================

use std::io::Write;
use std::path::{Path, PathBuf};

use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;

use nexus_pq_sign::hybrid::Policy;
use nexus_pq_sign::key_file;
use nexus_pq_sign::mldsa::{key_path_beside, PqSigningKey};
use nexus_share::fit::{grade, profile_model, Reports};
use nexus_share::kinds::Kind;
use nexus_share::lineage::{Lineage, Source};
use nexus_share::lora::{inspect_adapter, LoraCompat};
use nexus_share::manifest::verify_bytes;
use nexus_share::publish::{export_car, install, stage, InstallLimits, PackOptions};
use nexus_share::unixfs::{add_dir, add_file, NullSink};

const USAGE: &str = "usage:
  nexus-share cid PATH
  nexus-share pack SRC --out DIR --kind KIND --name NAME --version X.Y.Z --title TEXT --summary TEXT
                   --licence SPDX --key-dir DIR [--pq] [--category C]... [--tag T]... [--readme PATH]
                   [--apply-redaction] [--mature] [--parent CID] [--pointer-only --source-url URL]...
  nexus-share verify DIR [--require-pq]
  nexus-share install DIR --to NEWDIR [--require-pq] [--max-bytes N]
  nexus-share inspect-lora PATH
  nexus-share profile MODEL_PATH [--hash]
  nexus-share fit (--adapter PATH | --manifest FILE) --model PATH [--hash] [--lineage FILE]
                  [--reports-ok N --reports-fail N]";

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
            print_json(&serde_json::json!({
                "manifest_cid": v.manifest_cid.to_string(),
                "root_cid": s.root.to_string(),
                "publisher_key": v.publisher_key,
                "hybrid": v.pq_key_id.is_some(),
                "files": s.manifest.files.len(),
                "redacted": s.report.removed,
                "contains_scripts": s.manifest.labels.contains_scripts,
            }));
        }
        "verify" | "install" => {
            let dir = PathBuf::from(a.pos.first().unwrap_or_else(|| usage()));
            let mbytes =
                std::fs::read(dir.join("manifest.json")).unwrap_or_else(|_| fail("read_failed"));
            let car = std::fs::File::open(dir.join("content.car"))
                .unwrap_or_else(|_| fail("read_failed"));
            let mut lim = InstallLimits::default();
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
        _ => usage(),
    }
}
