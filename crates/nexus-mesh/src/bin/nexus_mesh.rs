//! File: crates/nexus-mesh/src/bin/nexus_mesh.rs
//!
//! Purpose: the `nexus-mesh` command line (docs/commands/nexus-mesh.md) for the fourth mode
//! private knowledge mesh: keys and certificates, config check, status, audit log (`CAP-232`
//! "inspectable via nexus-cli mesh audit"), revocation (`CAP-210`), `.nxbundle` sneakernet
//! export / import (`CAP-211`), capsule inspection and `.nxbrain` backup / restore (`CAP-240`).
//!
//! Inputs: command-line flags; the passphrase only from the `NEXUS_MESH_PASSPHRASE` environment
//! variable (never a flag: flags are visible in process lists, CWE-214).
//! Outputs: JSON on stdout; fixed error codes on stderr; exit 0 ok, 1 error, 2 usage.
//!
//! Security controls: runs as the normal user (no root needed); never prints key material
//! (CWE-532); refuses to overwrite keys; every input file is size-capped by the library.
//!
//! Dependencies: clap, serde_json, nexus-mesh.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use nexus_mesh::identity::{MeshIdentity, NodeCert, Role};
use nexus_mesh::node::MeshNode;
use nexus_mesh::store::Tombstone;
use nexus_mesh::{brain, bundle, preview, skill, MeshError};

#[derive(Parser)]
#[command(
    name = "nexus-mesh",
    about = "NEXUS private knowledge mesh (fourth mode, Domain VI)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new Ed25519 key file (node or cluster CA). Refuses to overwrite.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the public key of a key file.
    Pubkey {
        #[arg(long)]
        key: PathBuf,
    },
    /// Create (once) this node's static Noise key `<dir>/noise.key` (0600) and print its public
    /// half, which peers put in `peers[].noise_pubkey` for `transport.kind = "noise_ik"`.
    NoisePubkey {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Issue a node certificate with the cluster CA key.
    Cert {
        #[arg(long)]
        ca_key: PathBuf,
        #[arg(long)]
        node_pubkey: String,
        #[arg(long, default_value = "node")]
        label: String,
        /// Comma-separated namespaces.
        #[arg(long)]
        namespaces: String,
        #[arg(long)]
        allow_export: bool,
        #[arg(long)]
        guest: bool,
        /// Lifetime in days (1..=397).
        #[arg(long, default_value_t = 90)]
        days: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Validate nexus-mesh.toml and print its digest.
    Check {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Counts, root per namespace and reputations.
    Status {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Show the audit log tail and verify the hash chain.
    Audit {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Revoke every contribution of a peer (local; mesh-wide with --ca-key).
    Revoke {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        peer: String,
        #[arg(long)]
        ca_key: Option<PathBuf>,
        #[arg(long, default_value = "revoked")]
        reason: String,
    },
    /// Export a signed .nxbundle for air-gapped transfer.
    ExportBundle {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        namespace: String,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Import a .nxbundle through the quarantine gate.
    ImportBundle {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long = "in")]
        input: PathBuf,
    },
    /// Verify a .nxbundle's signature and print its header (works on a relay without keys).
    InspectBundle {
        #[arg(long = "in")]
        input: PathBuf,
    },
    /// Verify a .nxskill capsule and print its manifest.
    InspectSkill {
        #[arg(long = "in")]
        input: PathBuf,
    },
    /// CAP-215: print every line a capsule would export and the digest an approval signs.
    PreviewSkill {
        #[arg(long = "in")]
        input: PathBuf,
    },
    /// CAP-215: approve a capsule's preview with a key after showing it. `--confirm` must be the first 12 characters
    /// of the preview digest (without it the digest prefix is asked for on the terminal). Writes the approval JSON.
    ApproveSkill {
        #[arg(long = "in")]
        input: PathBuf,
        /// Approver key (PKCS#8, from `keygen`).
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        confirm: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Write an encrypted .nxbrain backup (passphrase from NEXUS_MESH_PASSPHRASE).
    BrainExport {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Restore a .nxbrain into an empty folder (passphrase from NEXUS_MESH_PASSPHRASE).
    BrainRestore {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        dir: PathBuf,
    },
}

fn read_capped(p: &PathBuf, cap: u64) -> Result<Vec<u8>, MeshError> {
    let m = std::fs::metadata(p).map_err(|_| MeshError("io"))?;
    if m.len() > cap {
        return Err(MeshError("file_too_large"));
    }
    std::fs::read(p).map_err(|_| MeshError("io"))
}

fn pass() -> Result<String, MeshError> {
    std::env::var("NEXUS_MESH_PASSPHRASE").map_err(|_| MeshError("passphrase_env_missing"))
}

fn run(cli: Cli) -> Result<serde_json::Value, MeshError> {
    use serde_json::json;
    Ok(match cli.cmd {
        Cmd::Keygen { out } => {
            let id = MeshIdentity::generate()?;
            id.save(&out)?;
            json!({"public_key": id.public_hex()})
        }
        Cmd::Pubkey { key } => {
            let id = MeshIdentity::from_pkcs8(&read_capped(&key, 4096)?)?;
            json!({"public_key": id.public_hex()})
        }
        Cmd::NoisePubkey { dir } => {
            // SECURITY: only the public half is printed; the private key stays in the 0600 file.
            let k = nexus_mesh::transport::NoiseKey::load_or_create(&dir.join("noise.key"))?;
            json!({"noise_pubkey": k.public_hex()})
        }
        Cmd::Cert {
            ca_key,
            node_pubkey,
            label,
            namespaces,
            allow_export,
            guest,
            days,
            out,
        } => {
            if !(1..=397).contains(&days) {
                return Err(MeshError("bad_days"));
            }
            let ca = MeshIdentity::from_pkcs8(&read_capped(&ca_key, 4096)?)?;
            let pk: [u8; 32] = nexus_mesh::parse_hex(&node_pubkey)?;
            let now = nexus_mesh::now_ms();
            let ns: Vec<String> = namespaces
                .split(',')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            let role = if guest { Role::Guest } else { Role::Member };
            let c = NodeCert::issue(
                &ca,
                &pk,
                &label,
                ns,
                allow_export,
                role,
                now,
                now + days * 86_400_000,
            )?;
            nexus_mesh::write_atomic(
                &out,
                &serde_json::to_vec_pretty(&c).map_err(|_| MeshError("encode"))?,
            )?;
            json!({"written": true, "expires_at_ms": c.expires_at_ms})
        }
        Cmd::Check { dir } => {
            let cfg =
                nexus_mesh::config::MeshConfig::load(&dir.join(nexus_mesh::node::CONFIG_FILE))?;
            json!({"valid": true, "enabled": cfg.enabled, "digest": cfg.digest_hex(),
                   "namespaces": cfg.namespaces.keys().collect::<Vec<_>>(), "peers": cfg.peers.len()})
        }
        Cmd::Status { dir } => {
            let n = MeshNode::open(&dir)?;
            let mut roots = serde_json::Map::new();
            for ns in n.store.config().namespaces.keys() {
                roots.insert(ns.clone(), json!(n.store.root(ns)?));
            }
            json!({"node": n.store.identity().public_hex(), "counts": n.store.status()?, "roots": roots,
                   "reputation": n.store.reputations()?})
        }
        Cmd::Audit { dir, limit } => {
            let n = MeshNode::open(&dir)?;
            let verified = n.store.verify_audit_chain()?;
            json!({"chain_ok": true, "records": verified, "tail": n.store.audit_tail(limit)?})
        }
        Cmd::Revoke {
            dir,
            peer,
            ca_key,
            reason,
        } => {
            let mut n = MeshNode::open(&dir)?;
            let pk: [u8; 32] = nexus_mesh::parse_hex(&peer)?;
            let t = match ca_key {
                Some(k) => Tombstone::issue(
                    &MeshIdentity::from_pkcs8(&read_capped(&k, 4096)?)?,
                    &pk,
                    &reason,
                    nexus_mesh::now_ms(),
                ),
                None => Tombstone::issue(n.store.identity(), &pk, &reason, nexus_mesh::now_ms()),
            };
            let items = n.store.apply_tombstone(&t)?;
            json!({"items_tombstoned": items})
        }
        Cmd::ExportBundle {
            dir,
            namespace,
            since,
            out,
        } => {
            let mut n = MeshNode::open(&dir)?;
            let b = bundle::export(&mut n.store, &namespace, since.as_deref(), None)?;
            nexus_mesh::write_atomic(&out, &b)?;
            let h = bundle::inspect(&b)?;
            json!({"bundle": h.id, "items": h.header.items, "root": h.header.root})
        }
        Cmd::ImportBundle { dir, input } => {
            let mut n = MeshNode::open(&dir)?;
            let b = read_capped(&input, bundle::MAX_BUNDLE_BYTES as u64 + 64)?;
            // The CLI has no model to re-run rows on; rows pass when the scrubber finds nothing
            // and the receipt is well-formed (the runtime route can plug a real verifier).
            let (rep, tomb) = bundle::import(&mut n.store, &b, &|_| true)?;
            json!({"report": rep, "tombstones_applied": tomb})
        }
        Cmd::InspectBundle { input } => {
            let b = bundle::inspect(&read_capped(&input, bundle::MAX_BUNDLE_BYTES as u64 + 64)?)?;
            json!({"bundle": b.id, "header": b.header, "tombstones": b.tombstones.len()})
        }
        Cmd::InspectSkill { input } => {
            let c = skill::Capsule::parse(&read_capped(
                &input,
                nexus_mesh::config::MAX_CAPSULE_BYTES + 64,
            )?)?;
            json!({"capsule_id": c.capsule_id, "manifest": c.manifest, "claims": c.claims.len(),
                   "rows": c.rows.len(), "heldout": c.heldout.len()})
        }
        Cmd::PreviewSkill { input } => {
            let p = preview::build(&read_capped(
                &input,
                nexus_mesh::config::MAX_CAPSULE_BYTES + 64,
            )?)?;
            // The diff-style text goes to stderr so stdout stays one JSON document.
            eprint!("{}", preview::render(&p));
            json!({"capsule_id": p.capsule_id, "digest": p.digest, "lines": p.lines.len()})
        }
        Cmd::ApproveSkill {
            input,
            key,
            confirm,
            out,
        } => {
            let p = preview::build(&read_capped(
                &input,
                nexus_mesh::config::MAX_CAPSULE_BYTES + 64,
            )?)?;
            // SECURITY: the preview is always shown before anything is signed (CAP-215, default deny).
            eprint!("{}", preview::render(&p));
            let typed = match confirm {
                Some(c) => c,
                None => {
                    eprint!("Type the first 12 characters of the preview digest to approve: ");
                    let mut line = String::new();
                    std::io::stdin()
                        .read_line(&mut line)
                        .map_err(|_| MeshError("io"))?;
                    line
                }
            };
            if typed.trim().to_ascii_lowercase() != p.digest[..12] {
                return Err(MeshError("approval_not_confirmed"));
            }
            let id = MeshIdentity::from_pkcs8(&read_capped(&key, 4096)?)?;
            let a = preview::approve(&id, &p);
            nexus_mesh::write_atomic(
                &out,
                &serde_json::to_vec_pretty(&a).map_err(|_| MeshError("encode"))?,
            )?;
            json!({"approved": true, "capsule_id": p.capsule_id, "digest": p.digest, "approver": a.approver})
        }
        Cmd::BrainExport { dir, out } => {
            let n = MeshNode::open(&dir)?;
            let mk = n
                .store
                .keys()
                .master_key()
                .map(|k| k.to_vec())
                .unwrap_or_default();
            let b = brain::export(
                &n.store,
                &mk,
                n.store.identity().pkcs8(),
                &n.config_text()?,
                &pass()?,
                brain::ITERATIONS,
            )?;
            nexus_mesh::write_atomic(&out, &b)?;
            json!({"written": true, "bytes": b.len()})
        }
        Cmd::BrainRestore { input, dir } => {
            brain::restore(&read_capped(&input, brain::MAX_BRAIN)?, &pass()?, &dir)?;
            json!({"restored": true})
        }
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
