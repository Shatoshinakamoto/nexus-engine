//! Persistent record of consumed plans, so a restarted worker still refuses a replayed Open (CWE-294).
//!
//! File format (same as the C++ `PlanLedger`, so the two workers can share a ledger path): one line per plan,
//! `gateway/plan_id/nonce_hex expires_s`. Bounded to `cap` unexpired entries (default 4096) and fail-closed when
//! full or when the file cannot be written.
//!
//! Security:
//! - CWE-294: consumed plans survive restarts; only still-valid plans can be replayed, so expired lines are dropped.
//! - CWE-662: rewrites go to `<path>.tmp` and are renamed over the ledger, so a crash leaves the old or the new
//!   file, never a partial one.
//! - CWE-732: files this process creates are owner-only (0600 on Unix): anyone who could edit the ledger could erase
//!   consumed plans and reopen a replay window.
//! - CWE-755 / CWE-770: write failures and a full ledger refuse the plan instead of serving it unrecorded.
//! - CWE-20: a corrupt ledger (bad line, line over 512 bytes) refuses to load.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;

use crate::error::{err, ErrorCode, Result};
use crate::plan::{replay_key, ExecutionPlan};

/// Default number of unexpired plans held.
pub const DEFAULT_CAP: usize = 4096;

/// The ledger. With an empty path it is in-memory only.
#[derive(Debug)]
pub struct PlanLedger {
    path: Option<PathBuf>,
    cap: usize,
    seen: BTreeMap<String, i64>,
}

fn open_owner_only(path: &std::path::Path, append: bool) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create(true);
    if append {
        o.append(true);
    } else {
        o.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600); // SECURITY: owner-only when created (CWE-732)
    }
    let f = o.open(path)?;
    // SECURITY: Windows has no mode bits; without this the ledger inherits its folder's ACL, and another local
    // account that can rewrite it could make a replayed plan look new (CWE-294, CWE-732). Fail if it cannot be set.
    #[cfg(windows)]
    crate::winacl::restrict_to_owner(path)?;
    Ok(f)
}

impl PlanLedger {
    /// A ledger at `path` (None = memory only) holding at most `cap` unexpired plans.
    pub fn new(path: Option<PathBuf>, cap: usize) -> Self {
        Self {
            path,
            cap,
            seen: BTreeMap::new(),
        }
    }

    /// Loads the file, dropping expired lines (and rewriting it when any were dropped). A missing file is empty.
    ///
    /// # Errors
    /// `InvalidArgument` for a corrupt file, `ResourceExhausted` when it holds more than `cap` live entries or the
    /// rewrite fails.
    pub fn load(&mut self, now_s: i64) -> Result<()> {
        self.seen.clear();
        let Some(path) = self.path.clone() else {
            return Ok(());
        };
        let f = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return err(ErrorCode::InvalidArgument, "ledger unreadable"),
        };
        let mut dropped = false;
        // SECURITY: each line is read with a bound (CWE-770): a line longer than 512 bytes is corrupt.
        let mut r = BufReader::new(f);
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = (&mut r)
                .take(514)
                .read_until(b'\n', &mut line)
                .map_err(|_| {
                    crate::P2pgError::new(ErrorCode::InvalidArgument, "ledger unreadable")
                })?;
            if n == 0 {
                break;
            }
            if line.last() == Some(&b'\n') {
                line.pop();
            } else if n >= 514 {
                return err(ErrorCode::InvalidArgument, "ledger corrupt");
            }
            if line.len() > 512 {
                return err(ErrorCode::InvalidArgument, "ledger corrupt");
            }
            let s = std::str::from_utf8(&line)
                .map_err(|_| crate::P2pgError::new(ErrorCode::InvalidArgument, "ledger corrupt"))?;
            let Some(sp) = s.rfind(' ') else {
                return err(ErrorCode::InvalidArgument, "ledger corrupt");
            };
            let exp: i64 = s[sp + 1..]
                .parse()
                .map_err(|_| crate::P2pgError::new(ErrorCode::InvalidArgument, "ledger corrupt"))?;
            if exp <= now_s {
                dropped = true; // expired plans can never be accepted again anyway
                continue;
            }
            if self.seen.len() >= self.cap {
                return err(ErrorCode::ResourceExhausted, "ledger full");
            }
            self.seen.insert(s[..sp].to_owned(), exp);
        }
        if dropped {
            self.compact()?;
        }
        Ok(())
    }

    fn compact(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let write = || -> std::io::Result<()> {
            let mut f = open_owner_only(&tmp, false)?;
            for (k, e) in &self.seen {
                writeln!(f, "{k} {e}")?;
            }
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        };
        // SECURITY: fail closed (CWE-755).
        write().map_err(|_| {
            crate::P2pgError::new(ErrorCode::ResourceExhausted, "ledger rewrite failed")
        })
    }

    /// True when `p` was consumed.
    pub fn contains(&self, p: &ExecutionPlan) -> bool {
        self.seen.contains_key(&replay_key(p))
    }

    /// Number of live entries.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Records `p` as consumed (expired entries are dropped first).
    ///
    /// # Errors
    /// `ResourceExhausted` when `cap` live entries remain or the file cannot be written: a plan that could not be
    /// recorded is never served (CWE-755).
    pub fn add(&mut self, p: &ExecutionPlan, now_s: i64) -> Result<()> {
        let before = self.seen.len();
        self.seen.retain(|_, e| *e > now_s);
        let dropped = self.seen.len() != before;
        if self.seen.len() >= self.cap {
            return err(ErrorCode::ResourceExhausted, "ledger full");
        }
        let k = replay_key(p);
        let Some(path) = self.path.clone() else {
            self.seen.insert(k, p.expires_at_s);
            return Ok(());
        };
        if dropped {
            self.seen.insert(k.clone(), p.expires_at_s);
            if let Err(e) = self.compact() {
                self.seen.remove(&k);
                return Err(e);
            }
            return Ok(());
        }
        let append = || -> std::io::Result<()> {
            let mut f = open_owner_only(&path, true)?;
            writeln!(f, "{k} {}", p.expires_at_s)?;
            f.sync_all()
        };
        append().map_err(|_| {
            crate::P2pgError::new(ErrorCode::ResourceExhausted, "ledger write failed")
        })?;
        self.seen.insert(k, p.expires_at_s);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(id: u64, exp: i64) -> ExecutionPlan {
        ExecutionPlan {
            plan_id: id,
            session_id: 1,
            model_name: String::new(),
            model_digest: String::new(),
            layer_count: 1,
            stages: vec![],
            gateway_id: "gw".into(),
            issued_at_s: 0,
            expires_at_s: exp,
            nonce: [id as u8; 16],
            signature: vec![],
        }
    }

    #[test]
    fn survives_restart_and_drops_expired() {
        let dir = std::env::temp_dir().join(format!("p2pg-ledger-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ledger");
        let _ = std::fs::remove_file(&path);
        let mut l = PlanLedger::new(Some(path.clone()), 2);
        l.load(100).unwrap();
        l.add(&plan(1, 200), 100).unwrap();
        l.add(&plan(2, 150), 100).unwrap();
        assert_eq!(
            l.add(&plan(3, 300), 100).unwrap_err().code,
            ErrorCode::ResourceExhausted
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // Windows: the ledger gets a protected owner-only DACL (no mode bits there).
        #[cfg(windows)]
        {
            let f = std::fs::File::open(&path).unwrap();
            assert!(crate::winacl::file_acl_ok(&f, true).unwrap());
        }
        let mut l2 = PlanLedger::new(Some(path.clone()), 2);
        l2.load(100).unwrap();
        assert!(l2.contains(&plan(1, 200)) && l2.contains(&plan(2, 150)));
        // At 160 plan 2 has expired: it is dropped and a new plan fits.
        l2.add(&plan(3, 300), 160).unwrap();
        let mut l3 = PlanLedger::new(Some(path.clone()), 2);
        l3.load(160).unwrap();
        assert_eq!(l3.len(), 2);
        std::fs::write(&path, "garbage\n").unwrap();
        assert_eq!(
            PlanLedger::new(Some(path), 2).load(0).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
