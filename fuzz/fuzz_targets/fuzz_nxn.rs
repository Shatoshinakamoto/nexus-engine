//! Fuzz target: `.nxn` v1 profile files (NNS-6 gate profiles, OGEC-13 efferent profiles).
//!
//! Mode 0 (first byte even) feeds the raw bytes to both readers, with no trusted key and with the throwaway key
//! trusted: this covers the size cap, header, CRC, section table, digests and signature checks.
//! Mode 1 (first byte odd) signs fuzzer-chosen flags and section bodies with a throwaway key (never a user key) via
//! `nxn::build_sections`, so the checks AFTER the signature run too: flag / section agreement, the thresholds
//! decoder (layer-count cap, exact length, reserved bytes, suggestion and gate ranges) and the efferent record.
//! Every call must return `Ok` or a `Refusal`, never panic, hang or allocate from an unchecked length
//! (CWE-20, CWE-400, CWE-345).

#![no_main]

use std::collections::BTreeSet;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::nxn;

const BASE: [u8; 32] = [0xab; 32];

/// One throwaway key per fuzz process, in the temp folder.
fn key() -> &'static SigningKey {
    static K: OnceLock<SigningKey> = OnceLock::new();
    K.get_or_init(|| {
        let p = std::env::temp_dir().join(format!("nexus_fuzz_nxn_{}", std::process::id())).join("ed25519.pk8");
        SigningKey::load_or_create_at(&p).expect("throwaway key")
    })
}

fn read_all(bytes: &[u8], trusted: &BTreeSet<String>) {
    let _ = nxn::parse_and_verify(bytes, &BASE, trusted);
    let _ = nxn::parse_efferent(bytes, &BASE, trusted);
    // A wrong expected digest must also be refused cleanly.
    let _ = nxn::parse_and_verify(bytes, &[0u8; 32], trusted);
}

fuzz_target!(|data: &[u8]| {
    let trusted = BTreeSet::from([key().key_id()]);
    let Some((&mode, rest)) = data.split_first() else { return };
    if mode & 1 == 0 {
        read_all(rest, &BTreeSet::new());
        read_all(rest, &trusted);
        return;
    }
    // Mode 1: [flags u8][section count u8] then per section [kind u8][len u16 LE][body].
    if rest.len() < 2 {
        return;
    }
    let flags = rest[0] as u32 & 0x0f;
    let count = (rest[1] as usize % 4) + 1;
    let mut cur = &rest[2..];
    let mut sections = Vec::with_capacity(count);
    for _ in 0..count {
        if cur.len() < 3 {
            break;
        }
        let kind = (cur[0] % 9) as u32;
        let len = (u16::from_le_bytes([cur[1], cur[2]]) as usize).min(cur.len() - 3);
        sections.push((kind, cur[3..3 + len].to_vec()));
        cur = &cur[3 + len..];
    }
    if sections.is_empty() {
        return;
    }
    if let Ok(file) = nxn::build_sections(BASE, flags, &sections, key()) {
        read_all(&file, &trusted);
    }
});
