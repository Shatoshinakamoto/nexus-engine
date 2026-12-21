//! File: crates/nexus-swarm/examples/advert_seeds.rs
//!
//! Purpose: writes fuzz seeds for `fuzz_swarm_advert` (peer swarm plan SWM-3) into the folder given as the only
//! argument: a valid signed advert and tampered variants. Keys are ephemeral (in memory only), so no secret is
//! written (CWE-798).

use nexus_swarm::advert::{self, ModelEntry};
use nexus_swarm::capability::{Capability, CapabilitySwitches, Modality, PeerScope};
use nexus_swarm::identity::NodeIdentity;

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("output folder"));
    std::fs::create_dir_all(&dir).expect("create folder");
    let id = NodeIdentity::ephemeral().expect("key");
    let sw = CapabilitySwitches {
        enabled: true,
        seed: true,
        share_nxn: true,
        share_diag: true,
        share_sites: true,
        share_skills: true,
        share_lessons: true,
        // CSH-12: off here so the generated seed corpus stays byte-identical.
        share_community: false,
        share_nxu: true,
        inference: Some(PeerScope::All),
        training: Some(PeerScope::Trusted),
        ogec_gate_ready: true,
    };
    let models = vec![ModelEntry {
        swarm: [7u8; 32],
        caps: vec![
            Capability::ShareSlices,
            Capability::RunEngine("llama".into()),
            Capability::RunOgec(Modality::Text),
        ],
    }];
    let addrs = vec![
        "203.0.113.4:4433".parse().unwrap(),
        "[2001:db8::4]:4433".parse().unwrap(),
    ];
    let good = advert::build(&id, 1, 1_000, 300, &addrs, &models, &sw).expect("build");
    let text = String::from_utf8(good.clone()).unwrap();
    let write = |name: &str, b: &[u8]| std::fs::write(dir.join(name), b).expect("write");
    write("01_valid", &good);
    write(
        "02_bad_sig",
        text.replace("\"seq\":1", "\"seq\":2").as_bytes(),
    );
    write(
        "03_wrong_type",
        text.replace("\"advert\"", "\"want\"").as_bytes(),
    );
    write(
        "04_extra_key",
        text.replacen('{', "{\"x\":1,", 1).as_bytes(),
    );
    write(
        "05_float",
        text.replace("\"seq\":1", "\"seq\":1.5").as_bytes(),
    );
    write("06_truncated", &good[..good.len() / 2]);
    write("07_empty", b"");
}
