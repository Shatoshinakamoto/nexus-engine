//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! Writes the seed corpus for `fuzz_swarm_directory` (peer swarm plan SWM-7, SWM-8).
//!
//! Usage: `cargo run -p nexus-swarm --example directory_seeds -- fuzz/corpus/fuzz_swarm_directory`
//!
//! Seeds: a real lookup answer with a signed advert (fresh ephemeral key, test data only), an empty answer, a
//! truncated one, exchange requests of each type, a LAN packet and an error answer.

use nexus_swarm::advert::{self, ModelEntry};
use nexus_swarm::capability::{Capability, CapabilitySwitches};
use nexus_swarm::discovery;
use nexus_swarm::exchange::Request;
use nexus_swarm::identity::NodeIdentity;

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("output folder"));
    std::fs::create_dir_all(&dir).expect("create folder");
    let id = NodeIdentity::ephemeral().unwrap();
    let sw = CapabilitySwitches {
        enabled: true,
        seed: true,
        ..Default::default()
    };
    let models = [ModelEntry {
        swarm: [7; 32],
        caps: vec![Capability::ShareSlices],
    }];
    let ad = advert::build(
        &id,
        1,
        1_700_000_000,
        120,
        &["192.0.2.1:4000".parse().unwrap()],
        &models,
        &sw,
    )
    .unwrap();
    let mut lookup = vec![0u8, 1];
    lookup.extend_from_slice(&(ad.len() as u16).to_be_bytes());
    lookup.extend_from_slice(&ad);
    lookup.extend_from_slice(&[4, 192, 0, 2, 1, 0x0f, 0xa0]);
    let s = [3u8; 32];
    let seeds: Vec<(&str, Vec<u8>)> = vec![
        ("lookup_one", lookup.clone()),
        ("lookup_empty", vec![0, 0]),
        ("lookup_truncated", lookup[..lookup.len() / 2].to_vec()),
        ("req_manifest", Request::Manifest { swarm: s }.encode()),
        ("req_have", Request::Have { swarm: s }.encode()),
        (
            "req_chunk",
            Request::Chunk {
                swarm: s,
                slice: 3,
                offset: 4096,
                len: 65536,
            }
            .encode(),
        ),
        ("lan_packet", discovery::lan_packet(&ad).unwrap()),
        ("answer_busy", vec![4]),
    ];
    for (name, bytes) in &seeds {
        std::fs::write(dir.join(name), bytes).expect("write seed");
    }
    println!("wrote {} seeds", seeds.len());
}
