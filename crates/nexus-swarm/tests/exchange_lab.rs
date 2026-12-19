// =============================================================================
// File: crates/nexus-swarm/tests/exchange_lab.rs
// Purpose: Slice exchange lab (peer swarm plan SWM-8) on loopback with real swarm sessions: a model completes from
//          two peers (one partial), a lying peer is caught and banned, a download resumes, forged manifests are
//          refused, and the server refuses bad, unauthorized and over-cap requests.
// Inputs:  generated test model files in a temporary folder; loopback UDP only.
// Security controls exercised: CWE-345 / CWE-494 (content addressing, per-slice and whole-file hashes), CWE-20
//          (bounds), SWM-SR-6 (ban the liar), SWM-SR-7 (switches checked per request), CWE-770 (upload cap),
//          CWE-22 / CWE-367 (safe names, no overwrite).
// =============================================================================

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nexus_swarm::capability::CapabilitySwitches;
use nexus_swarm::exchange::{
    self, decode_answer, Download, DownloadOptions, ExchangeError, Request, SliceServer, Status,
};
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manifest::{self, HaveMap, Manifest, Range, Shard, SourceFormat};
use nexus_swarm::transport::{EndpointOptions, Session, SwarmEndpoint};
use sha2::{Digest, Sha256};

fn on() -> CapabilitySwitches {
    CapabilitySwitches {
        enabled: true,
        seed: true,
        ..Default::default()
    }
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus_exchange_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Two files (3 MiB and 1 MiB) with a few tensor slices; meta slices cover the rest.
fn model(dir: &Path, seed: u8) -> (Manifest, Vec<PathBuf>) {
    let f0: Vec<u8> = (0..3u32 << 20)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8 ^ seed)
        .collect();
    let f1: Vec<u8> = (0..1u32 << 20)
        .map(|i| (i.wrapping_mul(40503) >> 7) as u8 ^ seed)
        .collect();
    let paths = vec![dir.join("m-0.gguf"), dir.join("m-1.gguf")];
    std::fs::write(&paths[0], &f0).unwrap();
    std::fs::write(&paths[1], &f1).unwrap();
    let files = [f0, f1];
    let shards = files
        .iter()
        .map(|f| Shard {
            bytes: f.len() as u64,
            sha256: Sha256::digest(f).into(),
        })
        .collect();
    let mut tensors = Vec::new();
    for b in 0..5u64 {
        tensors.push((
            format!("blk.{b}.core"),
            vec![Range {
                shard: 0,
                offset: 100_000 + b * 500_000,
                len: 400_000,
            }],
        ));
    }
    tensors.push((
        "tail".into(),
        vec![
            Range {
                shard: 0,
                offset: 3_000_000,
                len: (3 << 20) - 3_000_000,
            },
            Range {
                shard: 1,
                offset: 0,
                len: 200_000,
            },
        ],
    ));
    let m = manifest::build(
        SourceFormat::Gguf,
        [seed; 32],
        shards,
        tensors,
        |s, o, buf| {
            buf.copy_from_slice(&files[s as usize][o as usize..o as usize + buf.len()]);
            Ok(())
        },
    )
    .unwrap();
    (m, paths)
}

fn endpoint() -> Arc<SwarmEndpoint> {
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    Arc::new(
        SwarmEndpoint::bind(
            sock,
            id,
            &on(),
            EndpointOptions {
                lab: true,
                ..Default::default()
            },
        )
        .unwrap(),
    )
}

/// Start a seeder: every session it accepts is served by `server`, optionally corrupting chunks and manifests.
fn seeder(server: Arc<SliceServer>, liar: Option<Vec<u8>>) -> (Arc<SwarmEndpoint>, [u8; 32]) {
    let ep = endpoint();
    let key = hex::decode(ep.node_id()).unwrap().try_into().unwrap();
    let ep2 = Arc::clone(&ep);
    tokio::spawn(async move {
        while let Some(s) = ep2.accept().await {
            let server = Arc::clone(&server);
            let liar = liar.clone();
            tokio::spawn(async move {
                if liar.is_none() {
                    server.serve_session(s).await;
                    return;
                }
                while let Some((req, reply)) = s.next_request().await {
                    let mut ans = server.handle(&s.peer_key(), &req).await;
                    match Request::decode(&req) {
                        // Flip a byte in every chunk it sends.
                        Some(Request::Chunk { .. }) if ans.len() > 1 && ans[0] == 0 => {
                            ans[1] ^= 0xff
                        }
                        // Answer manifest requests with another model's manifest.
                        Some(Request::Manifest { .. }) => {
                            ans = exchange::answer_ok(liar.as_ref().unwrap())
                        }
                        _ => {}
                    }
                    let _ = reply.send(&ans).await;
                }
            });
        }
    });
    (ep, key)
}

async fn dial(from: &SwarmEndpoint, to: &(Arc<SwarmEndpoint>, [u8; 32])) -> Session {
    from.connect(to.0.local_addr().unwrap(), to.1)
        .await
        .unwrap()
}

fn even(n: usize) -> HaveMap {
    let mut h = HaveMap::new(n);
    (0..n).step_by(2).for_each(|i| h.set(i));
    h
}

fn names() -> Vec<String> {
    vec!["model-0.gguf".into(), "model-1.gguf".into()]
}

fn opts() -> DownloadOptions {
    DownloadOptions {
        chunk_bytes: 64 << 10,
        per_peer: 3,
        max_total_bytes: 1 << 30,
    }
}

#[tokio::test]
async fn completes_from_two_peers_one_partial() {
    let src = tmp("two_src");
    let (m, files) = model(&src, 1);
    let n = m.slices.len();
    let a = Arc::new(SliceServer::new(on(), HashSet::new(), 1_000_000));
    a.add_complete(m.clone(), files.clone()).unwrap();
    let b = Arc::new(SliceServer::new(on(), HashSet::new(), 1_000_000));
    b.add_partial(m.clone(), files.clone(), even(n)).unwrap();
    let (pa, pb) = (seeder(a, None), seeder(b, None));
    let me = endpoint();
    let (sa, sb) = (dial(&me, &pa).await, dial(&me, &pb).await);
    // The manifest comes from a peer and is checked against the swarm id the user chose.
    let got = exchange::fetch_manifest(&sb, m.swarm_id()).await.unwrap();
    assert_eq!(got, m);
    let dest = tmp("two_dest");
    let mut d = Download::open(&dest, got, names(), opts()).unwrap();
    let r = d.run(vec![sa, sb]).await.unwrap();
    assert!(r.complete, "{r:?}");
    assert_eq!(r.held, n);
    assert_eq!(
        std::fs::read(dest.join("model-0.gguf")).unwrap(),
        std::fs::read(&files[0]).unwrap()
    );
    assert_eq!(
        std::fs::read(dest.join("model-1.gguf")).unwrap(),
        std::fs::read(&files[1]).unwrap()
    );
    assert_eq!(
        r.fetched.len(),
        2,
        "both peers contributed: {:?}",
        r.fetched
    );
    assert!(!dest.join(exchange::PARTIAL_DIR).exists());
    // Opening again refuses to overwrite the finished files.
    assert_eq!(
        Download::open(&dest, m, names(), opts()).unwrap_err(),
        ExchangeError::TargetExists
    );
}

#[tokio::test]
async fn a_lying_peer_is_caught_banned_and_its_slices_refetched() {
    let src = tmp("liar_src");
    let (m, files) = model(&src, 2);
    let (other, _) = model(&tmp("liar_other"), 3);
    let honest = Arc::new(SliceServer::new(on(), HashSet::new(), 1_000_000));
    honest.add_complete(m.clone(), files.clone()).unwrap();
    let bad = Arc::new(SliceServer::new(on(), HashSet::new(), 1_000_000));
    bad.add_complete(m.clone(), files.clone()).unwrap();
    let (ph, pl) = (seeder(honest, None), seeder(bad, Some(other.encode())));
    let me = endpoint();
    let (sh, sl) = (dial(&me, &ph).await, dial(&me, &pl).await);
    // A forged manifest does not hash to the swarm id.
    assert_eq!(
        exchange::fetch_manifest(&sl, m.swarm_id())
            .await
            .unwrap_err(),
        ExchangeError::ManifestRefused
    );
    let dest = tmp("liar_dest");
    let mut d = Download::open(&dest, m.clone(), names(), opts()).unwrap();
    let r = d.run(vec![sl.clone(), sh]).await.unwrap();
    assert!(r.complete, "{r:?}");
    assert_eq!(r.banned, vec![sl.peer_node_id()]);
    assert!(!r.fetched.contains_key(&sl.peer_node_id()));
    assert_eq!(
        std::fs::read(dest.join("model-0.gguf")).unwrap(),
        std::fs::read(&files[0]).unwrap()
    );
}

#[tokio::test]
async fn a_download_resumes_and_fetches_only_what_is_missing() {
    let src = tmp("resume_src");
    let (m, files) = model(&src, 4);
    let n = m.slices.len();
    let half = Arc::new(SliceServer::new(on(), HashSet::new(), 1_000_000));
    half.add_partial(m.clone(), files.clone(), even(n)).unwrap();
    let full = Arc::new(SliceServer::new(on(), HashSet::new(), 1_000_000));
    full.add_complete(m.clone(), files.clone()).unwrap();
    let (ph, pf) = (seeder(half, None), seeder(full, None));
    let me = endpoint();
    let dest = tmp("resume_dest");
    {
        let mut d = Download::open(&dest, m.clone(), names(), opts()).unwrap();
        let r = d.run(vec![dial(&me, &ph).await]).await.unwrap();
        assert!(!r.complete);
        assert_eq!(r.held, n.div_ceil(2));
        assert!(
            !dest.join("model-0.gguf").exists(),
            "nothing leaves the partial folder early"
        );
    }
    // A new process would open the same folder: progress is kept.
    let mut d = Download::open(&dest, m.clone(), names(), opts()).unwrap();
    assert_eq!(d.have().count(), n.div_ceil(2));
    let sf = dial(&me, &pf).await;
    let r = d.run(vec![sf.clone()]).await.unwrap();
    assert!(r.complete);
    assert_eq!(r.fetched[&sf.peer_node_id()], n / 2);
    assert_eq!(
        std::fs::read(dest.join("model-1.gguf")).unwrap(),
        std::fs::read(&files[1]).unwrap()
    );
}

#[tokio::test]
async fn the_server_refuses_bad_unauthorized_and_over_cap_requests() {
    let src = tmp("refuse_src");
    let (m, files) = model(&src, 5);
    let n = m.slices.len();
    let id = m.swarm_id();
    // 1 kbit/s: one 4 MiB burst, then busy.
    let server = Arc::new(SliceServer::new(on(), HashSet::new(), 1));
    server
        .add_partial(m.clone(), files.clone(), even(n))
        .unwrap();
    let p = seeder(Arc::clone(&server), None);
    let me = endpoint();
    let s = dial(&me, &p).await;
    let ask = |r: Request| {
        let s = s.clone();
        async move { s.request(&r.encode()).await.unwrap() }
    };
    let chunk = |slice: u32, offset: u64, len: u32| Request::Chunk {
        swarm: id,
        slice,
        offset,
        len,
    };
    assert_eq!(
        decode_answer(&ask(chunk(0, 0, 0)).await),
        Err(Status::BadRequest)
    );
    assert_eq!(
        decode_answer(&ask(chunk(0, 0, exchange::CHUNK_BYTES + 1)).await),
        Err(Status::BadRequest)
    );
    assert_eq!(
        decode_answer(&ask(chunk(0, m.slices[0].bytes, 1)).await),
        Err(Status::BadRequest)
    );
    assert_eq!(
        decode_answer(&ask(chunk(1, 0, 10)).await),
        Err(Status::NotHave)
    );
    assert_eq!(
        decode_answer(&ask(chunk(n as u32 + 5, 0, 10)).await),
        Err(Status::NotHave)
    );
    assert_eq!(
        decode_answer(&ask(Request::Have { swarm: [0; 32] }).await),
        Err(Status::UnknownSwarm)
    );
    assert_eq!(
        decode_answer(&s.request(b"\x01\x09garbage").await.unwrap()),
        Err(Status::BadRequest)
    );
    // Upload cap: drain the burst, then the server says busy.
    let big = m.slices.iter().position(|x| x.bytes >= 400_000).unwrap();
    let mut busy = false;
    for _ in 0..12 {
        if decode_answer(
            &ask(chunk(
                big as u32 & !1,
                0,
                400_000.min(m.slices[big & !1].bytes as u32),
            ))
            .await,
        ) == Err(Status::Busy)
        {
            busy = true;
            break;
        }
    }
    assert!(busy, "the upload cap must bite");
    // Seeding switched off: denied on the very next request.
    server.set_switches(CapabilitySwitches {
        enabled: true,
        ..Default::default()
    });
    assert_eq!(
        decode_answer(&ask(Request::Have { swarm: id }).await),
        Err(Status::Denied)
    );
}

#[test]
fn download_options_are_checked() {
    let src = tmp("opts_src");
    let (m, _) = model(&src, 6);
    let dest = tmp("opts_dest");
    for bad in [
        vec!["../x".to_string(), "y".into()],
        vec!["a".into()],
        vec!["a".into(), "a".into()],
        vec![".h".into(), "b".into()],
    ] {
        assert_eq!(
            Download::open(&dest, m.clone(), bad, opts()).unwrap_err(),
            ExchangeError::BadName
        );
    }
    let small = DownloadOptions {
        max_total_bytes: 1000,
        ..opts()
    };
    assert_eq!(
        Download::open(&dest, m, names(), small).unwrap_err(),
        ExchangeError::TooLarge
    );
}
