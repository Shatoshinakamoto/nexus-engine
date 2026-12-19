//! CAP-435 building blocks: the mmap ring (`nexus_fm_sys::ipc_ring`) on its own.
//!
//! Purpose: prove the SPSC ring is correct before any service uses it: ordering and wraparound under a
//! producer/consumer thread pair, no overrun when full, torn/forged slots dropped (CWE-345), hostile
//! directories and files refused (CWE-276, CWE-59), request/response between two PROCESSES, and a
//! measured round-trip latency printed (not asserted tightly: the "sub-50 us" claim is a measurement
//! recorded in the feature page, not a unit-test promise).
//! Security: temp directories are created 0700 per test and removed at the end.
#![cfg(unix)]

use nexus_fm_sys::ipc_ring::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn scratch(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "nexus-ring-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    make_ring_dir(&d).unwrap();
    d
}

#[test]
fn crc32_matches_the_ieee_check_value() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
}

#[test]
fn ordered_delivery_across_wraparound_with_two_threads() {
    let d = scratch("order");
    let p = d.join("r.ring");
    let mut prod = Ring::create(&p, 8, 128, true).unwrap();
    let mut cons = Ring::open(&p, false).unwrap();
    let n = 20_000u32;
    let t = std::thread::spawn(move || {
        for i in 0..n {
            assert!(prod
                .push_wait(&i.to_le_bytes(), Duration::from_secs(10))
                .unwrap());
        }
    });
    for i in 0..n {
        let m = cons
            .pop_wait(Duration::from_secs(10))
            .unwrap()
            .expect("message");
        assert_eq!(
            u32::from_le_bytes(m[..4].try_into().unwrap()),
            i,
            "messages arrive in order, none lost"
        );
    }
    t.join().unwrap();
    assert_eq!(cons.dropped(), 0);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_full_ring_refuses_instead_of_overwriting() {
    let d = scratch("full");
    let p = d.join("r.ring");
    let mut prod = Ring::create(&p, 4, 64, true).unwrap();
    let mut cons = Ring::open(&p, false).unwrap();
    for i in 0..4u8 {
        assert_eq!(prod.push(&[i]).unwrap(), RingEvent::Ok);
    }
    assert_eq!(
        prod.push(&[9]).unwrap(),
        RingEvent::WouldBlock,
        "fifth message must wait"
    );
    assert_eq!(cons.pop().unwrap().unwrap(), vec![0]);
    assert_eq!(
        prod.push(&[9]).unwrap(),
        RingEvent::Ok,
        "a freed slot is reusable"
    );
    for want in [1u8, 2, 3, 9] {
        assert_eq!(cons.pop().unwrap().unwrap(), vec![want]);
    }
    assert!(cons.pop().unwrap().is_none());
    assert!(
        prod.push(&vec![0u8; 64]).is_err(),
        "payload larger than the slot is refused"
    );
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_torn_or_forged_slot_is_dropped_never_returned() {
    let d = scratch("tamper");
    let p = d.join("r.ring");
    let mut prod = Ring::create(&p, 4, 64, true).unwrap();
    let mut cons = Ring::open(&p, false).unwrap();
    prod.push(b"good-one").unwrap();
    prod.push(b"will-be-flipped").unwrap();
    prod.push(b"good-two").unwrap();
    // Flip one payload byte of slot 1 through the file (a peer or an attacker with the same uid).
    use std::os::unix::fs::FileExt;
    let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
    f.write_all_at(&[b'X'], (HEADER + 64 + SLOT_HEADER) as u64)
        .unwrap();
    assert_eq!(cons.pop().unwrap().unwrap(), b"good-one");
    assert_eq!(
        cons.pop().unwrap().unwrap(),
        b"good-two",
        "the corrupted slot is skipped"
    );
    assert_eq!(cons.dropped(), 1);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn hostile_directories_and_files_are_refused() {
    let d = scratch("hostile");
    // A group/world-accessible directory is refused.
    let open_dir = d.join("open");
    std::fs::create_dir(&open_dir).unwrap();
    std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Ring::create(&open_dir.join("x.ring"), 4, 64, true).is_err());
    // Bad geometry.
    assert!(Ring::create(&d.join("a.ring"), 1, 64, true).is_err());
    assert!(Ring::create(&d.join("b.ring"), 4, 63, true).is_err());
    assert!(Ring::create(&d.join("c.ring"), 5000, 64, true).is_err());
    // A file with a wrong header or size is refused on open.
    let p = d.join("junk.ring");
    std::fs::write(&p, vec![7u8; 4096]).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(Ring::open(&p, false).is_err());
    // World-readable ring file refused.
    let q = d.join("ok.ring");
    let _r = Ring::create(&q, 4, 64, true).unwrap();
    std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Ring::open(&q, false).is_err());
    // A symlink is never followed.
    let l = d.join("link.ring");
    std::os::unix::fs::symlink(&q, &l).unwrap();
    std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(Ring::open(&l, false).is_err());
    // Client ids are allow-listed.
    assert!(RingClient::connect(&d, "../evil").is_err());
    assert!(RingClient::connect(&d, "").is_err());
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn request_response_in_process_with_latency_measurement() {
    let d = scratch("rpc");
    let srv =
        RingServer::start(&d, Arc::new(|m: &[u8]| m.iter().rev().copied().collect())).unwrap();
    let mut c = RingClient::connect(&d, "client-a").unwrap();
    let mut lat = Vec::new();
    for i in 0..2000u32 {
        let msg = format!("request {i}");
        let t = Instant::now();
        let r = c
            .call(msg.as_bytes(), Duration::from_secs(5))
            .unwrap()
            .expect("answer");
        lat.push(t.elapsed());
        assert_eq!(r, msg.bytes().rev().collect::<Vec<u8>>());
    }
    lat.sort();
    eprintln!(
        "ring RPC round trip: p50 {:?} p99 {:?} (2000 calls)",
        lat[lat.len() / 2],
        lat[lat.len() * 99 / 100]
    );
    assert!(
        lat[lat.len() / 2] < Duration::from_millis(5),
        "median round trip is far below an HTTP hop"
    );
    assert!(srv.served() >= 2000);
    drop(c);
    drop(srv);
    let _ = std::fs::remove_dir_all(d);
}

/// Second process: runs only when `NEXUS_RING_CHILD_DIR` is set (spawned by the test below).
#[test]
fn child_process_client() {
    let Ok(dir) = std::env::var("NEXUS_RING_CHILD_DIR") else {
        return;
    };
    let mut c = RingClient::connect(std::path::Path::new(&dir), "child-proc").unwrap();
    for i in 0..500u32 {
        let msg = format!("from child {i}");
        let r = c
            .call(msg.as_bytes(), Duration::from_secs(10))
            .unwrap()
            .expect("answer");
        assert_eq!(r, msg.to_uppercase().into_bytes());
    }
}

#[test]
fn two_processes_exchange_messages_through_the_mapping() {
    let d = scratch("proc");
    let srv = RingServer::start(
        &d,
        Arc::new(|m: &[u8]| String::from_utf8_lossy(m).to_uppercase().into_bytes()),
    )
    .unwrap();
    let st = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_process_client",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("NEXUS_RING_CHILD_DIR", &d)
        .status()
        .unwrap();
    assert!(
        st.success(),
        "child process must complete 500 request/response round trips"
    );
    assert!(srv.served() >= 500);
    drop(srv);
    let _ = std::fs::remove_dir_all(d);
}
