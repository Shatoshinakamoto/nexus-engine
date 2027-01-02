// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_wave2_77_caps.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SA-11 / AU-9, NIST SSDF PW.8,
//           OWASP ASVS L2 V5.1, CWE-20 / CWE-22 / CWE-89 / CWE-345 / CWE-400
// Purpose: Official FM-V integration contract tests backing the 77 Wave 2
//          Fourth Mode capabilities implemented in `cap_seg6_dmabuf_ingestion`,
//          `cap_mamba_capsule_sneakernet`, and `cap_route_invariants_matrix`.
//          Registered in `scripts/fourth_mode_cap_evidence.py`.
// Scope:   unit scale. Verifies contract invariants and fail-closed rejections;
//          does not claim production scale or hardware latency targets.
// Inputs:  synthetic in-memory fixtures only; no files, no network, no GPU.
// Dependencies: `nexus_runtime`, `ring`, `sha2`, `hex`, `serde_json`.
// =============================================================================

use nexus_runtime::cap_mamba_capsule_sneakernet::{
    verify_profile_roundtrip, CapsuleSsmError, DatasetDelta, NxBundleBody, NxBundleEnvelope,
    NxDatasetCrdt, NxSkillCapsuleV2, PeerTombstone, ProfileFamily, SkillMountTable,
    SpatialEngramRef, SsmStateSlot, MAX_SSM_SLICE_BYTES,
};
use nexus_runtime::cap_route_invariants_matrix::{
    compute_deterministic_replay_lock, decode_wire_v1_frame, encode_wire_v1_frame,
    evaluate_canary_suite, expected_canary_probe_digest, parse_artifact_ref,
    sanitize_error_envelope, verify_route_cap_invariant, CanaryVerdict, PreemptiveYieldToken,
    RouteInvariantError, WireFrameHeader, WirePayloadKind, YieldOutcome, CANARY_SUITE_PROBES,
    ROUTE_CAP_MATRIX,
};
use nexus_runtime::cap_seg6_dmabuf_ingestion::{
    check_sla, scale_for_headroom, verify_pre_execution_invariants, CanaryFallbackController,
    CanaryPolicy, CanaryState, CanarySurface, HardwareHeadroom, IsolatedSeg6Cache,
    PinnedEd25519Verifier, ProprioceptionPolicy, ProvenanceEnvelope, ProvenanceVerifier, Seg6Error,
    Seg6FrameDescriptor, Seg6PixelFormat, Seg6SavepointLedger, Seg6SlaBudget, Seg6TelemetryRing,
    Seg6TelemetrySnapshot, TenantScope, FLAG_EXTERNAL_DMABUF_HINT, FLAG_READ_ONLY,
    FLAG_ZERO_COPY_POOL, MAX_TELEMETRY_SAMPLES, SEG6_DESCRIPTOR_BYTES, SEG6_VERSION,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

fn test_keypair() -> Ed25519KeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn sample_frame(payload: &[u8]) -> Seg6FrameDescriptor {
    Seg6FrameDescriptor {
        version: SEG6_VERSION,
        format: Seg6PixelFormat::Rgba8,
        width: 16,
        height: 16,
        stride_bytes: 64,
        patch_side: 8,
        embed_dim: 16,
        slice_id: 6,
        flags: FLAG_READ_ONLY | FLAG_EXTERNAL_DMABUF_HINT | FLAG_ZERO_COPY_POOL,
        payload_len: payload.len() as u64,
        payload_sha256_prefix: Seg6FrameDescriptor::sha256_prefix(payload),
        frame_seq: 42,
    }
}

/// Pure-Rust SEG 6 DMA-BUF wire descriptors, pre-exec invariants, Ed25519 provenance, FLM-05 SLA floor, SQLite savepoints, bounded telemetry, and tenant isolation.
/// (Related, NOT verified by this test — needs hardware Linux Vulkan VK_EXT_external_memory_dma_buf per FM-PC-XII-7: CAP-1638 CAP-1646 CAP-1654 CAP-1662 CAP-1670 CAP-1678 CAP-1686.)
#[test]
fn wave2_seg6_dmabuf_descriptors_provenance_sla_savepoints_and_telemetry() {
    let payload = vec![7u8; 16 * 16 * 4];
    let desc = sample_frame(&payload);
    let wire = desc.encode().unwrap();
    assert_eq!(wire.len(), SEG6_DESCRIPTOR_BYTES);
    assert_eq!(Seg6FrameDescriptor::decode(&wire).unwrap(), desc);
    let mut tampered = wire;
    tampered[28] ^= 0x01;
    assert_eq!(
        Seg6FrameDescriptor::decode(&tampered),
        Err(Seg6Error::HeaderTagMismatch)
    );
    assert!(Seg6FrameDescriptor::decode(&wire[..32]).is_err());

    let receipt = verify_pre_execution_invariants(&desc, Some(&payload)).unwrap();
    assert_eq!(receipt.tensor_elems, 16 * 16 * 3);
    assert_eq!(receipt.patch_count, 4);
    assert_eq!(receipt.expected_output_bytes, 16 * 16 * 3 * 4 + 4 * 16 * 4);
    let mut bad_ro = desc.clone();
    bad_ro.flags = 0;
    assert!(verify_pre_execution_invariants(&bad_ro, Some(&payload)).is_err());
    let mut bad_stride = desc.clone();
    bad_stride.stride_bytes = 8;
    assert!(verify_pre_execution_invariants(&bad_stride, Some(&payload)).is_err());
    let mut bad_patch = desc;
    bad_patch.patch_side = 12;
    assert!(verify_pre_execution_invariants(&bad_patch, Some(&payload)).is_err());

    let kp = test_keypair();
    let scope = TenantScope::new("acme", "vision-ws").unwrap();
    let in_hash = sha256_hex(b"frame-in");
    let out_hash = sha256_hex(b"tensor-out");
    let env = ProvenanceEnvelope::sign(&kp, scope, 6, &in_hash, &out_hash, "deadbeef").unwrap();
    let verifier = PinnedEd25519Verifier {
        pinned_pubkey_hex: env.ed25519_pubkey_hex.clone(),
    };
    assert!(verifier.verify_envelope(&env).is_ok());
    let mut bad_env = env.clone();
    bad_env.slice_id = 7;
    assert!(verifier.verify_envelope(&bad_env).is_err());
    let wrong_pin = PinnedEd25519Verifier {
        pinned_pubkey_hex: "00".repeat(32),
    };
    assert_eq!(
        wrong_pin.verify_envelope(&env),
        Err(Seg6Error::SignatureInvalid)
    );

    let budget = Seg6SlaBudget::default();
    assert!(check_sla(&budget, 1024, 2048, 5_000, 2048).is_ok());
    assert_eq!(
        check_sla(&budget, 1024, 2048, 5_000, 1023),
        Err(Seg6Error::SlaViolation(
            "OS free RAM below FLM-05 1 GiB floor"
        ))
    );
    assert!(check_sla(&budget, budget.max_heap_bytes, 1, 5_000, 2048).is_err());
    assert!(check_sla(&budget, u64::MAX, 1, 5_000, 2048).is_err());
    assert!(check_sla(&budget, 0, 1024, 25_000, 2048).is_err());

    let ledger = Seg6SavepointLedger::open_in_memory().unwrap();
    ledger.begin_savepoint("sp_frame_1").unwrap();
    ledger.record_frame(1, 6, "ns_a", "aa").unwrap();
    ledger.release_savepoint("sp_frame_1").unwrap();
    assert_eq!(ledger.frame_count().unwrap(), 1);
    ledger.begin_savepoint("sp_frame_2").unwrap();
    ledger.record_frame(2, 6, "ns_a", "bb").unwrap();
    assert_eq!(ledger.frame_count().unwrap(), 2);
    ledger.rollback_savepoint("sp_frame_2").unwrap();
    assert_eq!(ledger.frame_count().unwrap(), 1);
    assert_eq!(
        ledger.begin_savepoint("bad;DROP TABLE seg6_frames"),
        Err(Seg6Error::InvalidSavepointName)
    );

    let mut ring = Seg6TelemetryRing::default();
    for i in 0..(MAX_TELEMETRY_SAMPLES as u64 + 10) {
        ring.push(Seg6TelemetrySnapshot {
            timestamp_us: i,
            frames_accepted: i,
            frames_rejected: 0,
            bytes_in_flight: 4096,
            last_step_us: 120,
            p99_step_us: 300,
            ram_avail_mib: 4096,
            active_profile: "seg6-profile-48".into(),
            canary_healthy: true,
            fallback_active: false,
        });
    }
    assert_eq!(ring.len(), MAX_TELEMETRY_SAMPLES);
    assert_eq!(
        ring.latest().unwrap().timestamp_us,
        MAX_TELEMETRY_SAMPLES as u64 + 9
    );
    assert!(ring.to_compact_json().unwrap().contains("seg6-profile-48"));

    let a = TenantScope::new("tenant-a", "ws-1").unwrap();
    let b = TenantScope::new("tenant-b", "ws-1").unwrap();
    assert!(TenantScope::new("../escape", "ws").is_err());
    let mut cache = IsolatedSeg6Cache::default();
    let key_a = cache.put(&a, 6, 1, vec![1, 2, 3]).unwrap();
    assert_eq!(cache.get(&a, &key_a).unwrap(), Some(&[1, 2, 3][..]));
    assert_eq!(
        cache.get(&b, &key_a),
        Err(Seg6Error::TenantIsolationViolation)
    );
}

/// CAP-1842 CAP-1845 CAP-1847 CAP-1853 CAP-1855: canary rollback/recovery across 600B sweeps, chimera harvest, and latent coprocessor surfaces plus FLM-05/CCR-1 proprioception scaling.
/// (Related, NOT verified by this test — needs hardware Linux Vulkan VK_EXT_external_memory_dma_buf per FM-PC-XII-7: CAP-1694.)
#[test]
fn wave2_seg6_canary_fallback_and_proprioception_headroom() {
    let policy = CanaryPolicy {
        baseline_bps: 10_000,
        max_regression_bps: 50,
        failure_threshold: 2,
        recovery_passes_needed: 2,
    };
    let mut ctrl = CanaryFallbackController::new(policy, 10, 11);
    for surface in [
        CanarySurface::Seg6Dmabuf,
        CanarySurface::Sweeps600bApi,
        CanarySurface::ConvertHarvestChimeraApi,
        CanarySurface::DbLatentCoprocessorApi,
    ] {
        let d1 = ctrl.record_probe(surface, 9_900, 11).unwrap();
        assert!(!d1.triggered_rollback);
        assert!(matches!(d1.state, CanaryState::Degraded { .. }));
        let d2 = ctrl.record_probe(surface, 9_850, 11).unwrap();
        assert!(d2.triggered_rollback);
        assert!(matches!(
            d2.state,
            CanaryState::FallbackActive {
                reverted_to_revision: 10,
                ..
            }
        ));
        let r1 = ctrl.record_probe(surface, 9_990, 12).unwrap();
        assert!(matches!(r1.state, CanaryState::FallbackActive { .. }));
        let r2 = ctrl.record_probe(surface, 10_000, 12).unwrap();
        assert!(matches!(
            r2.state,
            CanaryState::Healthy {
                active_revision: 12
            }
        ));
    }
    assert_eq!(
        ctrl.record_probe(CanarySurface::Sweeps600bApi, 10_001, 12),
        Err(Seg6Error::InvalidCanaryMetric)
    );

    let prop_policy = ProprioceptionPolicy::default();
    for surface in [
        CanarySurface::ConvertHarvestChimeraApi,
        CanarySurface::DbLatentCoprocessorApi,
    ] {
        let healthy = HardwareHeadroom {
            ram_avail_mib: 8192,
            vram_avail_mib: 8192,
            temp_c: 55,
            power_watts: 40.0,
            power_budget_watts: 65.0,
            foreground_interactive: false,
        };
        let full = scale_for_headroom(surface, &prop_policy, &healthy).unwrap();
        assert!(!full.paused);
        assert_eq!(full.active_cell_width, 64);
        assert_eq!(full.max_concurrency, 8);

        let fg = HardwareHeadroom {
            foreground_interactive: true,
            ..healthy
        };
        assert_eq!(
            scale_for_headroom(surface, &prop_policy, &fg)
                .unwrap()
                .max_concurrency,
            1
        );

        let low_ram = HardwareHeadroom {
            ram_avail_mib: 512,
            ..healthy
        };
        assert!(
            scale_for_headroom(surface, &prop_policy, &low_ram)
                .unwrap()
                .paused
        );

        let bad_power = HardwareHeadroom {
            power_watts: f32::NAN,
            ..healthy
        };
        assert_eq!(
            scale_for_headroom(surface, &prop_policy, &bad_power),
            Err(Seg6Error::InvalidHeadroomInput)
        );
    }
}

/// CAP-7064 CAP-7089 CAP-7114 CAP-7139 CAP-7164 CAP-7189 CAP-7214 CAP-7239 CAP-7264 CAP-7289 CAP-7314 CAP-7339 CAP-7364 CAP-7389 CAP-7414 CAP-7439 CAP-7664 CAP-7689 CAP-7714 CAP-7739 CAP-7764 CAP-7789 CAP-7814 CAP-7839: all 24 Mamba-2/SSM coupled .nxdataset CRDT, .nxskill capsule, and .nxbundle sneakernet profiles.
#[test]
fn wave2_mamba_ssm_dataset_crdt_skill_capsule_and_sneakernet_24_profiles() {
    let kp = test_keypair();
    let mut seen = BTreeSet::new();
    for family in [
        ProfileFamily::DatasetCrdt,
        ProfileFamily::SkillCapsule,
        ProfileFamily::BundleSneakernet,
    ] {
        for num in 1..=8 {
            let (cap_id, root) = verify_profile_roundtrip(family, num, &kp).unwrap();
            assert!(seen.insert(cap_id));
            assert_eq!(root.len(), 64);
        }
    }
    assert_eq!(seen.len(), 24);

    assert!(matches!(
        SsmStateSlot::new(1, 1024, 4097),
        Err(CapsuleSsmError::SsmBudgetExceeded)
    ));
    let mut slot = SsmStateSlot::new(3, 2, 4).unwrap();
    assert!(slot.byte_size() <= MAX_SSM_SLICE_BYTES);
    slot.step_zoh(0.1, &[-1.0; 4], &[1.0; 4], 2.0).unwrap();
    let snap0 = slot.snapshot();
    assert_eq!(
        slot.step_zoh(0.1, &[0.5, -1.0, -1.0, -1.0], &[1.0; 4], 1.0),
        Err(CapsuleSsmError::InvalidZohInput)
    );
    slot.advance_epoch();
    assert!(matches!(
        slot.restore_with_epoch(&snap0),
        Err(CapsuleSsmError::EpochFenceViolation { .. })
    ));

    let mk = |id: &str, ts: u64, peer: &str| DatasetDelta {
        entity_id: id.into(),
        lamport_ts: ts,
        peer_id: peer.into(),
        engram: SpatialEngramRef {
            chunk_index: ts,
            content_sha256: sha256_hex(peer.as_bytes()),
            ssm_epoch: 1,
        },
    };
    let mut a = NxDatasetCrdt::default();
    let mut b = NxDatasetCrdt::default();
    a.apply_delta(mk("row-1", 1, "peer-a")).unwrap();
    a.apply_delta(mk("row-2", 2, "peer-a")).unwrap();
    b.apply_delta(mk("row-1", 2, "peer-b")).unwrap();
    let mut ab = a.clone();
    ab.merge(&b).unwrap();
    let mut ba = b;
    ba.merge(&a).unwrap();
    assert_eq!(ab.merkle_root_hex(), ba.merkle_root_hex());
    ab.apply_tombstone(PeerTombstone {
        entity_id: "row-1".into(),
        deleted_at_lamport: 5,
        peer_id: "peer-a".into(),
        reason_sha256: sha256_hex(b"unlearn"),
    })
    .unwrap();
    assert_eq!(ab.live_count(), 1);
    assert!(!ab.apply_delta(mk("row-1", 4, "peer-c")).unwrap());
    assert_eq!(ab.live_count(), 1);

    assert!(matches!(
        NxSkillCapsuleV2::package_and_sign(
            &kp,
            "bad-skill",
            "1.0.0",
            "sys",
            vec!["*".into()],
            0,
            b"x".to_vec(),
        ),
        Err(CapsuleSsmError::DisallowedCapability(_))
    ));
    let good = NxSkillCapsuleV2::package_and_sign(
        &kp,
        "ok-skill",
        "1.0.0",
        "sys",
        vec!["read_engram".into()],
        0,
        b"ok".to_vec(),
    )
    .unwrap();
    assert_eq!(
        good.verify(&BTreeSet::new()),
        Err(CapsuleSsmError::UntrustedSigner)
    );

    let mut trusted = BTreeSet::new();
    trusted.insert(hex::encode(kp.public_key().as_ref()));
    let mut ssm = SsmStateSlot::new(1, 2, 4).unwrap();
    ssm.step_zoh(0.1, &[-0.5; 4], &[1.0; 4], 1.0).unwrap();
    let pre_digest = ssm.state_sha256.clone();
    let body = NxBundleBody {
        bundle_id: "b1".into(),
        source_peer: "airgap-1".into(),
        ssm_epoch: 0,
        ssm_state_sha256: pre_digest.clone(),
        deltas: vec![DatasetDelta {
            entity_id: "victim".into(),
            lamport_ts: 1,
            peer_id: "airgap-1".into(),
            engram: SpatialEngramRef {
                chunk_index: 0,
                content_sha256: sha256_hex(b"secret"),
                ssm_epoch: 0,
            },
        }],
        tombstones: vec![PeerTombstone {
            entity_id: "victim".into(),
            deleted_at_lamport: 2,
            peer_id: "airgap-1".into(),
            reason_sha256: sha256_hex(b"forget"),
        }],
        skills: Vec::new(),
    };
    let env = NxBundleEnvelope::seal(&kp, body).unwrap();
    let mut crdt = NxDatasetCrdt::default();
    let mut mounts = SkillMountTable::default();
    env.verify_and_apply(&trusted, &mut crdt, &mut mounts, &mut ssm)
        .unwrap();
    assert_eq!(crdt.live_count(), 0);
    assert_eq!(crdt.tombstone_count(), 1);
    assert_eq!(ssm.epoch, 1);
    assert_ne!(ssm.state_sha256, pre_digest);
    let mut tampered = env;
    tampered.body.bundle_id = "tampered".into();
    assert_eq!(
        tampered.verify_and_apply(&trusted, &mut crdt, &mut mounts, &mut ssm),
        Err(CapsuleSsmError::PayloadDigestMismatch)
    );
}

/// CAP-14902 CAP-14910 CAP-15035 CAP-15141 CAP-15152 CAP-15154 CAP-15160 CAP-15260 CAP-15410 CAP-15485 CAP-15685 CAP-15760 CAP-15766 CAP-15777 CAP-15779 CAP-15785 CAP-15810 CAP-15985 CAP-16110 CAP-16204 CAP-16229 CAP-16254 CAP-16279 CAP-16304 CAP-16325 CAP-16329 CAP-16354 CAP-16360 CAP-16379 CAP-16385 CAP-16404 CAP-16429 CAP-16454 CAP-16479 CAP-16616 CAP-16627 CAP-16629 CAP-16635 CAP-16710 CAP-16835: all 40 route invariant matrix contracts.
#[test]
fn wave2_route_invariants_matrix_all_40_endpoints() {
    assert_eq!(ROUTE_CAP_MATRIX.len(), 40);
    let mut seen = BTreeSet::new();
    for entry in ROUTE_CAP_MATRIX {
        assert!(seen.insert(entry.cap_id), "duplicate CAP-{}", entry.cap_id);
        assert!(
            verify_route_cap_invariant(entry.cap_id).unwrap(),
            "failed CAP-{} ({} {})",
            entry.cap_id,
            entry.method,
            entry.path
        );
    }
    assert_eq!(
        verify_route_cap_invariant(99999),
        Err(RouteInvariantError::UnknownCapId(99999))
    );

    let a = compute_deterministic_replay_lock(1, 7, b"hello");
    let b = compute_deterministic_replay_lock(1, 7, b"hello");
    let c = compute_deterministic_replay_lock(1, 8, b"hello");
    let d = compute_deterministic_replay_lock(9, 7, b"hello");
    assert_eq!(a, b);
    assert_ne!(a.digest_sha256_hex, c.digest_sha256_hex);
    assert_ne!(a.digest_sha256_hex, d.digest_sha256_hex);

    let payload = b"heatmap-bytes".to_vec();
    let hdr = WireFrameHeader {
        flags: 0,
        route_id: 3,
        payload_kind: WirePayloadKind::InlineBytes,
        payload_len: payload.len() as u32,
        artifact_hash12: [0u8; 12],
    };
    let frame = encode_wire_v1_frame(&hdr, &payload).unwrap();
    let (dec, body) = decode_wire_v1_frame(&frame).unwrap();
    assert_eq!(dec, hdr);
    assert_eq!(body, payload.as_slice());
    let mut bad = frame;
    bad[10] ^= 0x01;
    assert_eq!(
        decode_wire_v1_frame(&bad),
        Err(RouteInvariantError::WireChecksumMismatch)
    );
    assert_eq!(
        parse_artifact_ref("art_NOTHEX123456"),
        Err(RouteInvariantError::InvalidArtifactRef)
    );

    let env = sanitize_error_envelope(
        500,
        "airlock_error",
        "thread 'main' panicked at /home/u/.cargo/foo.rs:10 SELECT * FROM secrets Bearer tok_abc",
    );
    let wire = serde_json::to_string(&env).unwrap();
    assert!(wire.contains("err_"));
    assert!(!wire.contains("panicked"));
    assert!(!wire.contains("SELECT"));
    assert!(!wire.contains("Bearer"));
    assert!(!wire.contains("/home/u"));

    let mut probes: Vec<[u8; 32]> = (0..CANARY_SUITE_PROBES)
        .map(|i| expected_canary_probe_digest(15, i))
        .collect();
    probes[73][0] ^= 0xFF;
    assert_eq!(
        evaluate_canary_suite(15, &probes).unwrap(),
        CanaryVerdict::RollbackRequired {
            route_id: 15,
            first_regressed_probe: 73,
            observed_pass_count: 127,
        }
    );
    assert_eq!(
        evaluate_canary_suite(15, &probes[..10]),
        Err(RouteInvariantError::IncompleteCanarySuite(10))
    );

    let token = PreemptiveYieldToken::new();
    let worker_token = token.clone();
    let handle = std::thread::spawn(move || loop {
        match worker_token.cooperative_poll() {
            YieldOutcome::Continue => std::thread::yield_now(),
            other => return other,
        }
    });
    token.cancel();
    let outcome = handle.join().unwrap();
    assert!(matches!(outcome, YieldOutcome::Cancelled { .. }));
}
