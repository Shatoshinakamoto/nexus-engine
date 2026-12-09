// =============================================================================
// File: crates/nexus-p2p-profile/tests/node_core_vectors.rs
// Security: NIST SP 800-53 IA-5 / SC-7, CWE-20, CWE-78, CWE-347, CWE-918.
// Purpose: Differential protocol test suite for `nexus_p2p_profile::node_core`
//          against the signed Ed25519 discovery vectors from upstream
//          `Shatoshinakamoto/nexus-p2p-ide` (`core/tests/vectors/discovery-vectors.json`),
//          `.p2pjoin` enrollment rules, `options.json` argv generation,
//          `ollama-guard`, and `P2PGPU-PLAN-V1` binary ExecutionPlan encoding.
// =============================================================================

use nexus_p2p_profile::{
    build_node_runner_argv, check_ollama_guard_request, decode_p2pg_plan, encode_p2pg_plan,
    parse_and_validate_p2pjoin, plan_proportional_layer_slices, verify_p2p_advert,
    verify_p2p_probe_reply, ModelSliceRole, NodeRunnerOptions, P2pSlicePeerInput, P2PG_MAGIC,
};
use serde_json::json;

const NOW: i64 = 1_800_000_100;

const SIGNED_ADVERT: &str = "{\"contact\":\"\",\"endpoints\":{\"api\":\"https://gw.example.org/\",\"attach\":\"https://gw.example.org:8090/\",\"probe\":\"https://gw.example.org/v1/probe\"},\"enrollment\":\"approval\",\"expires_at\":1800003600,\"gateway_id\":\"fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef\",\"hub_public_key\":\"\",\"hub_url\":\"\",\"issued_at\":1800000000,\"node_gateway_id\":\"gw-1\",\"node_public_key\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"offers_public\":false,\"public_key\":\"6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=\",\"seq\":1,\"sig\":\"HG8OYFFurB0hnNzhZ215l5vQcVrFh0OjQ3Rrk9pvfK20sz2OwOO+V2SI18bNYZQzibMHaLkrW7I9lb6fyKGZDg==\",\"summary\":{\"models\":[\"llama3.2:1b\"],\"nodes\":{\"private\":0,\"public\":2,\"trusted\":1},\"region\":\"eu\"},\"terms_url\":\"\",\"v\":1}";

const SIGNED_ADVERT_REACH: &str = "{\"contact\":\"\",\"endpoints\":{\"api\":\"https://fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef.reach.p2p-ai.invalid/\",\"attach\":\"https://fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef.reach.p2p-ai.invalid:8090/\",\"probe\":\"https://fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef.reach.p2p-ai.invalid/v1/probe\"},\"enrollment\":\"approval\",\"expires_at\":1800003600,\"gateway_id\":\"fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef\",\"hub_public_key\":\"\",\"hub_url\":\"\",\"issued_at\":1800000000,\"node_gateway_id\":\"gw-1\",\"node_public_key\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"offers_public\":false,\"public_key\":\"6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=\",\"reach\":{\"relays\":[\"https://relay.example.org/\"],\"rendezvous\":[\"https://hub.example.org/\"]},\"seq\":2,\"sig\":\"MgCQwj6rgJwOdVAUUMdBx2jGYLVPl+07dKIBC9hxkKCoJI1wnwLHHNWmfZVy94RPvTdWy5rnaDMqyWWEsQKzBA==\",\"summary\":{\"models\":[\"llama3.2:1b\"],\"nodes\":{\"private\":0,\"public\":2,\"trusted\":1},\"region\":\"eu\"},\"terms_url\":\"\",\"v\":1}";

const SIGNED_ADVERT_CLIENT: &str = "{\"client_access\":{\"api_url\":\"https://gw.example.org/\",\"features\":[\"chat\",\"openai_api\"],\"logs_prompts\":true,\"mode\":\"signup\",\"retention_days\":30,\"signup_url\":\"https://gw.example.org/signup\",\"terms_url\":\"https://gw.example.org/terms\"},\"contact\":\"\",\"endpoints\":{\"api\":\"https://gw.example.org/\",\"attach\":\"https://gw.example.org:8090/\",\"probe\":\"https://gw.example.org/v1/probe\"},\"enrollment\":\"approval\",\"expires_at\":1800003600,\"gateway_id\":\"fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef\",\"hub_public_key\":\"\",\"hub_url\":\"\",\"issued_at\":1800000000,\"node_gateway_id\":\"gw-1\",\"node_public_key\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"offers_public\":false,\"public_key\":\"6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=\",\"seq\":3,\"sig\":\"Bxng/5nmCD1ZH53OK7itKMHUONnFkoWlGMRScBnojqQ/SoP4oH2eK1pTiQgv643lvoXwMz7xy9X+zMVMQQOuCw==\",\"summary\":{\"models\":[\"llama3.2:1b\"],\"nodes\":{\"private\":0,\"public\":2,\"trusted\":1},\"region\":\"eu\"},\"terms_url\":\"\",\"v\":1}";

const SIGNED_PROBE: &str = "{\"gateway_id\":\"fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef\",\"nonce\":\"00112233445566778899aabbccddeeff\",\"sig\":\"2qQSi99avFBceB4jOoU4Ulr/6JgCIIJjHDw03S4lzuZBtcX0xEJyoV7DNdj1zKkJeHa/zfc38qFNZDCJPkOWCg==\",\"ts\":1800000100}";

#[test]
fn verifies_upstream_p2p_ai_ed25519_adverts_and_probe() {
    let ad = verify_p2p_advert(SIGNED_ADVERT, NOW, false).unwrap();
    assert_eq!(ad.gateway_id, "fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef");
    assert_eq!(ad.seq, 1);
    assert_eq!(ad.region, "eu");
    assert_eq!(ad.models, vec!["llama3.2:1b"]);
    assert!(verify_p2p_probe_reply(
        SIGNED_PROBE,
        "00112233445566778899aabbccddeeff",
        &ad,
        NOW
    ));
    assert!(!verify_p2p_probe_reply(
        SIGNED_PROBE,
        "wrong_nonce_value",
        &ad,
        NOW
    ));

    let ad_reach = verify_p2p_advert(SIGNED_ADVERT_REACH, NOW, false).unwrap();
    assert_eq!(ad_reach.seq, 2);

    let ad_client = verify_p2p_advert(SIGNED_ADVERT_CLIENT, NOW, false).unwrap();
    assert_eq!(ad_client.client.as_ref().unwrap().mode, "signup");

    // Tampering with seq invalidates Ed25519 signature (`bad_signature`).
    let tampered = SIGNED_ADVERT.replace("\"seq\":1", "\"seq\":9");
    assert_eq!(
        verify_p2p_advert(&tampered, NOW, false),
        Err("bad_signature")
    );
}

#[test]
fn validates_p2pjoin_options_argv_and_ollama_guard() {
    let join_ok = json!({
        "version": 1,
        "gateway_id": "fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef",
        "attach_url": "wss://gw.example.org:8090/attach",
        "enrollment_token": "enr_0123456789abcdef0123456789abcdef",
        "ca_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
        "expires_at": NOW + 600
    })
    .to_string();
    let doc = parse_and_validate_p2pjoin(&join_ok, NOW, false).unwrap();
    assert_eq!(doc.version, 1);

    // Private IPv4 SSRF in attach_url is rejected (`CWE-918`).
    let join_ssrf = join_ok.replace("gw.example.org", "192.168.1.50");
    assert_eq!(
        parse_and_validate_p2pjoin(&join_ssrf, NOW, false),
        Err("join_bad_attach_url")
    );

    let argv = build_node_runner_argv(&NodeRunnerOptions {
        backend: "nexus-proxy".to_string(),
        backend_port: 11435,
        token_file: "/home/alice/.config/nexus/p2p-token".to_string(),
        max_concurrent: 4,
        advertise_models: vec!["llama3.2:1b".to_string()],
    })
    .unwrap();
    assert_eq!(argv[0], "--backend");
    assert_eq!(argv[3], "http://127.0.0.1:11435");

    assert!(check_ollama_guard_request("GET", "/api/tags", None).is_ok());
    assert!(check_ollama_guard_request("DELETE", "/api/delete", None).is_err());
    assert!(
        check_ollama_guard_request("POST", "/api/pull", Some(&json!({"insecure": true}))).is_err()
    );
}

#[test]
fn encodes_and_decodes_p2pg_execution_plan_and_refuses_diffusion_slicing() {
    let peers = vec![
        P2pSlicePeerInput {
            peer_id: "node-rx7900xt".to_string(),
            usable_vram_mb: 20_480,
            throughput_toks_x10: 420,
        },
        P2pSlicePeerInput {
            peer_id: "node-rtx4070".to_string(),
            usable_vram_mb: 12_288,
            throughput_toks_x10: 350,
        },
    ];
    assert!(plan_proportional_layer_slices(
        ModelSliceRole::DiffusionDenoiser,
        [0xabu8; 32],
        32,
        &peers
    )
    .is_err());

    let plan = plan_proportional_layer_slices(
        ModelSliceRole::AutoregressiveOrSsm,
        [0xabu8; 32],
        32,
        &peers,
    )
    .unwrap();
    assert_eq!(plan.assignments[0].layer_start, 0);
    assert_eq!(plan.assignments[1].layer_end, 32);
    assert!(plan.assignments[0].layer_end > 16);

    let mut wire = encode_p2pg_plan(&plan).unwrap();
    assert_eq!(&wire[0..4], &P2PG_MAGIC);
    assert_eq!(decode_p2pg_plan(&wire).unwrap(), plan);

    let last = wire.len() - 1;
    wire[last] ^= 0x01;
    assert_eq!(decode_p2pg_plan(&wire), Err("bad_p2pg_checksum"));
}
