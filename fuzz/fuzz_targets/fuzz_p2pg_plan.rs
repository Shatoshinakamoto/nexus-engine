#![no_main]
//! ADR-038 E4: hostile bytes into the plan decoder (raw and base64) and the activation, error-body and SPIFFE /
//! certificate parsers of the stage protocol. Accepted plans must be canonical (re-encode to the same bytes).

use libfuzzer_sys::fuzz_target;
use nexus_p2pg::plan::{decode_plan, decode_plan_b64, encode_plan, validate_structure};
use nexus_p2pg::seal::{decode_activation, decode_stage_error, decode_token_event, StageLimits};
use nexus_p2pg::serve::parse_serve_request;
use nexus_p2pg::spiffe::{parse_spiffe_peer_id, peer_id_from_cert};

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = decode_plan(data) {
        assert_eq!(encode_plan(&p), data);
        let _ = validate_structure(&p);
    }
    let _ = decode_plan_b64(data);
    let lim = StageLimits { max_tokens_per_frame: 4, max_ctx: 64, max_embd: 64 };
    if let Ok(a) = decode_activation(data, &lim) {
        assert_eq!(a.hidden.len(), (a.n_tokens * a.n_embd) as usize);
        assert!(a.hidden.iter().all(|f| f.is_finite()));
    }
    let _ = decode_stage_error(data);
    let _ = decode_token_event(data);
    let _ = parse_spiffe_peer_id(data, "");
    let _ = peer_id_from_cert(data, "");
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_serve_request(s);
    }
});
