//! Fourth mode Domains III-V deep-expansion rows (CAP-3861..CAP-6860), contract level.
//!
//! Purpose: each test runs ONE copy (#1..#8) of ONE III-V deep topic engine
//! (`nexus_runtime::fourth_mode_iii_v_deep`, on the generic `fourth_mode_deep_record` engine)
//! through 24 of the 25 quality columns of the shared harness (`fourth_mode_deep_grid`) and asserts
//! that the evidence ids are exactly the ids on its doc line. Before the columns run, the test
//! proves the topic's real primitive ran: every framed record comes back as an output line and each
//! output passes `verify` (re-run equality plus an independent check of the topic invariant).
//!
//! Not claimed (stays open): column 16 (WebGPU / Vulkan co-execution, owner's GPU). Column 2 uses
//! the real io_uring / IoRing ring arena (`check_prefetch`); a kernel that refuses io_uring fails it.
//!
//! Inputs are deterministic fixtures; scratch directories are unique per test (pid + counter) and
//! removed at the end. Security: exercises the tamper, cross-tenant, stale-state, secret-leak,
//! quarantine and tombstone refusals of the harness (NIST SI-7, SC-28, AU-10; CWE-200, CWE-502).
//! The cell tests below are generated (one literal test per cell, because the FM-V evidence script
//! reads literal `/// CAP-...:` doc lines).

use nexus_runtime::fourth_mode_deep_grid::*;
use nexus_runtime::fourth_mode_deep_record::{record_stream, RecordEngine, RecordTopic};
use nexus_runtime::fourth_mode_iii_v_deep::*;
use nexus_runtime::fourth_mode_world_swe_deep::{frame_record, output_records};
use serde_json::Value;

fn scratch(tag: &str) -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("nexus_iiiv_deep_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The topic primitive really ran: one output line per framed record, no error, and each output
/// passes the topic's independent check.
fn assert_topic_ran(t: IiiVDeepTopic, e: &mut IiiVDeepEngine, records: &[Value]) {
    let s0 = e.save_state();
    let mut stream = Vec::new();
    for r in records {
        stream.extend(frame_record(r).unwrap());
    }
    let out = e.run(&stream).unwrap();
    e.load_state(&s0).unwrap();
    let lines = output_records(&out);
    assert_eq!(
        lines.len(),
        records.len(),
        "{t:?}: one output line per record"
    );
    for (i, (line, rec)) in lines.iter().zip(records).enumerate() {
        assert!(line.get("error").is_none(), "{t:?} record {i}: {line}");
        let op = rec["op"].as_str().unwrap();
        assert_eq!(line["op"], op);
        assert_eq!(line["seq"], i as u64);
        t.verify(op, &rec["in"], &line["out"])
            .unwrap_or_else(|x| panic!("{t:?} record {i} ({op}): {x}"));
    }
}

fn run_cell(t: IiiVDeepTopic, copy: u8, want: &[u32]) {
    let all: Vec<IiiVDeepEngine> = (1..=8).map(|c| RecordEngine::new(t, c).unwrap()).collect();
    let refs: Vec<&dyn DeepEngine> = all.iter().map(|x| x as &dyn DeepEngine).collect();
    assert_distinct_configs(&refs).unwrap();
    let mut e = RecordEngine::new(t, copy).unwrap();
    let cfg = e.config().clone();
    let recs: Vec<Value> = (0..4).map(|k| t.record(&cfg, k).unwrap()).collect();
    assert_topic_ran(t, &mut e, &recs);
    let x = record_stream(t, &cfg, 0, 2).unwrap();
    let inputs: Vec<Vec<u8>> = (0..4)
        .map(|k| record_stream(t, &cfg, k, 1).unwrap())
        .collect();
    let big = record_stream(t, &cfg, 0, 8).unwrap();
    let dir = scratch(&format!("{}_{copy}", t.slug()));
    let root = nexus_runtime::tenancy::RootKey::load_or_create(&dir.join("tenant.key")).unwrap();
    let mut roots = Vec::new();
    for (i, (a, tot, temp, bat, f)) in [
        (12_000_000u64, 16_000_000u64, 50_000i64, None, 1.0f32),
        (1_000_000, 16_000_000, 50_000, None, 0.25),
        (12_000_000, 16_000_000, 81_000, None, 0.5),
        (
            12_000_000,
            16_000_000,
            50_000,
            Some(("Discharging", 15u8)),
            0.5,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let r = dir.join(format!("sysfs{i}"));
        write_fake_sysfs(&r, a, tot, temp, 85_000, bat).unwrap();
        roots.push((r, f));
    }
    let ev = vec![
        check_zero_copy(&mut e, &x).unwrap(),
        check_ternary_lut(&mut e, &x).unwrap(),
        check_prefetch(&mut e, &x, &dir).unwrap(),
        check_ssm_coupling(&mut e, &x).unwrap(),
        check_merkle(&mut e, &x).unwrap(),
        check_cow_overlay(&mut e, &inputs[0], &inputs[1]).unwrap(),
        check_verifier_gate(&mut e, &x).unwrap(),
        check_tenant(&mut e, &inputs[0], &inputs[1], &root).unwrap(),
        check_power(&mut e, &inputs, &roots).unwrap(),
        check_savepoint(&mut e, &inputs[0], &inputs[1]).unwrap(),
        check_divergence(&mut e, &x).unwrap(),
        check_sqlite_acid(&mut e, &inputs, &dir.join("deep.db")).unwrap(),
        check_airlock_interception(&mut e, &x[..5], &big).unwrap(),
        check_anchor_alignment(&mut e, &inputs[0], &inputs[1]).unwrap(),
        check_canary(&mut e, &inputs, 0.05).unwrap(),
        check_novelty(&mut e, &inputs).unwrap(),
        check_bitemporal(
            &mut e,
            &[inputs[0].clone(), inputs[1].clone(), inputs[2].clone()],
            &x,
        )
        .unwrap(),
        check_outbound_scrub(&mut e, &x).unwrap(),
        check_quarantine(&mut e, &inputs, 0.9).unwrap(),
        check_proof_receipt(&mut e, &x).unwrap(),
        check_sla(&mut e, &x).unwrap(),
        check_attribution(&mut e, &x).unwrap(),
        check_tombstone(&mut e, &inputs, 1).unwrap(),
        check_telemetry(&mut e, &inputs).unwrap(),
    ];
    let mut got: Vec<u32> = ev.iter().map(|v| v.cap_id).collect();
    got.sort_unstable();
    assert_eq!(got, want, "evidence ids must equal the doc-line ids");
    assert!(ev
        .iter()
        .all(|v| v.copy == copy && v.config_sha256 == cfg.sha256()));
    // The engine is left exactly as it started (every check restores state).
    assert_eq!(
        e.save_state(),
        IiiVDeepEngine::new(t, copy).unwrap().save_state()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Stream framing, op allow-list and state loading refuse garbage (no CAP claim).
#[test]
fn iii_v_deep_refusals() {
    let mut e = IiiVDeepEngine::new(IiiVDeepTopic::Blt, 1).unwrap();
    // An op from another topic is refused with an error line, not run.
    let rec = serde_json::json!({"op": "lion4", "in": {}});
    let out = e.run(&frame_record(&rec).unwrap()).unwrap();
    let l = output_records(&out);
    assert!(l[0]["error"].as_str().unwrap().contains("not served"));
    // Garbage and an over-long length field are skipped; state round-trips; bad state is refused.
    let mut junk = b"\x1eNXWRzzzzzzzz:".to_vec();
    junk.extend(b"\x1eNXWRffffffff:");
    assert!(output_records(&e.run(&junk).unwrap()).is_empty());
    let s = e.save_state();
    let mut bad = s.clone();
    bad[0] ^= 1;
    assert!(e.load_state(&bad).is_err());
    assert!(e.load_state(&s[..s.len() - 1]).is_err());
    e.load_state(&s).unwrap();
    // Oversized / non-finite record inputs are refused by the primitives' input checks.
    assert!(run_op(
        "blt",
        &serde_json::json!({"text": "x".repeat(MAX_TEXT + 1), "threshold": 1.0, "max_patch": 4})
    )
    .is_err());
    assert!(run_op("lion4", &serde_json::json!({"n": 16, "steps": 1, "lr": 0.1, "beta1": 0.9, "beta2": 0.99, "wd": 0.0, "seed": 1, "budget": LION_CEILING + 1})).is_err());
    assert!(Lion4BitTrainer::new(8 << 20, LION_CEILING).is_err());
    assert!(run_op("ollama_gguf", &serde_json::json!({"version": 3, "tensors": [{"name": "../evil", "rows": 1, "cols": 1, "seed": 1}], "chunk": 4, "cell": 4, "tamper": false})).is_err());
    // A tampered Ollama blob is refused before anything is transcoded.
    let cfg = IiiVDeepTopic::Transcoder.config(1).unwrap();
    let tam = IiiVDeepTopic::Transcoder.record(&cfg, 3).unwrap();
    assert_eq!(tam["in"]["tamper"], true);
    let o = run_op("ollama_gguf", &tam["in"]).unwrap();
    assert_eq!(o["verified"], false);
    // A forged output fails the independent checks.
    let r = IiiVDeepTopic::Mitosis
        .record(&IiiVDeepTopic::Mitosis.config(2).unwrap(), 0)
        .unwrap();
    let mut o = run_op("mitosis", &r["in"]).unwrap();
    o["birth_output_delta"] = serde_json::json!(0.5);
    assert!(verify_op("mitosis", &r["in"], &o).is_err());
}

/// Every topic, every copy: the record fixtures run and verify (fast pre-check, no CAP claim).
#[test]
fn iii_v_deep_all_fixtures_verify() {
    for t in IIIV_DEEP_TOPICS {
        for c in 1..=8u8 {
            let cfg = t.config(c).unwrap();
            for k in 0..4 {
                let r = t.record(&cfg, k).unwrap();
                let op = r["op"].as_str().unwrap();
                let o = run_op(op, &r["in"])
                    .unwrap_or_else(|x| panic!("{t:?} #{c} rec {k} ({op}): {x}"));
                t.verify(op, &r["in"], &o)
                    .unwrap_or_else(|x| panic!("{t:?} #{c} rec {k} ({op}): {x}"));
            }
        }
    }
}

/// CAP-3861 CAP-3862 CAP-3863 CAP-3864 CAP-3865 CAP-3866 CAP-3867 CAP-3868 CAP-3869 CAP-3870 CAP-3871 CAP-3872 CAP-3873 CAP-3874 CAP-3875 CAP-3876 CAP-3878 CAP-3879 CAP-3880 CAP-3881 CAP-3882 CAP-3883 CAP-3884 CAP-3885: Meta BLT entropy-patched byte-latent codec #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_blt_c1() {
    run_cell(
        IiiVDeepTopic::Blt,
        1,
        &[
            3861, 3862, 3863, 3864, 3865, 3866, 3867, 3868, 3869, 3870, 3871, 3872, 3873, 3874,
            3875, 3876, 3878, 3879, 3880, 3881, 3882, 3883, 3884, 3885,
        ],
    );
}

/// CAP-3886 CAP-3887 CAP-3888 CAP-3889 CAP-3890 CAP-3891 CAP-3892 CAP-3893 CAP-3894 CAP-3895 CAP-3896 CAP-3897 CAP-3898 CAP-3899 CAP-3900 CAP-3901 CAP-3903 CAP-3904 CAP-3905 CAP-3906 CAP-3907 CAP-3908 CAP-3909 CAP-3910: Meta BLT entropy-patched byte-latent codec #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_blt_c2() {
    run_cell(
        IiiVDeepTopic::Blt,
        2,
        &[
            3886, 3887, 3888, 3889, 3890, 3891, 3892, 3893, 3894, 3895, 3896, 3897, 3898, 3899,
            3900, 3901, 3903, 3904, 3905, 3906, 3907, 3908, 3909, 3910,
        ],
    );
}

/// CAP-3911 CAP-3912 CAP-3913 CAP-3914 CAP-3915 CAP-3916 CAP-3917 CAP-3918 CAP-3919 CAP-3920 CAP-3921 CAP-3922 CAP-3923 CAP-3924 CAP-3925 CAP-3926 CAP-3928 CAP-3929 CAP-3930 CAP-3931 CAP-3932 CAP-3933 CAP-3934 CAP-3935: Meta BLT entropy-patched byte-latent codec #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_blt_c3() {
    run_cell(
        IiiVDeepTopic::Blt,
        3,
        &[
            3911, 3912, 3913, 3914, 3915, 3916, 3917, 3918, 3919, 3920, 3921, 3922, 3923, 3924,
            3925, 3926, 3928, 3929, 3930, 3931, 3932, 3933, 3934, 3935,
        ],
    );
}

/// CAP-3936 CAP-3937 CAP-3938 CAP-3939 CAP-3940 CAP-3941 CAP-3942 CAP-3943 CAP-3944 CAP-3945 CAP-3946 CAP-3947 CAP-3948 CAP-3949 CAP-3950 CAP-3951 CAP-3953 CAP-3954 CAP-3955 CAP-3956 CAP-3957 CAP-3958 CAP-3959 CAP-3960: Meta BLT entropy-patched byte-latent codec #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_blt_c4() {
    run_cell(
        IiiVDeepTopic::Blt,
        4,
        &[
            3936, 3937, 3938, 3939, 3940, 3941, 3942, 3943, 3944, 3945, 3946, 3947, 3948, 3949,
            3950, 3951, 3953, 3954, 3955, 3956, 3957, 3958, 3959, 3960,
        ],
    );
}

/// CAP-3961 CAP-3962 CAP-3963 CAP-3964 CAP-3965 CAP-3966 CAP-3967 CAP-3968 CAP-3969 CAP-3970 CAP-3971 CAP-3972 CAP-3973 CAP-3974 CAP-3975 CAP-3976 CAP-3978 CAP-3979 CAP-3980 CAP-3981 CAP-3982 CAP-3983 CAP-3984 CAP-3985: Meta BLT entropy-patched byte-latent codec #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_blt_c5() {
    run_cell(
        IiiVDeepTopic::Blt,
        5,
        &[
            3961, 3962, 3963, 3964, 3965, 3966, 3967, 3968, 3969, 3970, 3971, 3972, 3973, 3974,
            3975, 3976, 3978, 3979, 3980, 3981, 3982, 3983, 3984, 3985,
        ],
    );
}

/// CAP-3986 CAP-3987 CAP-3988 CAP-3989 CAP-3990 CAP-3991 CAP-3992 CAP-3993 CAP-3994 CAP-3995 CAP-3996 CAP-3997 CAP-3998 CAP-3999 CAP-4000 CAP-4001 CAP-4003 CAP-4004 CAP-4005 CAP-4006 CAP-4007 CAP-4008 CAP-4009 CAP-4010: Meta BLT entropy-patched byte-latent codec #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_blt_c6() {
    run_cell(
        IiiVDeepTopic::Blt,
        6,
        &[
            3986, 3987, 3988, 3989, 3990, 3991, 3992, 3993, 3994, 3995, 3996, 3997, 3998, 3999,
            4000, 4001, 4003, 4004, 4005, 4006, 4007, 4008, 4009, 4010,
        ],
    );
}

/// CAP-4011 CAP-4012 CAP-4013 CAP-4014 CAP-4015 CAP-4016 CAP-4017 CAP-4018 CAP-4019 CAP-4020 CAP-4021 CAP-4022 CAP-4023 CAP-4024 CAP-4025 CAP-4026 CAP-4028 CAP-4029 CAP-4030 CAP-4031 CAP-4032 CAP-4033 CAP-4034 CAP-4035: Meta BLT entropy-patched byte-latent codec #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_blt_c7() {
    run_cell(
        IiiVDeepTopic::Blt,
        7,
        &[
            4011, 4012, 4013, 4014, 4015, 4016, 4017, 4018, 4019, 4020, 4021, 4022, 4023, 4024,
            4025, 4026, 4028, 4029, 4030, 4031, 4032, 4033, 4034, 4035,
        ],
    );
}

/// CAP-4036 CAP-4037 CAP-4038 CAP-4039 CAP-4040 CAP-4041 CAP-4042 CAP-4043 CAP-4044 CAP-4045 CAP-4046 CAP-4047 CAP-4048 CAP-4049 CAP-4050 CAP-4051 CAP-4053 CAP-4054 CAP-4055 CAP-4056 CAP-4057 CAP-4058 CAP-4059 CAP-4060: Meta BLT entropy-patched byte-latent codec #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_blt_c8() {
    run_cell(
        IiiVDeepTopic::Blt,
        8,
        &[
            4036, 4037, 4038, 4039, 4040, 4041, 4042, 4043, 4044, 4045, 4046, 4047, 4048, 4049,
            4050, 4051, 4053, 4054, 4055, 4056, 4057, 4058, 4059, 4060,
        ],
    );
}

/// CAP-4061 CAP-4062 CAP-4063 CAP-4064 CAP-4065 CAP-4066 CAP-4067 CAP-4068 CAP-4069 CAP-4070 CAP-4071 CAP-4072 CAP-4073 CAP-4074 CAP-4075 CAP-4076 CAP-4078 CAP-4079 CAP-4080 CAP-4081 CAP-4082 CAP-4083 CAP-4084 CAP-4085: Coconut continuous latent thought BFS reasoner #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_coconut_c1() {
    run_cell(
        IiiVDeepTopic::Coconut,
        1,
        &[
            4061, 4062, 4063, 4064, 4065, 4066, 4067, 4068, 4069, 4070, 4071, 4072, 4073, 4074,
            4075, 4076, 4078, 4079, 4080, 4081, 4082, 4083, 4084, 4085,
        ],
    );
}

/// CAP-4086 CAP-4087 CAP-4088 CAP-4089 CAP-4090 CAP-4091 CAP-4092 CAP-4093 CAP-4094 CAP-4095 CAP-4096 CAP-4097 CAP-4098 CAP-4099 CAP-4100 CAP-4101 CAP-4103 CAP-4104 CAP-4105 CAP-4106 CAP-4107 CAP-4108 CAP-4109 CAP-4110: Coconut continuous latent thought BFS reasoner #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_coconut_c2() {
    run_cell(
        IiiVDeepTopic::Coconut,
        2,
        &[
            4086, 4087, 4088, 4089, 4090, 4091, 4092, 4093, 4094, 4095, 4096, 4097, 4098, 4099,
            4100, 4101, 4103, 4104, 4105, 4106, 4107, 4108, 4109, 4110,
        ],
    );
}

/// CAP-4111 CAP-4112 CAP-4113 CAP-4114 CAP-4115 CAP-4116 CAP-4117 CAP-4118 CAP-4119 CAP-4120 CAP-4121 CAP-4122 CAP-4123 CAP-4124 CAP-4125 CAP-4126 CAP-4128 CAP-4129 CAP-4130 CAP-4131 CAP-4132 CAP-4133 CAP-4134 CAP-4135: Coconut continuous latent thought BFS reasoner #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_coconut_c3() {
    run_cell(
        IiiVDeepTopic::Coconut,
        3,
        &[
            4111, 4112, 4113, 4114, 4115, 4116, 4117, 4118, 4119, 4120, 4121, 4122, 4123, 4124,
            4125, 4126, 4128, 4129, 4130, 4131, 4132, 4133, 4134, 4135,
        ],
    );
}

/// CAP-4136 CAP-4137 CAP-4138 CAP-4139 CAP-4140 CAP-4141 CAP-4142 CAP-4143 CAP-4144 CAP-4145 CAP-4146 CAP-4147 CAP-4148 CAP-4149 CAP-4150 CAP-4151 CAP-4153 CAP-4154 CAP-4155 CAP-4156 CAP-4157 CAP-4158 CAP-4159 CAP-4160: Coconut continuous latent thought BFS reasoner #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_coconut_c4() {
    run_cell(
        IiiVDeepTopic::Coconut,
        4,
        &[
            4136, 4137, 4138, 4139, 4140, 4141, 4142, 4143, 4144, 4145, 4146, 4147, 4148, 4149,
            4150, 4151, 4153, 4154, 4155, 4156, 4157, 4158, 4159, 4160,
        ],
    );
}

/// CAP-4161 CAP-4162 CAP-4163 CAP-4164 CAP-4165 CAP-4166 CAP-4167 CAP-4168 CAP-4169 CAP-4170 CAP-4171 CAP-4172 CAP-4173 CAP-4174 CAP-4175 CAP-4176 CAP-4178 CAP-4179 CAP-4180 CAP-4181 CAP-4182 CAP-4183 CAP-4184 CAP-4185: Coconut continuous latent thought BFS reasoner #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_coconut_c5() {
    run_cell(
        IiiVDeepTopic::Coconut,
        5,
        &[
            4161, 4162, 4163, 4164, 4165, 4166, 4167, 4168, 4169, 4170, 4171, 4172, 4173, 4174,
            4175, 4176, 4178, 4179, 4180, 4181, 4182, 4183, 4184, 4185,
        ],
    );
}

/// CAP-4186 CAP-4187 CAP-4188 CAP-4189 CAP-4190 CAP-4191 CAP-4192 CAP-4193 CAP-4194 CAP-4195 CAP-4196 CAP-4197 CAP-4198 CAP-4199 CAP-4200 CAP-4201 CAP-4203 CAP-4204 CAP-4205 CAP-4206 CAP-4207 CAP-4208 CAP-4209 CAP-4210: Coconut continuous latent thought BFS reasoner #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_coconut_c6() {
    run_cell(
        IiiVDeepTopic::Coconut,
        6,
        &[
            4186, 4187, 4188, 4189, 4190, 4191, 4192, 4193, 4194, 4195, 4196, 4197, 4198, 4199,
            4200, 4201, 4203, 4204, 4205, 4206, 4207, 4208, 4209, 4210,
        ],
    );
}

/// CAP-4211 CAP-4212 CAP-4213 CAP-4214 CAP-4215 CAP-4216 CAP-4217 CAP-4218 CAP-4219 CAP-4220 CAP-4221 CAP-4222 CAP-4223 CAP-4224 CAP-4225 CAP-4226 CAP-4228 CAP-4229 CAP-4230 CAP-4231 CAP-4232 CAP-4233 CAP-4234 CAP-4235: Coconut continuous latent thought BFS reasoner #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_coconut_c7() {
    run_cell(
        IiiVDeepTopic::Coconut,
        7,
        &[
            4211, 4212, 4213, 4214, 4215, 4216, 4217, 4218, 4219, 4220, 4221, 4222, 4223, 4224,
            4225, 4226, 4228, 4229, 4230, 4231, 4232, 4233, 4234, 4235,
        ],
    );
}

/// CAP-4236 CAP-4237 CAP-4238 CAP-4239 CAP-4240 CAP-4241 CAP-4242 CAP-4243 CAP-4244 CAP-4245 CAP-4246 CAP-4247 CAP-4248 CAP-4249 CAP-4250 CAP-4251 CAP-4253 CAP-4254 CAP-4255 CAP-4256 CAP-4257 CAP-4258 CAP-4259 CAP-4260: Coconut continuous latent thought BFS reasoner #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_coconut_c8() {
    run_cell(
        IiiVDeepTopic::Coconut,
        8,
        &[
            4236, 4237, 4238, 4239, 4240, 4241, 4242, 4243, 4244, 4245, 4246, 4247, 4248, 4249,
            4250, 4251, 4253, 4254, 4255, 4256, 4257, 4258, 4259, 4260,
        ],
    );
}

/// CAP-4261 CAP-4262 CAP-4263 CAP-4264 CAP-4265 CAP-4266 CAP-4267 CAP-4268 CAP-4269 CAP-4270 CAP-4271 CAP-4272 CAP-4273 CAP-4274 CAP-4275 CAP-4276 CAP-4278 CAP-4279 CAP-4280 CAP-4281 CAP-4282 CAP-4283 CAP-4284 CAP-4285: Titans / MIRAS (YAAD/MONETA/MEMORA) surprise memory #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_titans_c1() {
    run_cell(
        IiiVDeepTopic::Titans,
        1,
        &[
            4261, 4262, 4263, 4264, 4265, 4266, 4267, 4268, 4269, 4270, 4271, 4272, 4273, 4274,
            4275, 4276, 4278, 4279, 4280, 4281, 4282, 4283, 4284, 4285,
        ],
    );
}

/// CAP-4286 CAP-4287 CAP-4288 CAP-4289 CAP-4290 CAP-4291 CAP-4292 CAP-4293 CAP-4294 CAP-4295 CAP-4296 CAP-4297 CAP-4298 CAP-4299 CAP-4300 CAP-4301 CAP-4303 CAP-4304 CAP-4305 CAP-4306 CAP-4307 CAP-4308 CAP-4309 CAP-4310: Titans / MIRAS (YAAD/MONETA/MEMORA) surprise memory #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_titans_c2() {
    run_cell(
        IiiVDeepTopic::Titans,
        2,
        &[
            4286, 4287, 4288, 4289, 4290, 4291, 4292, 4293, 4294, 4295, 4296, 4297, 4298, 4299,
            4300, 4301, 4303, 4304, 4305, 4306, 4307, 4308, 4309, 4310,
        ],
    );
}

/// CAP-4311 CAP-4312 CAP-4313 CAP-4314 CAP-4315 CAP-4316 CAP-4317 CAP-4318 CAP-4319 CAP-4320 CAP-4321 CAP-4322 CAP-4323 CAP-4324 CAP-4325 CAP-4326 CAP-4328 CAP-4329 CAP-4330 CAP-4331 CAP-4332 CAP-4333 CAP-4334 CAP-4335: Titans / MIRAS (YAAD/MONETA/MEMORA) surprise memory #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_titans_c3() {
    run_cell(
        IiiVDeepTopic::Titans,
        3,
        &[
            4311, 4312, 4313, 4314, 4315, 4316, 4317, 4318, 4319, 4320, 4321, 4322, 4323, 4324,
            4325, 4326, 4328, 4329, 4330, 4331, 4332, 4333, 4334, 4335,
        ],
    );
}

/// CAP-4336 CAP-4337 CAP-4338 CAP-4339 CAP-4340 CAP-4341 CAP-4342 CAP-4343 CAP-4344 CAP-4345 CAP-4346 CAP-4347 CAP-4348 CAP-4349 CAP-4350 CAP-4351 CAP-4353 CAP-4354 CAP-4355 CAP-4356 CAP-4357 CAP-4358 CAP-4359 CAP-4360: Titans / MIRAS (YAAD/MONETA/MEMORA) surprise memory #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_titans_c4() {
    run_cell(
        IiiVDeepTopic::Titans,
        4,
        &[
            4336, 4337, 4338, 4339, 4340, 4341, 4342, 4343, 4344, 4345, 4346, 4347, 4348, 4349,
            4350, 4351, 4353, 4354, 4355, 4356, 4357, 4358, 4359, 4360,
        ],
    );
}

/// CAP-4361 CAP-4362 CAP-4363 CAP-4364 CAP-4365 CAP-4366 CAP-4367 CAP-4368 CAP-4369 CAP-4370 CAP-4371 CAP-4372 CAP-4373 CAP-4374 CAP-4375 CAP-4376 CAP-4378 CAP-4379 CAP-4380 CAP-4381 CAP-4382 CAP-4383 CAP-4384 CAP-4385: Titans / MIRAS (YAAD/MONETA/MEMORA) surprise memory #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_titans_c5() {
    run_cell(
        IiiVDeepTopic::Titans,
        5,
        &[
            4361, 4362, 4363, 4364, 4365, 4366, 4367, 4368, 4369, 4370, 4371, 4372, 4373, 4374,
            4375, 4376, 4378, 4379, 4380, 4381, 4382, 4383, 4384, 4385,
        ],
    );
}

/// CAP-4386 CAP-4387 CAP-4388 CAP-4389 CAP-4390 CAP-4391 CAP-4392 CAP-4393 CAP-4394 CAP-4395 CAP-4396 CAP-4397 CAP-4398 CAP-4399 CAP-4400 CAP-4401 CAP-4403 CAP-4404 CAP-4405 CAP-4406 CAP-4407 CAP-4408 CAP-4409 CAP-4410: Titans / MIRAS (YAAD/MONETA/MEMORA) surprise memory #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_titans_c6() {
    run_cell(
        IiiVDeepTopic::Titans,
        6,
        &[
            4386, 4387, 4388, 4389, 4390, 4391, 4392, 4393, 4394, 4395, 4396, 4397, 4398, 4399,
            4400, 4401, 4403, 4404, 4405, 4406, 4407, 4408, 4409, 4410,
        ],
    );
}

/// CAP-4411 CAP-4412 CAP-4413 CAP-4414 CAP-4415 CAP-4416 CAP-4417 CAP-4418 CAP-4419 CAP-4420 CAP-4421 CAP-4422 CAP-4423 CAP-4424 CAP-4425 CAP-4426 CAP-4428 CAP-4429 CAP-4430 CAP-4431 CAP-4432 CAP-4433 CAP-4434 CAP-4435: Titans / MIRAS (YAAD/MONETA/MEMORA) surprise memory #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_titans_c7() {
    run_cell(
        IiiVDeepTopic::Titans,
        7,
        &[
            4411, 4412, 4413, 4414, 4415, 4416, 4417, 4418, 4419, 4420, 4421, 4422, 4423, 4424,
            4425, 4426, 4428, 4429, 4430, 4431, 4432, 4433, 4434, 4435,
        ],
    );
}

/// CAP-4436 CAP-4437 CAP-4438 CAP-4439 CAP-4440 CAP-4441 CAP-4442 CAP-4443 CAP-4444 CAP-4445 CAP-4446 CAP-4447 CAP-4448 CAP-4449 CAP-4450 CAP-4451 CAP-4453 CAP-4454 CAP-4455 CAP-4456 CAP-4457 CAP-4458 CAP-4459 CAP-4460: Titans / MIRAS (YAAD/MONETA/MEMORA) surprise memory #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_titans_c8() {
    run_cell(
        IiiVDeepTopic::Titans,
        8,
        &[
            4436, 4437, 4438, 4439, 4440, 4441, 4442, 4443, 4444, 4445, 4446, 4447, 4448, 4449,
            4450, 4451, 4453, 4454, 4455, 4456, 4457, 4458, 4459, 4460,
        ],
    );
}

/// CAP-4461 CAP-4462 CAP-4463 CAP-4464 CAP-4465 CAP-4466 CAP-4467 CAP-4468 CAP-4469 CAP-4470 CAP-4471 CAP-4472 CAP-4473 CAP-4474 CAP-4475 CAP-4476 CAP-4478 CAP-4479 CAP-4480 CAP-4481 CAP-4482 CAP-4483 CAP-4484 CAP-4485: TTT-MLP fast-weight & Gated DeltaNet-2 recurrence #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_tttgdn_c1() {
    run_cell(
        IiiVDeepTopic::TttGdn,
        1,
        &[
            4461, 4462, 4463, 4464, 4465, 4466, 4467, 4468, 4469, 4470, 4471, 4472, 4473, 4474,
            4475, 4476, 4478, 4479, 4480, 4481, 4482, 4483, 4484, 4485,
        ],
    );
}

/// CAP-4486 CAP-4487 CAP-4488 CAP-4489 CAP-4490 CAP-4491 CAP-4492 CAP-4493 CAP-4494 CAP-4495 CAP-4496 CAP-4497 CAP-4498 CAP-4499 CAP-4500 CAP-4501 CAP-4503 CAP-4504 CAP-4505 CAP-4506 CAP-4507 CAP-4508 CAP-4509 CAP-4510: TTT-MLP fast-weight & Gated DeltaNet-2 recurrence #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_tttgdn_c2() {
    run_cell(
        IiiVDeepTopic::TttGdn,
        2,
        &[
            4486, 4487, 4488, 4489, 4490, 4491, 4492, 4493, 4494, 4495, 4496, 4497, 4498, 4499,
            4500, 4501, 4503, 4504, 4505, 4506, 4507, 4508, 4509, 4510,
        ],
    );
}

/// CAP-4511 CAP-4512 CAP-4513 CAP-4514 CAP-4515 CAP-4516 CAP-4517 CAP-4518 CAP-4519 CAP-4520 CAP-4521 CAP-4522 CAP-4523 CAP-4524 CAP-4525 CAP-4526 CAP-4528 CAP-4529 CAP-4530 CAP-4531 CAP-4532 CAP-4533 CAP-4534 CAP-4535: TTT-MLP fast-weight & Gated DeltaNet-2 recurrence #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_tttgdn_c3() {
    run_cell(
        IiiVDeepTopic::TttGdn,
        3,
        &[
            4511, 4512, 4513, 4514, 4515, 4516, 4517, 4518, 4519, 4520, 4521, 4522, 4523, 4524,
            4525, 4526, 4528, 4529, 4530, 4531, 4532, 4533, 4534, 4535,
        ],
    );
}

/// CAP-4536 CAP-4537 CAP-4538 CAP-4539 CAP-4540 CAP-4541 CAP-4542 CAP-4543 CAP-4544 CAP-4545 CAP-4546 CAP-4547 CAP-4548 CAP-4549 CAP-4550 CAP-4551 CAP-4553 CAP-4554 CAP-4555 CAP-4556 CAP-4557 CAP-4558 CAP-4559 CAP-4560: TTT-MLP fast-weight & Gated DeltaNet-2 recurrence #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_tttgdn_c4() {
    run_cell(
        IiiVDeepTopic::TttGdn,
        4,
        &[
            4536, 4537, 4538, 4539, 4540, 4541, 4542, 4543, 4544, 4545, 4546, 4547, 4548, 4549,
            4550, 4551, 4553, 4554, 4555, 4556, 4557, 4558, 4559, 4560,
        ],
    );
}

/// CAP-4561 CAP-4562 CAP-4563 CAP-4564 CAP-4565 CAP-4566 CAP-4567 CAP-4568 CAP-4569 CAP-4570 CAP-4571 CAP-4572 CAP-4573 CAP-4574 CAP-4575 CAP-4576 CAP-4578 CAP-4579 CAP-4580 CAP-4581 CAP-4582 CAP-4583 CAP-4584 CAP-4585: TTT-MLP fast-weight & Gated DeltaNet-2 recurrence #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_tttgdn_c5() {
    run_cell(
        IiiVDeepTopic::TttGdn,
        5,
        &[
            4561, 4562, 4563, 4564, 4565, 4566, 4567, 4568, 4569, 4570, 4571, 4572, 4573, 4574,
            4575, 4576, 4578, 4579, 4580, 4581, 4582, 4583, 4584, 4585,
        ],
    );
}

/// CAP-4586 CAP-4587 CAP-4588 CAP-4589 CAP-4590 CAP-4591 CAP-4592 CAP-4593 CAP-4594 CAP-4595 CAP-4596 CAP-4597 CAP-4598 CAP-4599 CAP-4600 CAP-4601 CAP-4603 CAP-4604 CAP-4605 CAP-4606 CAP-4607 CAP-4608 CAP-4609 CAP-4610: TTT-MLP fast-weight & Gated DeltaNet-2 recurrence #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_tttgdn_c6() {
    run_cell(
        IiiVDeepTopic::TttGdn,
        6,
        &[
            4586, 4587, 4588, 4589, 4590, 4591, 4592, 4593, 4594, 4595, 4596, 4597, 4598, 4599,
            4600, 4601, 4603, 4604, 4605, 4606, 4607, 4608, 4609, 4610,
        ],
    );
}

/// CAP-4611 CAP-4612 CAP-4613 CAP-4614 CAP-4615 CAP-4616 CAP-4617 CAP-4618 CAP-4619 CAP-4620 CAP-4621 CAP-4622 CAP-4623 CAP-4624 CAP-4625 CAP-4626 CAP-4628 CAP-4629 CAP-4630 CAP-4631 CAP-4632 CAP-4633 CAP-4634 CAP-4635: TTT-MLP fast-weight & Gated DeltaNet-2 recurrence #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_tttgdn_c7() {
    run_cell(
        IiiVDeepTopic::TttGdn,
        7,
        &[
            4611, 4612, 4613, 4614, 4615, 4616, 4617, 4618, 4619, 4620, 4621, 4622, 4623, 4624,
            4625, 4626, 4628, 4629, 4630, 4631, 4632, 4633, 4634, 4635,
        ],
    );
}

/// CAP-4636 CAP-4637 CAP-4638 CAP-4639 CAP-4640 CAP-4641 CAP-4642 CAP-4643 CAP-4644 CAP-4645 CAP-4646 CAP-4647 CAP-4648 CAP-4649 CAP-4650 CAP-4651 CAP-4653 CAP-4654 CAP-4655 CAP-4656 CAP-4657 CAP-4658 CAP-4659 CAP-4660: TTT-MLP fast-weight & Gated DeltaNet-2 recurrence #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_tttgdn_c8() {
    run_cell(
        IiiVDeepTopic::TttGdn,
        8,
        &[
            4636, 4637, 4638, 4639, 4640, 4641, 4642, 4643, 4644, 4645, 4646, 4647, 4648, 4649,
            4650, 4651, 4653, 4654, 4655, 4656, 4657, 4658, 4659, 4660,
        ],
    );
}

/// CAP-4661 CAP-4662 CAP-4663 CAP-4664 CAP-4665 CAP-4666 CAP-4667 CAP-4668 CAP-4669 CAP-4670 CAP-4671 CAP-4672 CAP-4673 CAP-4674 CAP-4675 CAP-4676 CAP-4678 CAP-4679 CAP-4680 CAP-4681 CAP-4682 CAP-4683 CAP-4684 CAP-4685: Native Sparse Attention, MLA & Diff-Attention block #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_nsamla_c1() {
    run_cell(
        IiiVDeepTopic::NsaMla,
        1,
        &[
            4661, 4662, 4663, 4664, 4665, 4666, 4667, 4668, 4669, 4670, 4671, 4672, 4673, 4674,
            4675, 4676, 4678, 4679, 4680, 4681, 4682, 4683, 4684, 4685,
        ],
    );
}

/// CAP-4686 CAP-4687 CAP-4688 CAP-4689 CAP-4690 CAP-4691 CAP-4692 CAP-4693 CAP-4694 CAP-4695 CAP-4696 CAP-4697 CAP-4698 CAP-4699 CAP-4700 CAP-4701 CAP-4703 CAP-4704 CAP-4705 CAP-4706 CAP-4707 CAP-4708 CAP-4709 CAP-4710: Native Sparse Attention, MLA & Diff-Attention block #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_nsamla_c2() {
    run_cell(
        IiiVDeepTopic::NsaMla,
        2,
        &[
            4686, 4687, 4688, 4689, 4690, 4691, 4692, 4693, 4694, 4695, 4696, 4697, 4698, 4699,
            4700, 4701, 4703, 4704, 4705, 4706, 4707, 4708, 4709, 4710,
        ],
    );
}

/// CAP-4711 CAP-4712 CAP-4713 CAP-4714 CAP-4715 CAP-4716 CAP-4717 CAP-4718 CAP-4719 CAP-4720 CAP-4721 CAP-4722 CAP-4723 CAP-4724 CAP-4725 CAP-4726 CAP-4728 CAP-4729 CAP-4730 CAP-4731 CAP-4732 CAP-4733 CAP-4734 CAP-4735: Native Sparse Attention, MLA & Diff-Attention block #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_nsamla_c3() {
    run_cell(
        IiiVDeepTopic::NsaMla,
        3,
        &[
            4711, 4712, 4713, 4714, 4715, 4716, 4717, 4718, 4719, 4720, 4721, 4722, 4723, 4724,
            4725, 4726, 4728, 4729, 4730, 4731, 4732, 4733, 4734, 4735,
        ],
    );
}

/// CAP-4736 CAP-4737 CAP-4738 CAP-4739 CAP-4740 CAP-4741 CAP-4742 CAP-4743 CAP-4744 CAP-4745 CAP-4746 CAP-4747 CAP-4748 CAP-4749 CAP-4750 CAP-4751 CAP-4753 CAP-4754 CAP-4755 CAP-4756 CAP-4757 CAP-4758 CAP-4759 CAP-4760: Native Sparse Attention, MLA & Diff-Attention block #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_nsamla_c4() {
    run_cell(
        IiiVDeepTopic::NsaMla,
        4,
        &[
            4736, 4737, 4738, 4739, 4740, 4741, 4742, 4743, 4744, 4745, 4746, 4747, 4748, 4749,
            4750, 4751, 4753, 4754, 4755, 4756, 4757, 4758, 4759, 4760,
        ],
    );
}

/// CAP-4761 CAP-4762 CAP-4763 CAP-4764 CAP-4765 CAP-4766 CAP-4767 CAP-4768 CAP-4769 CAP-4770 CAP-4771 CAP-4772 CAP-4773 CAP-4774 CAP-4775 CAP-4776 CAP-4778 CAP-4779 CAP-4780 CAP-4781 CAP-4782 CAP-4783 CAP-4784 CAP-4785: Native Sparse Attention, MLA & Diff-Attention block #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_nsamla_c5() {
    run_cell(
        IiiVDeepTopic::NsaMla,
        5,
        &[
            4761, 4762, 4763, 4764, 4765, 4766, 4767, 4768, 4769, 4770, 4771, 4772, 4773, 4774,
            4775, 4776, 4778, 4779, 4780, 4781, 4782, 4783, 4784, 4785,
        ],
    );
}

/// CAP-4786 CAP-4787 CAP-4788 CAP-4789 CAP-4790 CAP-4791 CAP-4792 CAP-4793 CAP-4794 CAP-4795 CAP-4796 CAP-4797 CAP-4798 CAP-4799 CAP-4800 CAP-4801 CAP-4803 CAP-4804 CAP-4805 CAP-4806 CAP-4807 CAP-4808 CAP-4809 CAP-4810: Native Sparse Attention, MLA & Diff-Attention block #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_nsamla_c6() {
    run_cell(
        IiiVDeepTopic::NsaMla,
        6,
        &[
            4786, 4787, 4788, 4789, 4790, 4791, 4792, 4793, 4794, 4795, 4796, 4797, 4798, 4799,
            4800, 4801, 4803, 4804, 4805, 4806, 4807, 4808, 4809, 4810,
        ],
    );
}

/// CAP-4811 CAP-4812 CAP-4813 CAP-4814 CAP-4815 CAP-4816 CAP-4817 CAP-4818 CAP-4819 CAP-4820 CAP-4821 CAP-4822 CAP-4823 CAP-4824 CAP-4825 CAP-4826 CAP-4828 CAP-4829 CAP-4830 CAP-4831 CAP-4832 CAP-4833 CAP-4834 CAP-4835: Native Sparse Attention, MLA & Diff-Attention block #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_nsamla_c7() {
    run_cell(
        IiiVDeepTopic::NsaMla,
        7,
        &[
            4811, 4812, 4813, 4814, 4815, 4816, 4817, 4818, 4819, 4820, 4821, 4822, 4823, 4824,
            4825, 4826, 4828, 4829, 4830, 4831, 4832, 4833, 4834, 4835,
        ],
    );
}

/// CAP-4836 CAP-4837 CAP-4838 CAP-4839 CAP-4840 CAP-4841 CAP-4842 CAP-4843 CAP-4844 CAP-4845 CAP-4846 CAP-4847 CAP-4848 CAP-4849 CAP-4850 CAP-4851 CAP-4853 CAP-4854 CAP-4855 CAP-4856 CAP-4857 CAP-4858 CAP-4859 CAP-4860: Native Sparse Attention, MLA & Diff-Attention block #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_nsamla_c8() {
    run_cell(
        IiiVDeepTopic::NsaMla,
        8,
        &[
            4836, 4837, 4838, 4839, 4840, 4841, 4842, 4843, 4844, 4845, 4846, 4847, 4848, 4849,
            4850, 4851, 4853, 4854, 4855, 4856, 4857, 4858, 4859, 4860,
        ],
    );
}

/// CAP-4861 CAP-4862 CAP-4863 CAP-4864 CAP-4865 CAP-4866 CAP-4867 CAP-4868 CAP-4869 CAP-4870 CAP-4871 CAP-4872 CAP-4873 CAP-4874 CAP-4875 CAP-4876 CAP-4878 CAP-4879 CAP-4880 CAP-4881 CAP-4882 CAP-4883 CAP-4884 CAP-4885: Append-only Cell Allocation Table grower #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_cat_c1() {
    run_cell(
        IiiVDeepTopic::Cat,
        1,
        &[
            4861, 4862, 4863, 4864, 4865, 4866, 4867, 4868, 4869, 4870, 4871, 4872, 4873, 4874,
            4875, 4876, 4878, 4879, 4880, 4881, 4882, 4883, 4884, 4885,
        ],
    );
}

/// CAP-4886 CAP-4887 CAP-4888 CAP-4889 CAP-4890 CAP-4891 CAP-4892 CAP-4893 CAP-4894 CAP-4895 CAP-4896 CAP-4897 CAP-4898 CAP-4899 CAP-4900 CAP-4901 CAP-4903 CAP-4904 CAP-4905 CAP-4906 CAP-4907 CAP-4908 CAP-4909 CAP-4910: Append-only Cell Allocation Table grower #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_cat_c2() {
    run_cell(
        IiiVDeepTopic::Cat,
        2,
        &[
            4886, 4887, 4888, 4889, 4890, 4891, 4892, 4893, 4894, 4895, 4896, 4897, 4898, 4899,
            4900, 4901, 4903, 4904, 4905, 4906, 4907, 4908, 4909, 4910,
        ],
    );
}

/// CAP-4911 CAP-4912 CAP-4913 CAP-4914 CAP-4915 CAP-4916 CAP-4917 CAP-4918 CAP-4919 CAP-4920 CAP-4921 CAP-4922 CAP-4923 CAP-4924 CAP-4925 CAP-4926 CAP-4928 CAP-4929 CAP-4930 CAP-4931 CAP-4932 CAP-4933 CAP-4934 CAP-4935: Append-only Cell Allocation Table grower #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_cat_c3() {
    run_cell(
        IiiVDeepTopic::Cat,
        3,
        &[
            4911, 4912, 4913, 4914, 4915, 4916, 4917, 4918, 4919, 4920, 4921, 4922, 4923, 4924,
            4925, 4926, 4928, 4929, 4930, 4931, 4932, 4933, 4934, 4935,
        ],
    );
}

/// CAP-4936 CAP-4937 CAP-4938 CAP-4939 CAP-4940 CAP-4941 CAP-4942 CAP-4943 CAP-4944 CAP-4945 CAP-4946 CAP-4947 CAP-4948 CAP-4949 CAP-4950 CAP-4951 CAP-4953 CAP-4954 CAP-4955 CAP-4956 CAP-4957 CAP-4958 CAP-4959 CAP-4960: Append-only Cell Allocation Table grower #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_cat_c4() {
    run_cell(
        IiiVDeepTopic::Cat,
        4,
        &[
            4936, 4937, 4938, 4939, 4940, 4941, 4942, 4943, 4944, 4945, 4946, 4947, 4948, 4949,
            4950, 4951, 4953, 4954, 4955, 4956, 4957, 4958, 4959, 4960,
        ],
    );
}

/// CAP-4961 CAP-4962 CAP-4963 CAP-4964 CAP-4965 CAP-4966 CAP-4967 CAP-4968 CAP-4969 CAP-4970 CAP-4971 CAP-4972 CAP-4973 CAP-4974 CAP-4975 CAP-4976 CAP-4978 CAP-4979 CAP-4980 CAP-4981 CAP-4982 CAP-4983 CAP-4984 CAP-4985: Append-only Cell Allocation Table grower #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_cat_c5() {
    run_cell(
        IiiVDeepTopic::Cat,
        5,
        &[
            4961, 4962, 4963, 4964, 4965, 4966, 4967, 4968, 4969, 4970, 4971, 4972, 4973, 4974,
            4975, 4976, 4978, 4979, 4980, 4981, 4982, 4983, 4984, 4985,
        ],
    );
}

/// CAP-4986 CAP-4987 CAP-4988 CAP-4989 CAP-4990 CAP-4991 CAP-4992 CAP-4993 CAP-4994 CAP-4995 CAP-4996 CAP-4997 CAP-4998 CAP-4999 CAP-5000 CAP-5001 CAP-5003 CAP-5004 CAP-5005 CAP-5006 CAP-5007 CAP-5008 CAP-5009 CAP-5010: Append-only Cell Allocation Table grower #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_cat_c6() {
    run_cell(
        IiiVDeepTopic::Cat,
        6,
        &[
            4986, 4987, 4988, 4989, 4990, 4991, 4992, 4993, 4994, 4995, 4996, 4997, 4998, 4999,
            5000, 5001, 5003, 5004, 5005, 5006, 5007, 5008, 5009, 5010,
        ],
    );
}

/// CAP-5011 CAP-5012 CAP-5013 CAP-5014 CAP-5015 CAP-5016 CAP-5017 CAP-5018 CAP-5019 CAP-5020 CAP-5021 CAP-5022 CAP-5023 CAP-5024 CAP-5025 CAP-5026 CAP-5028 CAP-5029 CAP-5030 CAP-5031 CAP-5032 CAP-5033 CAP-5034 CAP-5035: Append-only Cell Allocation Table grower #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_cat_c7() {
    run_cell(
        IiiVDeepTopic::Cat,
        7,
        &[
            5011, 5012, 5013, 5014, 5015, 5016, 5017, 5018, 5019, 5020, 5021, 5022, 5023, 5024,
            5025, 5026, 5028, 5029, 5030, 5031, 5032, 5033, 5034, 5035,
        ],
    );
}

/// CAP-5036 CAP-5037 CAP-5038 CAP-5039 CAP-5040 CAP-5041 CAP-5042 CAP-5043 CAP-5044 CAP-5045 CAP-5046 CAP-5047 CAP-5048 CAP-5049 CAP-5050 CAP-5051 CAP-5053 CAP-5054 CAP-5055 CAP-5056 CAP-5057 CAP-5058 CAP-5059 CAP-5060: Append-only Cell Allocation Table grower #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_cat_c8() {
    run_cell(
        IiiVDeepTopic::Cat,
        8,
        &[
            5036, 5037, 5038, 5039, 5040, 5041, 5042, 5043, 5044, 5045, 5046, 5047, 5048, 5049,
            5050, 5051, 5053, 5054, 5055, 5056, 5057, 5058, 5059, 5060,
        ],
    );
}

/// CAP-5061 CAP-5062 CAP-5063 CAP-5064 CAP-5065 CAP-5066 CAP-5067 CAP-5068 CAP-5069 CAP-5070 CAP-5071 CAP-5072 CAP-5073 CAP-5074 CAP-5075 CAP-5076 CAP-5078 CAP-5079 CAP-5080 CAP-5081 CAP-5082 CAP-5083 CAP-5084 CAP-5085: surprise-driven expert mitosis & null-space splitter #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_mitosis_c1() {
    run_cell(
        IiiVDeepTopic::Mitosis,
        1,
        &[
            5061, 5062, 5063, 5064, 5065, 5066, 5067, 5068, 5069, 5070, 5071, 5072, 5073, 5074,
            5075, 5076, 5078, 5079, 5080, 5081, 5082, 5083, 5084, 5085,
        ],
    );
}

/// CAP-5086 CAP-5087 CAP-5088 CAP-5089 CAP-5090 CAP-5091 CAP-5092 CAP-5093 CAP-5094 CAP-5095 CAP-5096 CAP-5097 CAP-5098 CAP-5099 CAP-5100 CAP-5101 CAP-5103 CAP-5104 CAP-5105 CAP-5106 CAP-5107 CAP-5108 CAP-5109 CAP-5110: surprise-driven expert mitosis & null-space splitter #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_mitosis_c2() {
    run_cell(
        IiiVDeepTopic::Mitosis,
        2,
        &[
            5086, 5087, 5088, 5089, 5090, 5091, 5092, 5093, 5094, 5095, 5096, 5097, 5098, 5099,
            5100, 5101, 5103, 5104, 5105, 5106, 5107, 5108, 5109, 5110,
        ],
    );
}

/// CAP-5111 CAP-5112 CAP-5113 CAP-5114 CAP-5115 CAP-5116 CAP-5117 CAP-5118 CAP-5119 CAP-5120 CAP-5121 CAP-5122 CAP-5123 CAP-5124 CAP-5125 CAP-5126 CAP-5128 CAP-5129 CAP-5130 CAP-5131 CAP-5132 CAP-5133 CAP-5134 CAP-5135: surprise-driven expert mitosis & null-space splitter #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_mitosis_c3() {
    run_cell(
        IiiVDeepTopic::Mitosis,
        3,
        &[
            5111, 5112, 5113, 5114, 5115, 5116, 5117, 5118, 5119, 5120, 5121, 5122, 5123, 5124,
            5125, 5126, 5128, 5129, 5130, 5131, 5132, 5133, 5134, 5135,
        ],
    );
}

/// CAP-5136 CAP-5137 CAP-5138 CAP-5139 CAP-5140 CAP-5141 CAP-5142 CAP-5143 CAP-5144 CAP-5145 CAP-5146 CAP-5147 CAP-5148 CAP-5149 CAP-5150 CAP-5151 CAP-5153 CAP-5154 CAP-5155 CAP-5156 CAP-5157 CAP-5158 CAP-5159 CAP-5160: surprise-driven expert mitosis & null-space splitter #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_mitosis_c4() {
    run_cell(
        IiiVDeepTopic::Mitosis,
        4,
        &[
            5136, 5137, 5138, 5139, 5140, 5141, 5142, 5143, 5144, 5145, 5146, 5147, 5148, 5149,
            5150, 5151, 5153, 5154, 5155, 5156, 5157, 5158, 5159, 5160,
        ],
    );
}

/// CAP-5161 CAP-5162 CAP-5163 CAP-5164 CAP-5165 CAP-5166 CAP-5167 CAP-5168 CAP-5169 CAP-5170 CAP-5171 CAP-5172 CAP-5173 CAP-5174 CAP-5175 CAP-5176 CAP-5178 CAP-5179 CAP-5180 CAP-5181 CAP-5182 CAP-5183 CAP-5184 CAP-5185: surprise-driven expert mitosis & null-space splitter #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_mitosis_c5() {
    run_cell(
        IiiVDeepTopic::Mitosis,
        5,
        &[
            5161, 5162, 5163, 5164, 5165, 5166, 5167, 5168, 5169, 5170, 5171, 5172, 5173, 5174,
            5175, 5176, 5178, 5179, 5180, 5181, 5182, 5183, 5184, 5185,
        ],
    );
}

/// CAP-5186 CAP-5187 CAP-5188 CAP-5189 CAP-5190 CAP-5191 CAP-5192 CAP-5193 CAP-5194 CAP-5195 CAP-5196 CAP-5197 CAP-5198 CAP-5199 CAP-5200 CAP-5201 CAP-5203 CAP-5204 CAP-5205 CAP-5206 CAP-5207 CAP-5208 CAP-5209 CAP-5210: surprise-driven expert mitosis & null-space splitter #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_mitosis_c6() {
    run_cell(
        IiiVDeepTopic::Mitosis,
        6,
        &[
            5186, 5187, 5188, 5189, 5190, 5191, 5192, 5193, 5194, 5195, 5196, 5197, 5198, 5199,
            5200, 5201, 5203, 5204, 5205, 5206, 5207, 5208, 5209, 5210,
        ],
    );
}

/// CAP-5211 CAP-5212 CAP-5213 CAP-5214 CAP-5215 CAP-5216 CAP-5217 CAP-5218 CAP-5219 CAP-5220 CAP-5221 CAP-5222 CAP-5223 CAP-5224 CAP-5225 CAP-5226 CAP-5228 CAP-5229 CAP-5230 CAP-5231 CAP-5232 CAP-5233 CAP-5234 CAP-5235: surprise-driven expert mitosis & null-space splitter #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_mitosis_c7() {
    run_cell(
        IiiVDeepTopic::Mitosis,
        7,
        &[
            5211, 5212, 5213, 5214, 5215, 5216, 5217, 5218, 5219, 5220, 5221, 5222, 5223, 5224,
            5225, 5226, 5228, 5229, 5230, 5231, 5232, 5233, 5234, 5235,
        ],
    );
}

/// CAP-5236 CAP-5237 CAP-5238 CAP-5239 CAP-5240 CAP-5241 CAP-5242 CAP-5243 CAP-5244 CAP-5245 CAP-5246 CAP-5247 CAP-5248 CAP-5249 CAP-5250 CAP-5251 CAP-5253 CAP-5254 CAP-5255 CAP-5256 CAP-5257 CAP-5258 CAP-5259 CAP-5260: surprise-driven expert mitosis & null-space splitter #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_mitosis_c8() {
    run_cell(
        IiiVDeepTopic::Mitosis,
        8,
        &[
            5236, 5237, 5238, 5239, 5240, 5241, 5242, 5243, 5244, 5245, 5246, 5247, 5248, 5249,
            5250, 5251, 5253, 5254, 5255, 5256, 5257, 5258, 5259, 5260,
        ],
    );
}

/// CAP-5261 CAP-5262 CAP-5263 CAP-5264 CAP-5265 CAP-5266 CAP-5267 CAP-5268 CAP-5269 CAP-5270 CAP-5271 CAP-5272 CAP-5273 CAP-5274 CAP-5275 CAP-5276 CAP-5278 CAP-5279 CAP-5280 CAP-5281 CAP-5282 CAP-5283 CAP-5284 CAP-5285: verifier-gated .nxdataset self-training ledger #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_ledger_c1() {
    run_cell(
        IiiVDeepTopic::Ledger,
        1,
        &[
            5261, 5262, 5263, 5264, 5265, 5266, 5267, 5268, 5269, 5270, 5271, 5272, 5273, 5274,
            5275, 5276, 5278, 5279, 5280, 5281, 5282, 5283, 5284, 5285,
        ],
    );
}

/// CAP-5286 CAP-5287 CAP-5288 CAP-5289 CAP-5290 CAP-5291 CAP-5292 CAP-5293 CAP-5294 CAP-5295 CAP-5296 CAP-5297 CAP-5298 CAP-5299 CAP-5300 CAP-5301 CAP-5303 CAP-5304 CAP-5305 CAP-5306 CAP-5307 CAP-5308 CAP-5309 CAP-5310: verifier-gated .nxdataset self-training ledger #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_ledger_c2() {
    run_cell(
        IiiVDeepTopic::Ledger,
        2,
        &[
            5286, 5287, 5288, 5289, 5290, 5291, 5292, 5293, 5294, 5295, 5296, 5297, 5298, 5299,
            5300, 5301, 5303, 5304, 5305, 5306, 5307, 5308, 5309, 5310,
        ],
    );
}

/// CAP-5311 CAP-5312 CAP-5313 CAP-5314 CAP-5315 CAP-5316 CAP-5317 CAP-5318 CAP-5319 CAP-5320 CAP-5321 CAP-5322 CAP-5323 CAP-5324 CAP-5325 CAP-5326 CAP-5328 CAP-5329 CAP-5330 CAP-5331 CAP-5332 CAP-5333 CAP-5334 CAP-5335: verifier-gated .nxdataset self-training ledger #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_ledger_c3() {
    run_cell(
        IiiVDeepTopic::Ledger,
        3,
        &[
            5311, 5312, 5313, 5314, 5315, 5316, 5317, 5318, 5319, 5320, 5321, 5322, 5323, 5324,
            5325, 5326, 5328, 5329, 5330, 5331, 5332, 5333, 5334, 5335,
        ],
    );
}

/// CAP-5336 CAP-5337 CAP-5338 CAP-5339 CAP-5340 CAP-5341 CAP-5342 CAP-5343 CAP-5344 CAP-5345 CAP-5346 CAP-5347 CAP-5348 CAP-5349 CAP-5350 CAP-5351 CAP-5353 CAP-5354 CAP-5355 CAP-5356 CAP-5357 CAP-5358 CAP-5359 CAP-5360: verifier-gated .nxdataset self-training ledger #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_ledger_c4() {
    run_cell(
        IiiVDeepTopic::Ledger,
        4,
        &[
            5336, 5337, 5338, 5339, 5340, 5341, 5342, 5343, 5344, 5345, 5346, 5347, 5348, 5349,
            5350, 5351, 5353, 5354, 5355, 5356, 5357, 5358, 5359, 5360,
        ],
    );
}

/// CAP-5361 CAP-5362 CAP-5363 CAP-5364 CAP-5365 CAP-5366 CAP-5367 CAP-5368 CAP-5369 CAP-5370 CAP-5371 CAP-5372 CAP-5373 CAP-5374 CAP-5375 CAP-5376 CAP-5378 CAP-5379 CAP-5380 CAP-5381 CAP-5382 CAP-5383 CAP-5384 CAP-5385: verifier-gated .nxdataset self-training ledger #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_ledger_c5() {
    run_cell(
        IiiVDeepTopic::Ledger,
        5,
        &[
            5361, 5362, 5363, 5364, 5365, 5366, 5367, 5368, 5369, 5370, 5371, 5372, 5373, 5374,
            5375, 5376, 5378, 5379, 5380, 5381, 5382, 5383, 5384, 5385,
        ],
    );
}

/// CAP-5386 CAP-5387 CAP-5388 CAP-5389 CAP-5390 CAP-5391 CAP-5392 CAP-5393 CAP-5394 CAP-5395 CAP-5396 CAP-5397 CAP-5398 CAP-5399 CAP-5400 CAP-5401 CAP-5403 CAP-5404 CAP-5405 CAP-5406 CAP-5407 CAP-5408 CAP-5409 CAP-5410: verifier-gated .nxdataset self-training ledger #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_ledger_c6() {
    run_cell(
        IiiVDeepTopic::Ledger,
        6,
        &[
            5386, 5387, 5388, 5389, 5390, 5391, 5392, 5393, 5394, 5395, 5396, 5397, 5398, 5399,
            5400, 5401, 5403, 5404, 5405, 5406, 5407, 5408, 5409, 5410,
        ],
    );
}

/// CAP-5411 CAP-5412 CAP-5413 CAP-5414 CAP-5415 CAP-5416 CAP-5417 CAP-5418 CAP-5419 CAP-5420 CAP-5421 CAP-5422 CAP-5423 CAP-5424 CAP-5425 CAP-5426 CAP-5428 CAP-5429 CAP-5430 CAP-5431 CAP-5432 CAP-5433 CAP-5434 CAP-5435: verifier-gated .nxdataset self-training ledger #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_ledger_c7() {
    run_cell(
        IiiVDeepTopic::Ledger,
        7,
        &[
            5411, 5412, 5413, 5414, 5415, 5416, 5417, 5418, 5419, 5420, 5421, 5422, 5423, 5424,
            5425, 5426, 5428, 5429, 5430, 5431, 5432, 5433, 5434, 5435,
        ],
    );
}

/// CAP-5436 CAP-5437 CAP-5438 CAP-5439 CAP-5440 CAP-5441 CAP-5442 CAP-5443 CAP-5444 CAP-5445 CAP-5446 CAP-5447 CAP-5448 CAP-5449 CAP-5450 CAP-5451 CAP-5453 CAP-5454 CAP-5455 CAP-5456 CAP-5457 CAP-5458 CAP-5459 CAP-5460: verifier-gated .nxdataset self-training ledger #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_ledger_c8() {
    run_cell(
        IiiVDeepTopic::Ledger,
        8,
        &[
            5436, 5437, 5438, 5439, 5440, 5441, 5442, 5443, 5444, 5445, 5446, 5447, 5448, 5449,
            5450, 5451, 5453, 5454, 5455, 5456, 5457, 5458, 5459, 5460,
        ],
    );
}

/// CAP-5461 CAP-5462 CAP-5463 CAP-5464 CAP-5465 CAP-5466 CAP-5467 CAP-5468 CAP-5469 CAP-5470 CAP-5471 CAP-5472 CAP-5473 CAP-5474 CAP-5475 CAP-5476 CAP-5478 CAP-5479 CAP-5480 CAP-5481 CAP-5482 CAP-5483 CAP-5484 CAP-5485: System-2 to System-1 reflex micro-cell compiler #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_reflex_c1() {
    run_cell(
        IiiVDeepTopic::Reflex,
        1,
        &[
            5461, 5462, 5463, 5464, 5465, 5466, 5467, 5468, 5469, 5470, 5471, 5472, 5473, 5474,
            5475, 5476, 5478, 5479, 5480, 5481, 5482, 5483, 5484, 5485,
        ],
    );
}

/// CAP-5486 CAP-5487 CAP-5488 CAP-5489 CAP-5490 CAP-5491 CAP-5492 CAP-5493 CAP-5494 CAP-5495 CAP-5496 CAP-5497 CAP-5498 CAP-5499 CAP-5500 CAP-5501 CAP-5503 CAP-5504 CAP-5505 CAP-5506 CAP-5507 CAP-5508 CAP-5509 CAP-5510: System-2 to System-1 reflex micro-cell compiler #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_reflex_c2() {
    run_cell(
        IiiVDeepTopic::Reflex,
        2,
        &[
            5486, 5487, 5488, 5489, 5490, 5491, 5492, 5493, 5494, 5495, 5496, 5497, 5498, 5499,
            5500, 5501, 5503, 5504, 5505, 5506, 5507, 5508, 5509, 5510,
        ],
    );
}

/// CAP-5511 CAP-5512 CAP-5513 CAP-5514 CAP-5515 CAP-5516 CAP-5517 CAP-5518 CAP-5519 CAP-5520 CAP-5521 CAP-5522 CAP-5523 CAP-5524 CAP-5525 CAP-5526 CAP-5528 CAP-5529 CAP-5530 CAP-5531 CAP-5532 CAP-5533 CAP-5534 CAP-5535: System-2 to System-1 reflex micro-cell compiler #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_reflex_c3() {
    run_cell(
        IiiVDeepTopic::Reflex,
        3,
        &[
            5511, 5512, 5513, 5514, 5515, 5516, 5517, 5518, 5519, 5520, 5521, 5522, 5523, 5524,
            5525, 5526, 5528, 5529, 5530, 5531, 5532, 5533, 5534, 5535,
        ],
    );
}

/// CAP-5536 CAP-5537 CAP-5538 CAP-5539 CAP-5540 CAP-5541 CAP-5542 CAP-5543 CAP-5544 CAP-5545 CAP-5546 CAP-5547 CAP-5548 CAP-5549 CAP-5550 CAP-5551 CAP-5553 CAP-5554 CAP-5555 CAP-5556 CAP-5557 CAP-5558 CAP-5559 CAP-5560: System-2 to System-1 reflex micro-cell compiler #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_reflex_c4() {
    run_cell(
        IiiVDeepTopic::Reflex,
        4,
        &[
            5536, 5537, 5538, 5539, 5540, 5541, 5542, 5543, 5544, 5545, 5546, 5547, 5548, 5549,
            5550, 5551, 5553, 5554, 5555, 5556, 5557, 5558, 5559, 5560,
        ],
    );
}

/// CAP-5561 CAP-5562 CAP-5563 CAP-5564 CAP-5565 CAP-5566 CAP-5567 CAP-5568 CAP-5569 CAP-5570 CAP-5571 CAP-5572 CAP-5573 CAP-5574 CAP-5575 CAP-5576 CAP-5578 CAP-5579 CAP-5580 CAP-5581 CAP-5582 CAP-5583 CAP-5584 CAP-5585: System-2 to System-1 reflex micro-cell compiler #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_reflex_c5() {
    run_cell(
        IiiVDeepTopic::Reflex,
        5,
        &[
            5561, 5562, 5563, 5564, 5565, 5566, 5567, 5568, 5569, 5570, 5571, 5572, 5573, 5574,
            5575, 5576, 5578, 5579, 5580, 5581, 5582, 5583, 5584, 5585,
        ],
    );
}

/// CAP-5586 CAP-5587 CAP-5588 CAP-5589 CAP-5590 CAP-5591 CAP-5592 CAP-5593 CAP-5594 CAP-5595 CAP-5596 CAP-5597 CAP-5598 CAP-5599 CAP-5600 CAP-5601 CAP-5603 CAP-5604 CAP-5605 CAP-5606 CAP-5607 CAP-5608 CAP-5609 CAP-5610: System-2 to System-1 reflex micro-cell compiler #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_reflex_c6() {
    run_cell(
        IiiVDeepTopic::Reflex,
        6,
        &[
            5586, 5587, 5588, 5589, 5590, 5591, 5592, 5593, 5594, 5595, 5596, 5597, 5598, 5599,
            5600, 5601, 5603, 5604, 5605, 5606, 5607, 5608, 5609, 5610,
        ],
    );
}

/// CAP-5611 CAP-5612 CAP-5613 CAP-5614 CAP-5615 CAP-5616 CAP-5617 CAP-5618 CAP-5619 CAP-5620 CAP-5621 CAP-5622 CAP-5623 CAP-5624 CAP-5625 CAP-5626 CAP-5628 CAP-5629 CAP-5630 CAP-5631 CAP-5632 CAP-5633 CAP-5634 CAP-5635: System-2 to System-1 reflex micro-cell compiler #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_reflex_c7() {
    run_cell(
        IiiVDeepTopic::Reflex,
        7,
        &[
            5611, 5612, 5613, 5614, 5615, 5616, 5617, 5618, 5619, 5620, 5621, 5622, 5623, 5624,
            5625, 5626, 5628, 5629, 5630, 5631, 5632, 5633, 5634, 5635,
        ],
    );
}

/// CAP-5636 CAP-5637 CAP-5638 CAP-5639 CAP-5640 CAP-5641 CAP-5642 CAP-5643 CAP-5644 CAP-5645 CAP-5646 CAP-5647 CAP-5648 CAP-5649 CAP-5650 CAP-5651 CAP-5653 CAP-5654 CAP-5655 CAP-5656 CAP-5657 CAP-5658 CAP-5659 CAP-5660: System-2 to System-1 reflex micro-cell compiler #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_reflex_c8() {
    run_cell(
        IiiVDeepTopic::Reflex,
        8,
        &[
            5636, 5637, 5638, 5639, 5640, 5641, 5642, 5643, 5644, 5645, 5646, 5647, 5648, 5649,
            5650, 5651, 5653, 5654, 5655, 5656, 5657, 5658, 5659, 5660,
        ],
    );
}

/// CAP-5661 CAP-5662 CAP-5663 CAP-5664 CAP-5665 CAP-5666 CAP-5667 CAP-5668 CAP-5669 CAP-5670 CAP-5671 CAP-5672 CAP-5673 CAP-5674 CAP-5675 CAP-5676 CAP-5678 CAP-5679 CAP-5680 CAP-5681 CAP-5682 CAP-5683 CAP-5684 CAP-5685: sub-64MB single-cell Lion-4bit trainer #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_lion4_c1() {
    run_cell(
        IiiVDeepTopic::Lion4,
        1,
        &[
            5661, 5662, 5663, 5664, 5665, 5666, 5667, 5668, 5669, 5670, 5671, 5672, 5673, 5674,
            5675, 5676, 5678, 5679, 5680, 5681, 5682, 5683, 5684, 5685,
        ],
    );
}

/// CAP-5686 CAP-5687 CAP-5688 CAP-5689 CAP-5690 CAP-5691 CAP-5692 CAP-5693 CAP-5694 CAP-5695 CAP-5696 CAP-5697 CAP-5698 CAP-5699 CAP-5700 CAP-5701 CAP-5703 CAP-5704 CAP-5705 CAP-5706 CAP-5707 CAP-5708 CAP-5709 CAP-5710: sub-64MB single-cell Lion-4bit trainer #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_lion4_c2() {
    run_cell(
        IiiVDeepTopic::Lion4,
        2,
        &[
            5686, 5687, 5688, 5689, 5690, 5691, 5692, 5693, 5694, 5695, 5696, 5697, 5698, 5699,
            5700, 5701, 5703, 5704, 5705, 5706, 5707, 5708, 5709, 5710,
        ],
    );
}

/// CAP-5711 CAP-5712 CAP-5713 CAP-5714 CAP-5715 CAP-5716 CAP-5717 CAP-5718 CAP-5719 CAP-5720 CAP-5721 CAP-5722 CAP-5723 CAP-5724 CAP-5725 CAP-5726 CAP-5728 CAP-5729 CAP-5730 CAP-5731 CAP-5732 CAP-5733 CAP-5734 CAP-5735: sub-64MB single-cell Lion-4bit trainer #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_lion4_c3() {
    run_cell(
        IiiVDeepTopic::Lion4,
        3,
        &[
            5711, 5712, 5713, 5714, 5715, 5716, 5717, 5718, 5719, 5720, 5721, 5722, 5723, 5724,
            5725, 5726, 5728, 5729, 5730, 5731, 5732, 5733, 5734, 5735,
        ],
    );
}

/// CAP-5736 CAP-5737 CAP-5738 CAP-5739 CAP-5740 CAP-5741 CAP-5742 CAP-5743 CAP-5744 CAP-5745 CAP-5746 CAP-5747 CAP-5748 CAP-5749 CAP-5750 CAP-5751 CAP-5753 CAP-5754 CAP-5755 CAP-5756 CAP-5757 CAP-5758 CAP-5759 CAP-5760: sub-64MB single-cell Lion-4bit trainer #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_lion4_c4() {
    run_cell(
        IiiVDeepTopic::Lion4,
        4,
        &[
            5736, 5737, 5738, 5739, 5740, 5741, 5742, 5743, 5744, 5745, 5746, 5747, 5748, 5749,
            5750, 5751, 5753, 5754, 5755, 5756, 5757, 5758, 5759, 5760,
        ],
    );
}

/// CAP-5761 CAP-5762 CAP-5763 CAP-5764 CAP-5765 CAP-5766 CAP-5767 CAP-5768 CAP-5769 CAP-5770 CAP-5771 CAP-5772 CAP-5773 CAP-5774 CAP-5775 CAP-5776 CAP-5778 CAP-5779 CAP-5780 CAP-5781 CAP-5782 CAP-5783 CAP-5784 CAP-5785: sub-64MB single-cell Lion-4bit trainer #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_lion4_c5() {
    run_cell(
        IiiVDeepTopic::Lion4,
        5,
        &[
            5761, 5762, 5763, 5764, 5765, 5766, 5767, 5768, 5769, 5770, 5771, 5772, 5773, 5774,
            5775, 5776, 5778, 5779, 5780, 5781, 5782, 5783, 5784, 5785,
        ],
    );
}

/// CAP-5786 CAP-5787 CAP-5788 CAP-5789 CAP-5790 CAP-5791 CAP-5792 CAP-5793 CAP-5794 CAP-5795 CAP-5796 CAP-5797 CAP-5798 CAP-5799 CAP-5800 CAP-5801 CAP-5803 CAP-5804 CAP-5805 CAP-5806 CAP-5807 CAP-5808 CAP-5809 CAP-5810: sub-64MB single-cell Lion-4bit trainer #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_lion4_c6() {
    run_cell(
        IiiVDeepTopic::Lion4,
        6,
        &[
            5786, 5787, 5788, 5789, 5790, 5791, 5792, 5793, 5794, 5795, 5796, 5797, 5798, 5799,
            5800, 5801, 5803, 5804, 5805, 5806, 5807, 5808, 5809, 5810,
        ],
    );
}

/// CAP-5811 CAP-5812 CAP-5813 CAP-5814 CAP-5815 CAP-5816 CAP-5817 CAP-5818 CAP-5819 CAP-5820 CAP-5821 CAP-5822 CAP-5823 CAP-5824 CAP-5825 CAP-5826 CAP-5828 CAP-5829 CAP-5830 CAP-5831 CAP-5832 CAP-5833 CAP-5834 CAP-5835: sub-64MB single-cell Lion-4bit trainer #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_lion4_c7() {
    run_cell(
        IiiVDeepTopic::Lion4,
        7,
        &[
            5811, 5812, 5813, 5814, 5815, 5816, 5817, 5818, 5819, 5820, 5821, 5822, 5823, 5824,
            5825, 5826, 5828, 5829, 5830, 5831, 5832, 5833, 5834, 5835,
        ],
    );
}

/// CAP-5836 CAP-5837 CAP-5838 CAP-5839 CAP-5840 CAP-5841 CAP-5842 CAP-5843 CAP-5844 CAP-5845 CAP-5846 CAP-5847 CAP-5848 CAP-5849 CAP-5850 CAP-5851 CAP-5853 CAP-5854 CAP-5855 CAP-5856 CAP-5857 CAP-5858 CAP-5859 CAP-5860: sub-64MB single-cell Lion-4bit trainer #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_lion4_c8() {
    run_cell(
        IiiVDeepTopic::Lion4,
        8,
        &[
            5836, 5837, 5838, 5839, 5840, 5841, 5842, 5843, 5844, 5845, 5846, 5847, 5848, 5849,
            5850, 5851, 5853, 5854, 5855, 5856, 5857, 5858, 5859, 5860,
        ],
    );
}

/// CAP-5861 CAP-5862 CAP-5863 CAP-5864 CAP-5865 CAP-5866 CAP-5867 CAP-5868 CAP-5869 CAP-5870 CAP-5871 CAP-5872 CAP-5873 CAP-5874 CAP-5875 CAP-5876 CAP-5878 CAP-5879 CAP-5880 CAP-5881 CAP-5882 CAP-5883 CAP-5884 CAP-5885: Ollama sha256-blob & GGUF v2/v3 streaming transcoder #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_transcoder_c1() {
    run_cell(
        IiiVDeepTopic::Transcoder,
        1,
        &[
            5861, 5862, 5863, 5864, 5865, 5866, 5867, 5868, 5869, 5870, 5871, 5872, 5873, 5874,
            5875, 5876, 5878, 5879, 5880, 5881, 5882, 5883, 5884, 5885,
        ],
    );
}

/// CAP-5886 CAP-5887 CAP-5888 CAP-5889 CAP-5890 CAP-5891 CAP-5892 CAP-5893 CAP-5894 CAP-5895 CAP-5896 CAP-5897 CAP-5898 CAP-5899 CAP-5900 CAP-5901 CAP-5903 CAP-5904 CAP-5905 CAP-5906 CAP-5907 CAP-5908 CAP-5909 CAP-5910: Ollama sha256-blob & GGUF v2/v3 streaming transcoder #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_transcoder_c2() {
    run_cell(
        IiiVDeepTopic::Transcoder,
        2,
        &[
            5886, 5887, 5888, 5889, 5890, 5891, 5892, 5893, 5894, 5895, 5896, 5897, 5898, 5899,
            5900, 5901, 5903, 5904, 5905, 5906, 5907, 5908, 5909, 5910,
        ],
    );
}

/// CAP-5911 CAP-5912 CAP-5913 CAP-5914 CAP-5915 CAP-5916 CAP-5917 CAP-5918 CAP-5919 CAP-5920 CAP-5921 CAP-5922 CAP-5923 CAP-5924 CAP-5925 CAP-5926 CAP-5928 CAP-5929 CAP-5930 CAP-5931 CAP-5932 CAP-5933 CAP-5934 CAP-5935: Ollama sha256-blob & GGUF v2/v3 streaming transcoder #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_transcoder_c3() {
    run_cell(
        IiiVDeepTopic::Transcoder,
        3,
        &[
            5911, 5912, 5913, 5914, 5915, 5916, 5917, 5918, 5919, 5920, 5921, 5922, 5923, 5924,
            5925, 5926, 5928, 5929, 5930, 5931, 5932, 5933, 5934, 5935,
        ],
    );
}

/// CAP-5936 CAP-5937 CAP-5938 CAP-5939 CAP-5940 CAP-5941 CAP-5942 CAP-5943 CAP-5944 CAP-5945 CAP-5946 CAP-5947 CAP-5948 CAP-5949 CAP-5950 CAP-5951 CAP-5953 CAP-5954 CAP-5955 CAP-5956 CAP-5957 CAP-5958 CAP-5959 CAP-5960: Ollama sha256-blob & GGUF v2/v3 streaming transcoder #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_transcoder_c4() {
    run_cell(
        IiiVDeepTopic::Transcoder,
        4,
        &[
            5936, 5937, 5938, 5939, 5940, 5941, 5942, 5943, 5944, 5945, 5946, 5947, 5948, 5949,
            5950, 5951, 5953, 5954, 5955, 5956, 5957, 5958, 5959, 5960,
        ],
    );
}

/// CAP-5961 CAP-5962 CAP-5963 CAP-5964 CAP-5965 CAP-5966 CAP-5967 CAP-5968 CAP-5969 CAP-5970 CAP-5971 CAP-5972 CAP-5973 CAP-5974 CAP-5975 CAP-5976 CAP-5978 CAP-5979 CAP-5980 CAP-5981 CAP-5982 CAP-5983 CAP-5984 CAP-5985: Ollama sha256-blob & GGUF v2/v3 streaming transcoder #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_transcoder_c5() {
    run_cell(
        IiiVDeepTopic::Transcoder,
        5,
        &[
            5961, 5962, 5963, 5964, 5965, 5966, 5967, 5968, 5969, 5970, 5971, 5972, 5973, 5974,
            5975, 5976, 5978, 5979, 5980, 5981, 5982, 5983, 5984, 5985,
        ],
    );
}

/// CAP-5986 CAP-5987 CAP-5988 CAP-5989 CAP-5990 CAP-5991 CAP-5992 CAP-5993 CAP-5994 CAP-5995 CAP-5996 CAP-5997 CAP-5998 CAP-5999 CAP-6000 CAP-6001 CAP-6003 CAP-6004 CAP-6005 CAP-6006 CAP-6007 CAP-6008 CAP-6009 CAP-6010: Ollama sha256-blob & GGUF v2/v3 streaming transcoder #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_transcoder_c6() {
    run_cell(
        IiiVDeepTopic::Transcoder,
        6,
        &[
            5986, 5987, 5988, 5989, 5990, 5991, 5992, 5993, 5994, 5995, 5996, 5997, 5998, 5999,
            6000, 6001, 6003, 6004, 6005, 6006, 6007, 6008, 6009, 6010,
        ],
    );
}

/// CAP-6011 CAP-6012 CAP-6013 CAP-6014 CAP-6015 CAP-6016 CAP-6017 CAP-6018 CAP-6019 CAP-6020 CAP-6021 CAP-6022 CAP-6023 CAP-6024 CAP-6025 CAP-6026 CAP-6028 CAP-6029 CAP-6030 CAP-6031 CAP-6032 CAP-6033 CAP-6034 CAP-6035: Ollama sha256-blob & GGUF v2/v3 streaming transcoder #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_transcoder_c7() {
    run_cell(
        IiiVDeepTopic::Transcoder,
        7,
        &[
            6011, 6012, 6013, 6014, 6015, 6016, 6017, 6018, 6019, 6020, 6021, 6022, 6023, 6024,
            6025, 6026, 6028, 6029, 6030, 6031, 6032, 6033, 6034, 6035,
        ],
    );
}

/// CAP-6036 CAP-6037 CAP-6038 CAP-6039 CAP-6040 CAP-6041 CAP-6042 CAP-6043 CAP-6044 CAP-6045 CAP-6046 CAP-6047 CAP-6048 CAP-6049 CAP-6050 CAP-6051 CAP-6053 CAP-6054 CAP-6055 CAP-6056 CAP-6057 CAP-6058 CAP-6059 CAP-6060: Ollama sha256-blob & GGUF v2/v3 streaming transcoder #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_transcoder_c8() {
    run_cell(
        IiiVDeepTopic::Transcoder,
        8,
        &[
            6036, 6037, 6038, 6039, 6040, 6041, 6042, 6043, 6044, 6045, 6046, 6047, 6048, 6049,
            6050, 6051, 6053, 6054, 6055, 6056, 6057, 6058, 6059, 6060,
        ],
    );
}

/// CAP-6061 CAP-6062 CAP-6063 CAP-6064 CAP-6065 CAP-6066 CAP-6067 CAP-6068 CAP-6069 CAP-6070 CAP-6071 CAP-6072 CAP-6073 CAP-6074 CAP-6075 CAP-6076 CAP-6078 CAP-6079 CAP-6080 CAP-6081 CAP-6082 CAP-6083 CAP-6084 CAP-6085: dense-to-sparse k-means Cell-Major FFN decomposer #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_kmeans_c1() {
    run_cell(
        IiiVDeepTopic::KMeans,
        1,
        &[
            6061, 6062, 6063, 6064, 6065, 6066, 6067, 6068, 6069, 6070, 6071, 6072, 6073, 6074,
            6075, 6076, 6078, 6079, 6080, 6081, 6082, 6083, 6084, 6085,
        ],
    );
}

/// CAP-6086 CAP-6087 CAP-6088 CAP-6089 CAP-6090 CAP-6091 CAP-6092 CAP-6093 CAP-6094 CAP-6095 CAP-6096 CAP-6097 CAP-6098 CAP-6099 CAP-6100 CAP-6101 CAP-6103 CAP-6104 CAP-6105 CAP-6106 CAP-6107 CAP-6108 CAP-6109 CAP-6110: dense-to-sparse k-means Cell-Major FFN decomposer #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_kmeans_c2() {
    run_cell(
        IiiVDeepTopic::KMeans,
        2,
        &[
            6086, 6087, 6088, 6089, 6090, 6091, 6092, 6093, 6094, 6095, 6096, 6097, 6098, 6099,
            6100, 6101, 6103, 6104, 6105, 6106, 6107, 6108, 6109, 6110,
        ],
    );
}

/// CAP-6111 CAP-6112 CAP-6113 CAP-6114 CAP-6115 CAP-6116 CAP-6117 CAP-6118 CAP-6119 CAP-6120 CAP-6121 CAP-6122 CAP-6123 CAP-6124 CAP-6125 CAP-6126 CAP-6128 CAP-6129 CAP-6130 CAP-6131 CAP-6132 CAP-6133 CAP-6134 CAP-6135: dense-to-sparse k-means Cell-Major FFN decomposer #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_kmeans_c3() {
    run_cell(
        IiiVDeepTopic::KMeans,
        3,
        &[
            6111, 6112, 6113, 6114, 6115, 6116, 6117, 6118, 6119, 6120, 6121, 6122, 6123, 6124,
            6125, 6126, 6128, 6129, 6130, 6131, 6132, 6133, 6134, 6135,
        ],
    );
}

/// CAP-6136 CAP-6137 CAP-6138 CAP-6139 CAP-6140 CAP-6141 CAP-6142 CAP-6143 CAP-6144 CAP-6145 CAP-6146 CAP-6147 CAP-6148 CAP-6149 CAP-6150 CAP-6151 CAP-6153 CAP-6154 CAP-6155 CAP-6156 CAP-6157 CAP-6158 CAP-6159 CAP-6160: dense-to-sparse k-means Cell-Major FFN decomposer #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_kmeans_c4() {
    run_cell(
        IiiVDeepTopic::KMeans,
        4,
        &[
            6136, 6137, 6138, 6139, 6140, 6141, 6142, 6143, 6144, 6145, 6146, 6147, 6148, 6149,
            6150, 6151, 6153, 6154, 6155, 6156, 6157, 6158, 6159, 6160,
        ],
    );
}

/// CAP-6161 CAP-6162 CAP-6163 CAP-6164 CAP-6165 CAP-6166 CAP-6167 CAP-6168 CAP-6169 CAP-6170 CAP-6171 CAP-6172 CAP-6173 CAP-6174 CAP-6175 CAP-6176 CAP-6178 CAP-6179 CAP-6180 CAP-6181 CAP-6182 CAP-6183 CAP-6184 CAP-6185: dense-to-sparse k-means Cell-Major FFN decomposer #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_kmeans_c5() {
    run_cell(
        IiiVDeepTopic::KMeans,
        5,
        &[
            6161, 6162, 6163, 6164, 6165, 6166, 6167, 6168, 6169, 6170, 6171, 6172, 6173, 6174,
            6175, 6176, 6178, 6179, 6180, 6181, 6182, 6183, 6184, 6185,
        ],
    );
}

/// CAP-6186 CAP-6187 CAP-6188 CAP-6189 CAP-6190 CAP-6191 CAP-6192 CAP-6193 CAP-6194 CAP-6195 CAP-6196 CAP-6197 CAP-6198 CAP-6199 CAP-6200 CAP-6201 CAP-6203 CAP-6204 CAP-6205 CAP-6206 CAP-6207 CAP-6208 CAP-6209 CAP-6210: dense-to-sparse k-means Cell-Major FFN decomposer #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_kmeans_c6() {
    run_cell(
        IiiVDeepTopic::KMeans,
        6,
        &[
            6186, 6187, 6188, 6189, 6190, 6191, 6192, 6193, 6194, 6195, 6196, 6197, 6198, 6199,
            6200, 6201, 6203, 6204, 6205, 6206, 6207, 6208, 6209, 6210,
        ],
    );
}

/// CAP-6211 CAP-6212 CAP-6213 CAP-6214 CAP-6215 CAP-6216 CAP-6217 CAP-6218 CAP-6219 CAP-6220 CAP-6221 CAP-6222 CAP-6223 CAP-6224 CAP-6225 CAP-6226 CAP-6228 CAP-6229 CAP-6230 CAP-6231 CAP-6232 CAP-6233 CAP-6234 CAP-6235: dense-to-sparse k-means Cell-Major FFN decomposer #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_kmeans_c7() {
    run_cell(
        IiiVDeepTopic::KMeans,
        7,
        &[
            6211, 6212, 6213, 6214, 6215, 6216, 6217, 6218, 6219, 6220, 6221, 6222, 6223, 6224,
            6225, 6226, 6228, 6229, 6230, 6231, 6232, 6233, 6234, 6235,
        ],
    );
}

/// CAP-6236 CAP-6237 CAP-6238 CAP-6239 CAP-6240 CAP-6241 CAP-6242 CAP-6243 CAP-6244 CAP-6245 CAP-6246 CAP-6247 CAP-6248 CAP-6249 CAP-6250 CAP-6251 CAP-6253 CAP-6254 CAP-6255 CAP-6256 CAP-6257 CAP-6258 CAP-6259 CAP-6260: dense-to-sparse k-means Cell-Major FFN decomposer #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_kmeans_c8() {
    run_cell(
        IiiVDeepTopic::KMeans,
        8,
        &[
            6236, 6237, 6238, 6239, 6240, 6241, 6242, 6243, 6244, 6245, 6246, 6247, 6248, 6249,
            6250, 6251, 6253, 6254, 6255, 6256, 6257, 6258, 6259, 6260,
        ],
    );
}

/// CAP-6261 CAP-6262 CAP-6263 CAP-6264 CAP-6265 CAP-6266 CAP-6267 CAP-6268 CAP-6269 CAP-6270 CAP-6271 CAP-6272 CAP-6273 CAP-6274 CAP-6275 CAP-6276 CAP-6278 CAP-6279 CAP-6280 CAP-6281 CAP-6282 CAP-6283 CAP-6284 CAP-6285: attention-to-SSM hybrid linearization compiler #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_linearizer_c1() {
    run_cell(
        IiiVDeepTopic::Linearizer,
        1,
        &[
            6261, 6262, 6263, 6264, 6265, 6266, 6267, 6268, 6269, 6270, 6271, 6272, 6273, 6274,
            6275, 6276, 6278, 6279, 6280, 6281, 6282, 6283, 6284, 6285,
        ],
    );
}

/// CAP-6286 CAP-6287 CAP-6288 CAP-6289 CAP-6290 CAP-6291 CAP-6292 CAP-6293 CAP-6294 CAP-6295 CAP-6296 CAP-6297 CAP-6298 CAP-6299 CAP-6300 CAP-6301 CAP-6303 CAP-6304 CAP-6305 CAP-6306 CAP-6307 CAP-6308 CAP-6309 CAP-6310: attention-to-SSM hybrid linearization compiler #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_linearizer_c2() {
    run_cell(
        IiiVDeepTopic::Linearizer,
        2,
        &[
            6286, 6287, 6288, 6289, 6290, 6291, 6292, 6293, 6294, 6295, 6296, 6297, 6298, 6299,
            6300, 6301, 6303, 6304, 6305, 6306, 6307, 6308, 6309, 6310,
        ],
    );
}

/// CAP-6311 CAP-6312 CAP-6313 CAP-6314 CAP-6315 CAP-6316 CAP-6317 CAP-6318 CAP-6319 CAP-6320 CAP-6321 CAP-6322 CAP-6323 CAP-6324 CAP-6325 CAP-6326 CAP-6328 CAP-6329 CAP-6330 CAP-6331 CAP-6332 CAP-6333 CAP-6334 CAP-6335: attention-to-SSM hybrid linearization compiler #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_linearizer_c3() {
    run_cell(
        IiiVDeepTopic::Linearizer,
        3,
        &[
            6311, 6312, 6313, 6314, 6315, 6316, 6317, 6318, 6319, 6320, 6321, 6322, 6323, 6324,
            6325, 6326, 6328, 6329, 6330, 6331, 6332, 6333, 6334, 6335,
        ],
    );
}

/// CAP-6336 CAP-6337 CAP-6338 CAP-6339 CAP-6340 CAP-6341 CAP-6342 CAP-6343 CAP-6344 CAP-6345 CAP-6346 CAP-6347 CAP-6348 CAP-6349 CAP-6350 CAP-6351 CAP-6353 CAP-6354 CAP-6355 CAP-6356 CAP-6357 CAP-6358 CAP-6359 CAP-6360: attention-to-SSM hybrid linearization compiler #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_linearizer_c4() {
    run_cell(
        IiiVDeepTopic::Linearizer,
        4,
        &[
            6336, 6337, 6338, 6339, 6340, 6341, 6342, 6343, 6344, 6345, 6346, 6347, 6348, 6349,
            6350, 6351, 6353, 6354, 6355, 6356, 6357, 6358, 6359, 6360,
        ],
    );
}

/// CAP-6361 CAP-6362 CAP-6363 CAP-6364 CAP-6365 CAP-6366 CAP-6367 CAP-6368 CAP-6369 CAP-6370 CAP-6371 CAP-6372 CAP-6373 CAP-6374 CAP-6375 CAP-6376 CAP-6378 CAP-6379 CAP-6380 CAP-6381 CAP-6382 CAP-6383 CAP-6384 CAP-6385: attention-to-SSM hybrid linearization compiler #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_linearizer_c5() {
    run_cell(
        IiiVDeepTopic::Linearizer,
        5,
        &[
            6361, 6362, 6363, 6364, 6365, 6366, 6367, 6368, 6369, 6370, 6371, 6372, 6373, 6374,
            6375, 6376, 6378, 6379, 6380, 6381, 6382, 6383, 6384, 6385,
        ],
    );
}

/// CAP-6386 CAP-6387 CAP-6388 CAP-6389 CAP-6390 CAP-6391 CAP-6392 CAP-6393 CAP-6394 CAP-6395 CAP-6396 CAP-6397 CAP-6398 CAP-6399 CAP-6400 CAP-6401 CAP-6403 CAP-6404 CAP-6405 CAP-6406 CAP-6407 CAP-6408 CAP-6409 CAP-6410: attention-to-SSM hybrid linearization compiler #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_linearizer_c6() {
    run_cell(
        IiiVDeepTopic::Linearizer,
        6,
        &[
            6386, 6387, 6388, 6389, 6390, 6391, 6392, 6393, 6394, 6395, 6396, 6397, 6398, 6399,
            6400, 6401, 6403, 6404, 6405, 6406, 6407, 6408, 6409, 6410,
        ],
    );
}

/// CAP-6411 CAP-6412 CAP-6413 CAP-6414 CAP-6415 CAP-6416 CAP-6417 CAP-6418 CAP-6419 CAP-6420 CAP-6421 CAP-6422 CAP-6423 CAP-6424 CAP-6425 CAP-6426 CAP-6428 CAP-6429 CAP-6430 CAP-6431 CAP-6432 CAP-6433 CAP-6434 CAP-6435: attention-to-SSM hybrid linearization compiler #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_linearizer_c7() {
    run_cell(
        IiiVDeepTopic::Linearizer,
        7,
        &[
            6411, 6412, 6413, 6414, 6415, 6416, 6417, 6418, 6419, 6420, 6421, 6422, 6423, 6424,
            6425, 6426, 6428, 6429, 6430, 6431, 6432, 6433, 6434, 6435,
        ],
    );
}

/// CAP-6436 CAP-6437 CAP-6438 CAP-6439 CAP-6440 CAP-6441 CAP-6442 CAP-6443 CAP-6444 CAP-6445 CAP-6446 CAP-6447 CAP-6448 CAP-6449 CAP-6450 CAP-6451 CAP-6453 CAP-6454 CAP-6455 CAP-6456 CAP-6457 CAP-6458 CAP-6459 CAP-6460: attention-to-SSM hybrid linearization compiler #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_linearizer_c8() {
    run_cell(
        IiiVDeepTopic::Linearizer,
        8,
        &[
            6436, 6437, 6438, 6439, 6440, 6441, 6442, 6443, 6444, 6445, 6446, 6447, 6448, 6449,
            6450, 6451, 6453, 6454, 6455, 6456, 6457, 6458, 6459, 6460,
        ],
    );
}

/// CAP-6461 CAP-6462 CAP-6463 CAP-6464 CAP-6465 CAP-6466 CAP-6467 CAP-6468 CAP-6469 CAP-6470 CAP-6471 CAP-6472 CAP-6473 CAP-6474 CAP-6475 CAP-6476 CAP-6478 CAP-6479 CAP-6480 CAP-6481 CAP-6482 CAP-6483 CAP-6484 CAP-6485: failure-driven on-demand teacher harvester #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_harvester_c1() {
    run_cell(
        IiiVDeepTopic::Harvester,
        1,
        &[
            6461, 6462, 6463, 6464, 6465, 6466, 6467, 6468, 6469, 6470, 6471, 6472, 6473, 6474,
            6475, 6476, 6478, 6479, 6480, 6481, 6482, 6483, 6484, 6485,
        ],
    );
}

/// CAP-6486 CAP-6487 CAP-6488 CAP-6489 CAP-6490 CAP-6491 CAP-6492 CAP-6493 CAP-6494 CAP-6495 CAP-6496 CAP-6497 CAP-6498 CAP-6499 CAP-6500 CAP-6501 CAP-6503 CAP-6504 CAP-6505 CAP-6506 CAP-6507 CAP-6508 CAP-6509 CAP-6510: failure-driven on-demand teacher harvester #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_harvester_c2() {
    run_cell(
        IiiVDeepTopic::Harvester,
        2,
        &[
            6486, 6487, 6488, 6489, 6490, 6491, 6492, 6493, 6494, 6495, 6496, 6497, 6498, 6499,
            6500, 6501, 6503, 6504, 6505, 6506, 6507, 6508, 6509, 6510,
        ],
    );
}

/// CAP-6511 CAP-6512 CAP-6513 CAP-6514 CAP-6515 CAP-6516 CAP-6517 CAP-6518 CAP-6519 CAP-6520 CAP-6521 CAP-6522 CAP-6523 CAP-6524 CAP-6525 CAP-6526 CAP-6528 CAP-6529 CAP-6530 CAP-6531 CAP-6532 CAP-6533 CAP-6534 CAP-6535: failure-driven on-demand teacher harvester #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_harvester_c3() {
    run_cell(
        IiiVDeepTopic::Harvester,
        3,
        &[
            6511, 6512, 6513, 6514, 6515, 6516, 6517, 6518, 6519, 6520, 6521, 6522, 6523, 6524,
            6525, 6526, 6528, 6529, 6530, 6531, 6532, 6533, 6534, 6535,
        ],
    );
}

/// CAP-6536 CAP-6537 CAP-6538 CAP-6539 CAP-6540 CAP-6541 CAP-6542 CAP-6543 CAP-6544 CAP-6545 CAP-6546 CAP-6547 CAP-6548 CAP-6549 CAP-6550 CAP-6551 CAP-6553 CAP-6554 CAP-6555 CAP-6556 CAP-6557 CAP-6558 CAP-6559 CAP-6560: failure-driven on-demand teacher harvester #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_harvester_c4() {
    run_cell(
        IiiVDeepTopic::Harvester,
        4,
        &[
            6536, 6537, 6538, 6539, 6540, 6541, 6542, 6543, 6544, 6545, 6546, 6547, 6548, 6549,
            6550, 6551, 6553, 6554, 6555, 6556, 6557, 6558, 6559, 6560,
        ],
    );
}

/// CAP-6561 CAP-6562 CAP-6563 CAP-6564 CAP-6565 CAP-6566 CAP-6567 CAP-6568 CAP-6569 CAP-6570 CAP-6571 CAP-6572 CAP-6573 CAP-6574 CAP-6575 CAP-6576 CAP-6578 CAP-6579 CAP-6580 CAP-6581 CAP-6582 CAP-6583 CAP-6584 CAP-6585: failure-driven on-demand teacher harvester #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_harvester_c5() {
    run_cell(
        IiiVDeepTopic::Harvester,
        5,
        &[
            6561, 6562, 6563, 6564, 6565, 6566, 6567, 6568, 6569, 6570, 6571, 6572, 6573, 6574,
            6575, 6576, 6578, 6579, 6580, 6581, 6582, 6583, 6584, 6585,
        ],
    );
}

/// CAP-6586 CAP-6587 CAP-6588 CAP-6589 CAP-6590 CAP-6591 CAP-6592 CAP-6593 CAP-6594 CAP-6595 CAP-6596 CAP-6597 CAP-6598 CAP-6599 CAP-6600 CAP-6601 CAP-6603 CAP-6604 CAP-6605 CAP-6606 CAP-6607 CAP-6608 CAP-6609 CAP-6610: failure-driven on-demand teacher harvester #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_harvester_c6() {
    run_cell(
        IiiVDeepTopic::Harvester,
        6,
        &[
            6586, 6587, 6588, 6589, 6590, 6591, 6592, 6593, 6594, 6595, 6596, 6597, 6598, 6599,
            6600, 6601, 6603, 6604, 6605, 6606, 6607, 6608, 6609, 6610,
        ],
    );
}

/// CAP-6611 CAP-6612 CAP-6613 CAP-6614 CAP-6615 CAP-6616 CAP-6617 CAP-6618 CAP-6619 CAP-6620 CAP-6621 CAP-6622 CAP-6623 CAP-6624 CAP-6625 CAP-6626 CAP-6628 CAP-6629 CAP-6630 CAP-6631 CAP-6632 CAP-6633 CAP-6634 CAP-6635: failure-driven on-demand teacher harvester #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_harvester_c7() {
    run_cell(
        IiiVDeepTopic::Harvester,
        7,
        &[
            6611, 6612, 6613, 6614, 6615, 6616, 6617, 6618, 6619, 6620, 6621, 6622, 6623, 6624,
            6625, 6626, 6628, 6629, 6630, 6631, 6632, 6633, 6634, 6635,
        ],
    );
}

/// CAP-6636 CAP-6637 CAP-6638 CAP-6639 CAP-6640 CAP-6641 CAP-6642 CAP-6643 CAP-6644 CAP-6645 CAP-6646 CAP-6647 CAP-6648 CAP-6649 CAP-6650 CAP-6651 CAP-6653 CAP-6654 CAP-6655 CAP-6656 CAP-6657 CAP-6658 CAP-6659 CAP-6660: failure-driven on-demand teacher harvester #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_harvester_c8() {
    run_cell(
        IiiVDeepTopic::Harvester,
        8,
        &[
            6636, 6637, 6638, 6639, 6640, 6641, 6642, 6643, 6644, 6645, 6646, 6647, 6648, 6649,
            6650, 6651, 6653, 6654, 6655, 6656, 6657, 6658, 6659, 6660,
        ],
    );
}

/// CAP-6661 CAP-6662 CAP-6663 CAP-6664 CAP-6665 CAP-6666 CAP-6667 CAP-6668 CAP-6669 CAP-6670 CAP-6671 CAP-6672 CAP-6673 CAP-6674 CAP-6675 CAP-6676 CAP-6678 CAP-6679 CAP-6680 CAP-6681 CAP-6682 CAP-6683 CAP-6684 CAP-6685: cross-architecture chimera subspace grafter #1 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_grafter_c1() {
    run_cell(
        IiiVDeepTopic::Grafter,
        1,
        &[
            6661, 6662, 6663, 6664, 6665, 6666, 6667, 6668, 6669, 6670, 6671, 6672, 6673, 6674,
            6675, 6676, 6678, 6679, 6680, 6681, 6682, 6683, 6684, 6685,
        ],
    );
}

/// CAP-6686 CAP-6687 CAP-6688 CAP-6689 CAP-6690 CAP-6691 CAP-6692 CAP-6693 CAP-6694 CAP-6695 CAP-6696 CAP-6697 CAP-6698 CAP-6699 CAP-6700 CAP-6701 CAP-6703 CAP-6704 CAP-6705 CAP-6706 CAP-6707 CAP-6708 CAP-6709 CAP-6710: cross-architecture chimera subspace grafter #2 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_grafter_c2() {
    run_cell(
        IiiVDeepTopic::Grafter,
        2,
        &[
            6686, 6687, 6688, 6689, 6690, 6691, 6692, 6693, 6694, 6695, 6696, 6697, 6698, 6699,
            6700, 6701, 6703, 6704, 6705, 6706, 6707, 6708, 6709, 6710,
        ],
    );
}

/// CAP-6711 CAP-6712 CAP-6713 CAP-6714 CAP-6715 CAP-6716 CAP-6717 CAP-6718 CAP-6719 CAP-6720 CAP-6721 CAP-6722 CAP-6723 CAP-6724 CAP-6725 CAP-6726 CAP-6728 CAP-6729 CAP-6730 CAP-6731 CAP-6732 CAP-6733 CAP-6734 CAP-6735: cross-architecture chimera subspace grafter #3 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_grafter_c3() {
    run_cell(
        IiiVDeepTopic::Grafter,
        3,
        &[
            6711, 6712, 6713, 6714, 6715, 6716, 6717, 6718, 6719, 6720, 6721, 6722, 6723, 6724,
            6725, 6726, 6728, 6729, 6730, 6731, 6732, 6733, 6734, 6735,
        ],
    );
}

/// CAP-6736 CAP-6737 CAP-6738 CAP-6739 CAP-6740 CAP-6741 CAP-6742 CAP-6743 CAP-6744 CAP-6745 CAP-6746 CAP-6747 CAP-6748 CAP-6749 CAP-6750 CAP-6751 CAP-6753 CAP-6754 CAP-6755 CAP-6756 CAP-6757 CAP-6758 CAP-6759 CAP-6760: cross-architecture chimera subspace grafter #4 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_grafter_c4() {
    run_cell(
        IiiVDeepTopic::Grafter,
        4,
        &[
            6736, 6737, 6738, 6739, 6740, 6741, 6742, 6743, 6744, 6745, 6746, 6747, 6748, 6749,
            6750, 6751, 6753, 6754, 6755, 6756, 6757, 6758, 6759, 6760,
        ],
    );
}

/// CAP-6761 CAP-6762 CAP-6763 CAP-6764 CAP-6765 CAP-6766 CAP-6767 CAP-6768 CAP-6769 CAP-6770 CAP-6771 CAP-6772 CAP-6773 CAP-6774 CAP-6775 CAP-6776 CAP-6778 CAP-6779 CAP-6780 CAP-6781 CAP-6782 CAP-6783 CAP-6784 CAP-6785: cross-architecture chimera subspace grafter #5 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_grafter_c5() {
    run_cell(
        IiiVDeepTopic::Grafter,
        5,
        &[
            6761, 6762, 6763, 6764, 6765, 6766, 6767, 6768, 6769, 6770, 6771, 6772, 6773, 6774,
            6775, 6776, 6778, 6779, 6780, 6781, 6782, 6783, 6784, 6785,
        ],
    );
}

/// CAP-6786 CAP-6787 CAP-6788 CAP-6789 CAP-6790 CAP-6791 CAP-6792 CAP-6793 CAP-6794 CAP-6795 CAP-6796 CAP-6797 CAP-6798 CAP-6799 CAP-6800 CAP-6801 CAP-6803 CAP-6804 CAP-6805 CAP-6806 CAP-6807 CAP-6808 CAP-6809 CAP-6810: cross-architecture chimera subspace grafter #6 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_grafter_c6() {
    run_cell(
        IiiVDeepTopic::Grafter,
        6,
        &[
            6786, 6787, 6788, 6789, 6790, 6791, 6792, 6793, 6794, 6795, 6796, 6797, 6798, 6799,
            6800, 6801, 6803, 6804, 6805, 6806, 6807, 6808, 6809, 6810,
        ],
    );
}

/// CAP-6811 CAP-6812 CAP-6813 CAP-6814 CAP-6815 CAP-6816 CAP-6817 CAP-6818 CAP-6819 CAP-6820 CAP-6821 CAP-6822 CAP-6823 CAP-6824 CAP-6825 CAP-6826 CAP-6828 CAP-6829 CAP-6830 CAP-6831 CAP-6832 CAP-6833 CAP-6834 CAP-6835: cross-architecture chimera subspace grafter #7 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_grafter_c7() {
    run_cell(
        IiiVDeepTopic::Grafter,
        7,
        &[
            6811, 6812, 6813, 6814, 6815, 6816, 6817, 6818, 6819, 6820, 6821, 6822, 6823, 6824,
            6825, 6826, 6828, 6829, 6830, 6831, 6832, 6833, 6834, 6835,
        ],
    );
}

/// CAP-6836 CAP-6837 CAP-6838 CAP-6839 CAP-6840 CAP-6841 CAP-6842 CAP-6843 CAP-6844 CAP-6845 CAP-6846 CAP-6847 CAP-6848 CAP-6849 CAP-6850 CAP-6851 CAP-6853 CAP-6854 CAP-6855 CAP-6856 CAP-6857 CAP-6858 CAP-6859 CAP-6860: cross-architecture chimera subspace grafter #8 x every harness quality column except GPU co-execution (the topic primitive runs on framed records and each output re-derives).
#[test]
fn deep_grafter_c8() {
    run_cell(
        IiiVDeepTopic::Grafter,
        8,
        &[
            6836, 6837, 6838, 6839, 6840, 6841, 6842, 6843, 6844, 6845, 6846, 6847, 6848, 6849,
            6850, 6851, 6853, 6854, 6855, 6856, 6857, 6858, 6859, 6860,
        ],
    );
}
