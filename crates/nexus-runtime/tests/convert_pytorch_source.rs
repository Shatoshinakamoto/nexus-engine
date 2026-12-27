// =============================================================================
// Security references in this file: CWE-502 (pickle only in the sandbox), CWE-22, CWE-459, CWE-209; NIST SC-39.
//
// File: crates/nexus-runtime/tests/convert_pytorch_source.rs
// Purpose: The desktop's Convert step offers PyTorch files; this proves that the job behind it takes them. A model is
//          written once as safetensors and once as two PyTorch shards with an index, both are converted over real
//          HTTP on loopback, and every tensor byte must be equal. A damaged checkpoint fails with a message that
//          names the file and no folder, and no staging folder is left in either case.
// Inputs/Outputs: a synthetic model in a scratch folder under CARGO_TARGET_TMPDIR (removed on drop); the
//          `nexus-s2-converter` program that cargo built for this test, started in the real sandbox.
// Security controls exercised: the checkpoint is parsed only by the sandboxed program; staging is removed.
// Dependencies: nexus_runtime, nexus_ollama fixture builders, reqwest + tokio (existing dev-dependencies).
// =============================================================================
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use nexus_ollama::{build_synthetic_moe_safetensors, NexusFile};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One tensor as the safetensors header gives it.
struct Tensor {
    name: String,
    dtype: String,
    shape: Vec<u64>,
    bytes: Vec<u8>,
}

fn read_safetensors(path: &Path) -> Vec<Tensor> {
    let raw = fs::read(path).unwrap();
    let n = u64::from_le_bytes(raw[..8].try_into().unwrap()) as usize;
    let header: Value = serde_json::from_slice(&raw[8..8 + n]).unwrap();
    let mut out = Vec::new();
    for (name, t) in header.as_object().unwrap() {
        if name == "__metadata__" {
            continue;
        }
        let at = |i: usize| t["data_offsets"][i].as_u64().unwrap() as usize + 8 + n;
        out.push(Tensor {
            name: name.clone(),
            dtype: t["dtype"].as_str().unwrap().into(),
            shape: t["shape"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d.as_u64().unwrap())
                .collect(),
            bytes: raw[at(0)..at(1)].to_vec(),
        });
    }
    out
}

/// Pickle protocol 2 opcodes, only what `torch.save` writes for a state dict.
struct Pickle(Vec<u8>);
impl Pickle {
    fn new() -> Self {
        Self(vec![0x80, 2])
    }
    fn op(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    fn text(&mut self, s: &str) -> &mut Self {
        self.op(b"X")
            .op(&(s.len() as u32).to_le_bytes())
            .op(s.as_bytes())
    }
    fn int(&mut self, n: u64) -> &mut Self {
        self.op(b"J").op(&i32::try_from(n).unwrap().to_le_bytes())
    }
    fn ints(&mut self, v: &[u64]) -> &mut Self {
        self.op(b"(");
        for n in v {
            self.int(*n);
        }
        self.op(b"t")
    }
}

/// Writes `tensors` as `torch.save(state_dict)` did before version 1.6 (that layout needs no zip writer here).
fn write_checkpoint(path: &Path, tensors: &[Tensor]) {
    let mut out: Vec<u8> = b"\x80\x02\x8a\x0al\xfc\x9cF\xf9 j\xa8P\x19.".to_vec();
    out.extend_from_slice(b"\x80\x02M\xe9\x03.");
    let mut sys = Pickle::new();
    sys.op(b"}(").text("protocol_version").int(1001);
    sys.text("little_endian").op(b"\x88u.");
    out.extend(sys.0);
    let mut dict = Pickle::new();
    dict.op(b"}(");
    for (i, t) in tensors.iter().enumerate() {
        let (class, size) = match t.dtype.as_str() {
            "F32" => ("FloatStorage", 4),
            "F16" => ("HalfStorage", 2),
            other => panic!("the fixture has no {other}"),
        };
        let mut strides = vec![1u64; t.shape.len()];
        for d in (1..t.shape.len()).rev() {
            strides[d - 1] = strides[d] * t.shape[d];
        }
        dict.text(&t.name);
        dict.op(b"ctorch._utils\n_rebuild_tensor_v2\n((");
        dict.text("storage")
            .op(format!("ctorch\n{class}\n").as_bytes());
        dict.text(&i.to_string()).text("cpu");
        dict.int(t.bytes.len() as u64 / size).op(b"NtQ").int(0);
        dict.ints(&t.shape).ints(&strides);
        dict.op(b"\x89ccollections\nOrderedDict\n)RtR");
    }
    dict.op(b"u.");
    out.extend(dict.0);
    let mut keys = Pickle::new();
    keys.op(b"](");
    for i in 0..tensors.len() {
        keys.text(&i.to_string());
    }
    keys.op(b"e.");
    out.extend(keys.0);
    for t in tensors {
        let size = if t.dtype == "F32" { 4 } else { 2 };
        out.extend_from_slice(&(t.bytes.len() as u64 / size).to_le_bytes());
        out.extend_from_slice(&t.bytes);
    }
    fs::write(path, out).unwrap();
}

async fn convert(base: &str, body: Value) -> Value {
    let http = nexus_tls::http_client();
    let v: Value = http
        .post(format!("{base}/v1/nexus/jobs/convert"))
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = v["job"]["id"].as_str().expect("job id").to_string();
    for _ in 0..1200 {
        let j: Value = http
            .get(format!("{base}/v1/nexus/jobs/{id}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if matches!(
            j["state"].as_str(),
            Some("completed" | "failed" | "cancelled")
        ) {
            return j;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("job {id} did not finish");
}

/// Every tensor's bytes, by name.
fn tensors(path: &Path) -> Vec<(String, Vec<u8>)> {
    let f = NexusFile::open(path).unwrap();
    f.manifest()
        .tensors
        .iter()
        .map(|t| (t.name.clone(), f.tensor_bytes(t).unwrap().to_vec()))
        .collect()
}

#[tokio::test]
async fn a_pytorch_model_converts_to_the_same_bytes_as_its_safetensors() {
    // This test binary is not `nexus-runtime`, so the converter program is named, as an operator can do.
    std::env::set_var(
        "NEXUS_SANDBOXED_CONVERTER_BIN",
        env!("CARGO_BIN_EXE_nexus-s2-converter"),
    );
    let s = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("convert_pytorch_{}", std::process::id())),
    );
    let _ = fs::remove_dir_all(&s.0);
    let models = s.0.join("models");
    fs::create_dir_all(&models).unwrap();

    // The model as safetensors, and the same tensors as two PyTorch shards outside the models folder.
    let st = s.0.join("st");
    build_synthetic_moe_safetensors(&st).unwrap();
    let pt = s.0.join("pt");
    fs::create_dir_all(&pt).unwrap();
    let mut all = Vec::new();
    for e in fs::read_dir(&st).unwrap().flatten() {
        if e.path().extension().is_some_and(|x| x == "safetensors") {
            all.extend(read_safetensors(&e.path()));
        } else if !e.file_name().to_string_lossy().ends_with(".index.json") {
            fs::copy(e.path(), pt.join(e.file_name())).unwrap();
        }
    }
    let second = all.split_off(all.len() / 2);
    let names = [
        "pytorch_model-00001-of-00002.bin",
        "pytorch_model-00002-of-00002.bin",
    ];
    let mut map = serde_json::Map::new();
    for (name, part) in names.iter().zip([&all, &second]) {
        write_checkpoint(&pt.join(name), part);
        for t in part {
            map.insert(t.name.clone(), json!(name));
        }
    }
    let index = pt.join("pytorch_model.bin.index.json");
    fs::write(&index, json!({ "weight_map": map }).to_string()).unwrap();

    let state = Arc::new(RuntimeAppState::new(&models, Some(512)));
    state
        .safeguards
        .write()
        .await
        .toggle_safeguard("storage_write_free_floor", false, None, None, None)
        .unwrap();
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let ask = |source: &Path, name: &str| json!({ "source": source, "output_name": name, "policy": "q8_0", "accept_low_fidelity": true });
    let j = convert(&base, ask(&st, "from-st")).await;
    assert_eq!(j["state"], "completed", "a safetensors folder: {j}");
    let want = tensors(&models.join("from-st.nexus"));
    assert!(!want.is_empty());
    // The folder and its index are the two things a person can choose.
    for (source, name) in [(&pt, "from-folder"), (&index, "from-index")] {
        let j = convert(&base, ask(source, name)).await;
        assert_eq!(j["state"], "completed", "{name}: {j}");
        assert!(
            tensors(&models.join(format!("{name}.nexus"))) == want,
            "{name}: other bytes"
        );
    }
    let lineage = fs::read_to_string(models.join(".nexus-conversion-lineage.jsonl")).unwrap();
    assert!(
        lineage.contains("\"pytorch\""),
        "the record names the real input: {lineage}"
    );

    // A damaged checkpoint: the job fails, says which file, and shows no folder (CWE-209).
    let bad = pt.join("broken.pth");
    fs::write(&bad, b"this is no checkpoint").unwrap();
    let j = convert(&base, ask(&bad, "from-bad")).await;
    assert_eq!(j["state"], "failed", "{j}");
    let text = j.to_string();
    assert!(text.contains("broken.pth"), "{text}");
    assert!(
        !text.contains(&*s.0.to_string_lossy()),
        "a folder leaked: {text}"
    );
    assert!(!models.join("from-bad.nexus").exists());

    // The copies with the weights are gone after success and after failure (CWE-459).
    let left: Vec<_> = fs::read_dir(models.join(".convert-staging"))
        .map(|d| d.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "left in staging: {left:?}");
}
