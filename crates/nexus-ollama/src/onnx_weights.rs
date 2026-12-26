// =============================================================================
// File: crates/nexus-ollama/src/onnx_weights.rs
// @security CWE-20, CWE-22, CWE-125, CWE-190, CWE-400, CWE-674; NIST SI-10; OWASP ASVS V5, V12.3: see below.
// Purpose: NFL-7: reads the weights of an ONNX export of a model NEXUS already runs (`model.onnx` beside the usual
//          `config.json` and `tokenizer.json`), so that the engine's own graph runs them. The ONNX graph is never
//          executed: it only tells which parameter an unnamed constant belongs to.
// How:     an export keeps the names of embeddings, norms and biases, but stores the weight of every linear layer
//          transposed under a made-up name (`onnx::MatMul_123`). The MatMul node that uses it is named after the module
//          (`/encoder/layer.0/attention/self/query/MatMul`), which gives the parameter name back.
// Inputs:  the memory-mapped protobuf file (UNTRUSTED) and its external data files.
// Outputs: tensor descriptors for `SafetensorsModel`; the bytes stay in the mapped files.
// Security:
//   - CWE-125 / CWE-190: every length is checked against its message before use; sizes use checked arithmetic, and a
//     tensor's bytes must match its shape exactly.
//   - CWE-22: external data must be a plain file name in the model's own folder.
//   - CWE-400 / CWE-674: bounded counts; the reader does not recurse (three fixed levels).
//   - CWE-20: quantised exports and unknown element types of used weights are refused by name, never guessed.
// Dependencies: std only; the wire format is https://protobuf.dev/programming-guides/encoding and the field numbers are
//          those of `onnx.proto` (ONNX, Apache-2.0). A protobuf crate would load all weights into memory first.
// =============================================================================

use crate::error::{fmt_err, Error, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;

/// Most initializers or nodes read from one file (CWE-400).
const MAX_ITEMS: usize = 200_000;
/// Longest accepted name (CWE-400).
const MAX_NAME: usize = 1024;

/// Where a tensor's bytes are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Bytes {
    /// Inside the `.onnx` file.
    Inside(Range<usize>),
    /// In a file beside it: name, offset, length (`None` = the size of the tensor).
    External(String, usize, Option<usize>),
}

/// One weight of the model, by its parameter name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OnnxTensor {
    /// Parameter name, e.g. `encoder.layer.0.attention.self.query.weight`.
    pub name: String,
    /// `F32`, `F16`, `BF16` or `F64`.
    pub dtype: &'static str,
    /// Shape as stored (before transposing).
    pub shape: Vec<usize>,
    pub bytes: Bytes,
    /// Stored as `[in, out]`, so it has to be transposed to the usual `[out, in]`.
    pub transposed: bool,
}

/// One field of a message: its number and its value.
enum Value {
    Number(u64),
    Block(Range<usize>),
}

/// Walks the fields of one protobuf message inside `data`.
struct Fields<'a> {
    data: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Fields<'a> {
    fn new(data: &'a [u8], range: Range<usize>) -> Self {
        Self {
            data,
            pos: range.start,
            end: range.end,
        }
    }

    fn varint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            // SECURITY: never reads past the message (CWE-125).
            if self.pos >= self.end {
                return fmt_err("ONNX file ends inside a number");
            }
            let b = self.data[self.pos];
            self.pos += 1;
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        fmt_err("ONNX file has an oversized number")
    }

    fn take(&mut self, len: u64) -> Result<Range<usize>> {
        let end = usize::try_from(len)
            .ok()
            .and_then(|l| self.pos.checked_add(l))
            .filter(|&e| e <= self.end)
            .ok_or_else(|| Error::Format("ONNX field runs past its message".into()))?;
        let r = self.pos..end;
        self.pos = end;
        Ok(r)
    }

    fn next(&mut self) -> Result<Option<(u64, Value)>> {
        if self.pos >= self.end {
            return Ok(None);
        }
        let tag = self.varint()?;
        let value = match tag & 7 {
            0 => Value::Number(self.varint()?),
            1 => Value::Block(self.take(8)?),
            2 => {
                let len = self.varint()?;
                Value::Block(self.take(len)?)
            }
            5 => Value::Block(self.take(4)?),
            _ => return fmt_err("ONNX file has an unknown wire type"),
        };
        Ok(Some((tag >> 3, value)))
    }
}

fn text(data: &[u8], r: Range<usize>) -> Result<String> {
    if r.len() > MAX_NAME {
        return fmt_err("ONNX name is too long");
    }
    std::str::from_utf8(&data[r])
        .map(str::to_string)
        .map_err(|_| Error::Format("ONNX name is not UTF-8".into()))
}

/// A `TensorProto` before it has a parameter name.
struct Raw {
    name: String,
    shape: Vec<usize>,
    data_type: u64,
    bytes: Option<Bytes>,
}

fn read_tensor(data: &[u8], r: Range<usize>) -> Result<Raw> {
    let mut t = Raw {
        name: String::new(),
        shape: Vec::new(),
        data_type: 0,
        bytes: None,
    };
    let (mut location, mut offset, mut length, mut outside) = (None, 0usize, None, false);
    let push_dim = |shape: &mut Vec<usize>, v: u64| -> Result<()> {
        // SECURITY: bounded rank, no negative (wrapped) sizes (CWE-190, CWE-400).
        let d = usize::try_from(v)
            .ok()
            .filter(|&d| d <= (1 << 40) && shape.len() < 8)
            .ok_or_else(|| Error::Format("ONNX tensor has an unsupported shape".into()))?;
        shape.push(d);
        Ok(())
    };
    let mut f = Fields::new(data, r);
    while let Some((field, value)) = f.next()? {
        match (field, value) {
            (1, Value::Number(v)) => push_dim(&mut t.shape, v)?,
            (1, Value::Block(b)) => {
                let mut dims = Fields::new(data, b);
                while dims.pos < dims.end {
                    let v = dims.varint()?;
                    push_dim(&mut t.shape, v)?;
                }
            }
            (2, Value::Number(v)) => t.data_type = v,
            (8, Value::Block(b)) => t.name = text(data, b)?,
            // `raw_data`, or `float_data` / `double_data`, which protobuf packs as the same little-endian bytes.
            (9 | 4 | 10, Value::Block(b)) if t.bytes.is_none() => t.bytes = Some(Bytes::Inside(b)),
            (13, Value::Block(b)) => {
                let (mut key, mut val) = (String::new(), String::new());
                let mut e = Fields::new(data, b);
                while let Some((n, v)) = e.next()? {
                    match (n, v) {
                        (1, Value::Block(b)) => key = text(data, b)?,
                        (2, Value::Block(b)) => val = text(data, b)?,
                        _ => {}
                    }
                }
                let number = || {
                    val.parse::<usize>()
                        .map_err(|_| Error::Format("ONNX external data has a bad number".into()))
                };
                match key.as_str() {
                    "location" => location = Some(val),
                    "offset" => offset = number()?,
                    "length" => length = Some(number()?),
                    _ => {}
                }
            }
            (14, Value::Number(v)) => outside = v == 1,
            _ => {}
        }
    }
    if outside {
        let file =
            location.ok_or_else(|| Error::Format("ONNX external data names no file".into()))?;
        let file = file.strip_prefix("./").unwrap_or(&file).to_string();
        // SECURITY: a plain name in the model's own folder; no separators, drives or parent folders (CWE-22).
        if file.is_empty() || file.starts_with('.') || file.contains(['/', '\\', ':', '\0']) {
            return fmt_err("ONNX external data must be a file in the model's folder");
        }
        t.bytes = Some(Bytes::External(file, offset, length));
    }
    Ok(t)
}

/// A node, reduced to what naming needs.
struct Node {
    name: String,
    op: String,
    inputs: Vec<String>,
}

fn read_node(data: &[u8], r: Range<usize>) -> Result<Node> {
    let mut n = Node {
        name: String::new(),
        op: String::new(),
        inputs: Vec::new(),
    };
    let mut f = Fields::new(data, r);
    while let Some((field, value)) = f.next()? {
        match (field, value) {
            (1, Value::Block(b)) if n.inputs.len() < 4096 => n.inputs.push(text(data, b)?),
            (3, Value::Block(b)) => n.name = text(data, b)?,
            (4, Value::Block(b)) => n.op = text(data, b)?,
            _ => {}
        }
    }
    Ok(n)
}

/// `/encoder/layer.0/attention/self/query/MatMul` names `encoder.layer.0.attention.self.query.weight`.
fn parameter_of(node: &str) -> Option<String> {
    let module = node.trim_start_matches('/').strip_suffix("/MatMul")?;
    (!module.is_empty()).then(|| format!("{}.weight", module.replace('/', ".")))
}

/// True for the name of a real parameter, and false for constants the exporter made up.
fn is_parameter(name: &str) -> bool {
    name.contains('.') && !name.contains(['/', ':'])
}

/// The Hugging Face name of a weight as the ONNX Runtime GenAI model builder writes it, and whether it is a linear
/// layer's matrix (stored `[in, out]`): `model.layers.0.attn.q_proj.MatMul.weight` is `model.layers.0.self_attn.q_proj
/// .weight`. `None` when the name is not of that kind.
fn builder_parameter(name: &str) -> Option<(String, bool)> {
    if let Some(at) = name.strip_suffix(".final_norm_layernorm.weight") {
        return at
            .starts_with("model.layers.")
            .then(|| ("model.norm.weight".to_string(), false));
    }
    let (module, part, transposed) = match name.strip_suffix(".MatMul.weight") {
        Some(m) => (m, "weight", true),
        None => (name.strip_suffix(".Add.bias")?, "bias", false),
    };
    let module = module.replacen(".attn.", ".self_attn.", 1);
    Some((format!("{module}.{part}"), transposed))
}

/// The model's weights in `data`, a whole `.onnx` file.
///
/// # Errors
/// A malformed file, a quantised export, or a weight in a type the engine cannot read.
pub(crate) fn read_onnx(data: &[u8]) -> Result<Vec<OnnxTensor>> {
    let mut graph = None;
    let mut top = Fields::new(data, 0..data.len());
    while let Some((field, value)) = top.next()? {
        if let (7, Value::Block(b)) = (field, value) {
            graph = Some(b);
        }
    }
    let graph = graph.ok_or_else(|| Error::Format("ONNX file holds no graph".into()))?;
    let mut raw: Vec<Raw> = Vec::new();
    let mut linear: HashMap<String, String> = HashMap::new();
    let mut nodes = 0usize;
    let mut f = Fields::new(data, graph);
    while let Some((field, value)) = f.next()? {
        match (field, value) {
            (1, Value::Block(b)) => {
                nodes += 1;
                let n = read_node(data, b)?;
                // SECURITY: a quantised export would load as wrong numbers, so it is refused by name (CWE-20).
                if matches!(
                    n.op.as_str(),
                    "MatMulNBits" | "MatMulInteger" | "QLinearMatMul" | "GatherBlockQuantized"
                ) {
                    return Err(Error::Unsupported(format!(
                        "this ONNX export is quantised ({}); use the full-precision `model.onnx`",
                        n.op
                    )));
                }
                if n.op == "MatMul" {
                    if let (Some(w), Some(p)) = (n.inputs.get(1), parameter_of(&n.name)) {
                        // The first use names it; a tied weight is used again elsewhere.
                        linear.entry(w.clone()).or_insert(p);
                    }
                }
            }
            (5, Value::Block(b)) => raw.push(read_tensor(data, b)?),
            _ => {}
        }
        if raw.len() > MAX_ITEMS || nodes > MAX_ITEMS {
            return fmt_err("ONNX file has too many entries");
        }
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for t in raw {
        let (name, transposed) = if let Some(p) = builder_parameter(&t.name) {
            p
        } else if is_parameter(&t.name) {
            (t.name, false)
        } else if let Some(p) = linear.remove(&t.name).filter(|_| t.shape.len() == 2) {
            (p, true)
        } else {
            continue;
        };
        let (dtype, size) = match t.data_type {
            1 => ("F32", 4usize),
            10 => ("F16", 2),
            11 => ("F64", 8),
            16 => ("BF16", 2),
            // Position ids and other whole-number buffers are not weights.
            2..=9 | 12 | 13 => continue,
            other => {
                return Err(Error::Unsupported(format!(
                    "ONNX tensor '{name}' has element type {other}, which NEXUS does not read"
                )))
            }
        };
        let want = t
            .shape
            .iter()
            .try_fold(size, |a, &d| a.checked_mul(d))
            .ok_or_else(|| Error::Format(format!("ONNX tensor '{name}' is too large")))?;
        let bytes = t
            .bytes
            .ok_or_else(|| Error::Format(format!("ONNX tensor '{name}' has no data")))?;
        let have = match &bytes {
            Bytes::Inside(r) => r.len(),
            Bytes::External(_, _, len) => len.unwrap_or(want),
        };
        // SECURITY: the bytes must be exactly the tensor (CWE-125).
        if have != want {
            return fmt_err(format!(
                "ONNX tensor '{name}' has {have} bytes instead of {want}"
            ));
        }
        // SECURITY: one meaning per name (CWE-694).
        if !seen.insert(name.clone()) {
            return fmt_err(format!("ONNX file names '{name}' twice"));
        }
        out.push(OnnxTensor {
            name,
            dtype,
            shape: t.shape,
            bytes,
            transposed,
        });
    }
    if out.is_empty() {
        return Err(Error::Unsupported(
            "this ONNX file names none of its weights, so its model cannot be recognised".into(),
        ));
    }
    Ok(out)
}

/// Entry point of the fuzz target `fuzz_onnx_weights` (`UNX-SR-18`: no parser without hostile tests). Returns whether
/// `data` was accepted. Reads only the given bytes, never a file it names.
#[doc(hidden)]
#[must_use]
pub fn fuzz_onnx_weights(data: &[u8]) -> bool {
    read_onnx(data).map(|t| external_files(&t)).is_ok()
}

/// The external data files `tensors` need, sorted, each once.
pub(crate) fn external_files(tensors: &[OnnxTensor]) -> Vec<String> {
    let names: BTreeSet<&String> = tensors
        .iter()
        .filter_map(|t| match &t.bytes {
            Bytes::External(f, _, _) => Some(f),
            Bytes::Inside(_) => None,
        })
        .collect();
    names.into_iter().cloned().collect()
}

/// `[in, out]` to `[out, in]`, in blocks so that large matrices stay in the cache.
pub(crate) fn transpose(values: &[f32], rows: usize, cols: usize) -> Result<Vec<f32>> {
    if rows.checked_mul(cols) != Some(values.len()) {
        return fmt_err("transpose: size mismatch");
    }
    let mut out = vec![0.0f32; values.len()];
    const B: usize = 32;
    for r0 in (0..rows).step_by(B) {
        for c0 in (0..cols).step_by(B) {
            for r in r0..(r0 + B).min(rows) {
                for c in c0..(c0 + B).min(cols) {
                    out[c * rows + r] = values[r * cols + c];
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while v >= 0x80 {
            out.push(v as u8 | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
        out
    }

    fn block(field: u64, body: &[u8]) -> Vec<u8> {
        let mut out = varint(field << 3 | 2);
        out.extend(varint(body.len() as u64));
        out.extend(body);
        out
    }

    fn number(field: u64, v: u64) -> Vec<u8> {
        [varint(field << 3), varint(v)].concat()
    }

    /// A tensor message; `outside` = (file, offset) puts its bytes in another file.
    pub(crate) fn tensor(
        name: &str,
        dims: &[u64],
        values: &[f32],
        outside: Option<(&str, usize)>,
    ) -> Vec<u8> {
        let mut b: Vec<u8> = dims.iter().flat_map(|&d| number(1, d)).collect();
        b.extend(number(2, 1));
        b.extend(block(8, name.as_bytes()));
        match outside {
            Some((file, offset)) => {
                for (k, v) in [
                    ("location", file.to_string()),
                    ("offset", offset.to_string()),
                    ("length", (values.len() * 4).to_string()),
                ] {
                    let entry = [block(1, k.as_bytes()), block(2, v.as_bytes())].concat();
                    b.extend(block(13, &entry));
                }
                b.extend(number(14, 1));
            }
            None => {
                let raw: Vec<u8> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
                b.extend(block(9, &raw));
            }
        }
        b
    }

    pub(crate) fn node(op: &str, name: &str, inputs: &[&str]) -> Vec<u8> {
        let mut b: Vec<u8> = inputs.iter().flat_map(|i| block(1, i.as_bytes())).collect();
        b.extend(block(3, name.as_bytes()));
        b.extend(block(4, op.as_bytes()));
        b
    }

    pub(crate) fn model(nodes: &[Vec<u8>], tensors: &[Vec<u8>]) -> Vec<u8> {
        let mut g: Vec<u8> = nodes.iter().flat_map(|n| block(1, n)).collect();
        g.extend(tensors.iter().flat_map(|t| block(5, t)));
        [number(1, 8), block(2, b"pytorch"), block(7, &g)].concat()
    }

    #[test]
    fn names_shapes_and_transposed_weights_are_recovered() {
        let m = model(
            &[
                node(
                    "MatMul",
                    "/encoder/layer.0/query/MatMul",
                    &["/x", "onnx::MatMul_9"],
                ),
                node(
                    "Add",
                    "/encoder/layer.0/query/Add",
                    &["encoder.layer.0.query.bias", "/y"],
                ),
            ],
            &[
                tensor("encoder.layer.0.query.bias", &[3], &[1.0, 2.0, 3.0], None),
                tensor(
                    "onnx::MatMul_9",
                    &[2, 3],
                    &[1.0, 2.0, 3.0, 4.0, 5.0, 6.0],
                    None,
                ),
                tensor("/Constant_output_0", &[1], &[0.5], None),
            ],
        );
        let t = read_onnx(&m).unwrap();
        assert_eq!(t.len(), 2, "{t:?}");
        assert_eq!(t[1].name, "encoder.layer.0.query.weight");
        assert!(t[1].transposed && !t[0].transposed);
        let Bytes::Inside(r) = &t[1].bytes else {
            panic!("inside")
        };
        assert_eq!(&m[r.start + 4..r.start + 8], &2.0f32.to_le_bytes());
        let back = transpose(&[1.0, 2.0, 3.0, 4.0, 5.0, 6.0], 2, 3).unwrap();
        assert_eq!(back, [1.0, 4.0, 2.0, 5.0, 3.0, 6.0]);
    }

    #[test]
    fn hostile_files_are_refused() {
        let good = model(&[], &[tensor("a.weight", &[2], &[1.0, 2.0], None)]);
        assert!(read_onnx(&good).is_ok());
        for cut in 0..good.len() {
            assert!(read_onnx(&good[..cut]).is_err(), "cut at {cut}");
        }
        for file in ["../x", "a/b", "C:x", "", "..", "a\\b", "/etc/passwd"] {
            let m = model(
                &[],
                &[tensor("a.weight", &[2], &[1.0, 2.0], Some((file, 0)))],
            );
            assert!(read_onnx(&m).is_err(), "{file}");
        }
        // The shape does not match the bytes, overflows, or has too many dimensions.
        for dims in [&[3u64][..], &[1 << 40, 1 << 40], &[u64::MAX], &[1; 9]] {
            let m = model(&[], &[tensor("a.weight", dims, &[1.0, 2.0], None)]);
            assert!(read_onnx(&m).is_err(), "{dims:?}");
        }
        let twice = tensor("a.weight", &[1], &[1.0], None);
        assert!(read_onnx(&model(&[], &[twice.clone(), twice.clone()])).is_err());
        let quantised = model(&[node("MatMulNBits", "/q", &["x"])], &[twice]);
        assert!(read_onnx(&quantised)
            .unwrap_err()
            .to_string()
            .contains("quantised"));
        assert!(read_onnx(&model(&[], &[])).is_err());
    }
}

#[cfg(test)]
mod builder_tests {
    use super::tests::{model, tensor};
    use super::{builder_parameter, read_onnx};

    /// The names of ONNX Runtime GenAI exports (most text models on the Hub) become the Hugging Face ones.
    #[test]
    fn genai_builder_names_become_hugging_face_names() {
        for (name, want, transposed) in [
            (
                "model.layers.3.attn.q_proj.MatMul.weight",
                "model.layers.3.self_attn.q_proj.weight",
                true,
            ),
            (
                "model.layers.3.attn.q_proj.Add.bias",
                "model.layers.3.self_attn.q_proj.bias",
                false,
            ),
            (
                "model.layers.3.mlp.up_proj.MatMul.weight",
                "model.layers.3.mlp.up_proj.weight",
                true,
            ),
            ("lm_head.MatMul.weight", "lm_head.weight", true),
            (
                "model.layers.30.final_norm_layernorm.weight",
                "model.norm.weight",
                false,
            ),
        ] {
            assert_eq!(
                builder_parameter(name),
                Some((want.to_string(), transposed))
            );
        }
        for name in [
            "model.embed_tokens.weight",
            "x.final_norm_layernorm.weight",
            "a.bias",
        ] {
            assert_eq!(builder_parameter(name), None);
        }
        // SECURITY: two spellings of one weight are refused (CWE-694).
        let two = model(
            &[],
            &[
                tensor("a.MatMul.weight", &[1, 1], &[1.0], None),
                tensor("a.weight", &[1, 1], &[2.0], None),
            ],
        );
        assert!(read_onnx(&two).is_err());
    }
}

#[cfg(test)]
mod open_tests {
    use super::tests::{model, node, tensor};
    use crate::safetensors::SafetensorsModel;

    /// A folder as Hugging Face keeps it (`onnx/model.onnx`, data beside it) opens like a safetensors folder.
    #[test]
    fn a_folder_with_external_data_opens_and_bad_ranges_are_refused() {
        let dir = std::env::temp_dir().join(format!("nexus-onnx-open-{}", std::process::id()));
        let onnx = dir.join("onnx");
        std::fs::create_dir_all(&onnx).unwrap();
        std::fs::write(dir.join("config.json"), "{}").unwrap();
        let write = |offset: usize| {
            let m = model(
                &[node("MatMul", "/enc/q/MatMul", &["/x", "onnx::MatMul_1"])],
                &[
                    tensor("enc.q.bias", &[2], &[7.0, 8.0], None),
                    tensor(
                        "onnx::MatMul_1",
                        &[3, 2],
                        &[0.0; 6],
                        Some(("model.onnx_data", offset)),
                    ),
                ],
            );
            std::fs::write(onnx.join("model.onnx"), m).unwrap();
        };
        write(4);
        // Without its data file the model is refused, not half loaded.
        assert!(SafetensorsModel::open(&dir).is_err());
        let data: Vec<u8> = (0..7).flat_map(|v| (v as f32).to_le_bytes()).collect();
        std::fs::write(onnx.join("model.onnx_data"), data).unwrap();
        for path in [dir.clone(), onnx.join("model.onnx")] {
            let st = SafetensorsModel::open(&path).unwrap();
            assert!(st.config_json.is_some());
            assert_eq!(st.prequant_method(), None);
            assert_eq!(st.tensor_info("enc.q.weight").unwrap().shape, [2, 3]);
            // Stored [3, 2] rows (1,2) (3,4) (5,6), read back transposed.
            let w = st.read_tensor_f32("enc.q.weight").unwrap();
            assert_eq!(w, [1.0, 3.0, 5.0, 2.0, 4.0, 6.0]);
            assert_eq!(st.read_tensor_f32("enc.q.bias").unwrap(), [7.0, 8.0]);
        }
        for offset in [8, 1 << 40, usize::MAX] {
            write(offset);
            assert!(SafetensorsModel::open(&dir).is_err(), "{offset}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
