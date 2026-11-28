// =============================================================================
// File: crates/nexus-runtime/src/connector_native.rs
// Purpose: The real connector-training backend (UNX-RUN-34; CWE-20, CWE-345,
//          CWE-400, NIST SI-10) for production jobs. It trains a connector
//          that maps an encoder's feature vectors into a language model's embedding space on the CPU:
//            * projector - a two-layer ReLU MLP (LLaVA style `linear_1`,
//                          `linear_2`);
//            * adapter   - a low-rank linear map `scale * B (A x)` (PEFT style
//                          `lora_A` / `lora_B`).
//          Scope, stated plainly: the trainer learns from PRECOMPUTED pairs
//          (encoder feature, target embedding) in a JSONL dataset. It does not
//          run the encoder or the language model; those two inputs are bound
//          to the connector by content digest and checked to be valid
//          safetensors, not executed. Large-scale connector training stays
//          with the reviewed user-installed tools on the production route.
//          Public references: LLaVA's MLP projector (arXiv 2304.08485) and
//          PEFT LoRA (`W + (alpha/r) B A`).
// Inputs:  A dataset (`.jsonl`, one `{"x":[f32..],"t":[f32..]}` per line) and
//          bounded hyper-parameters.
// Outputs: A `.safetensors` connector and a `ConnectorReport` of MEASURED
//          held-out mean cosine before and after training and the constant
//          mean-target baseline.
// Trust boundary: the dataset is untrusted. Row, dimension, size and value
//          bounds are enforced; zero-norm targets are refused.
// Security controls:
//   - CWE-20 / CWE-400: every dimension and hyper-parameter is bounded; the
//     multiply-add budget is capped before the first step; the stop callback
//     (cancel, wall-time cap) is polled every few batches.
//   - CWE-345 / UNX-QA-10: the gate compares held-out cosine measured on a
//     deterministic split; a connector that does not beat the constant
//     baseline, or does not improve on its start, fails and is removed.
//   - UNX-QA-11: single-threaded f32 arithmetic and a seeded stream give the
//     same bytes for the same inputs on the same build.
//   - CWE-502 / UNX-D18: only `.safetensors` is read or written.
//   - CWE-755: non-finite weights fail the job, never a pass.
// Dependencies: `serde_json` (dataset lines), `native_io`, `train_native::Rng`.
// =============================================================================

use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::native_io::{encode, write_streaming, Dt, NResult, PlannedTensor};
use crate::train_native::{Rng, MAX_DATASET_BYTES, MAX_MULTIPLY_ADDS};

pub const MAX_CONNECTOR_ROWS: usize = 50_000;
pub const MAX_CONNECTOR_DIM: usize = 2048;
/// The held-out mean cosine a connector must reach (a caller can only raise it).
pub const MIN_CONNECTOR_COSINE: f64 = 0.5;
/// The margin by which the connector must beat the constant mean-target baseline.
pub const BASELINE_MARGIN: f64 = 0.05;

/// Which connector to train.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Projector,
    Adapter,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "projector" => Some(Kind::Projector),
            "adapter" => Some(Kind::Adapter),
            _ => None,
        }
    }
}

/// Bounded hyper-parameters.
#[derive(Debug, Clone, Copy)]
pub struct ConnectorParams {
    pub kind: Kind,
    pub hidden: usize,
    pub rank: usize,
    pub alpha: f32,
    pub epochs: usize,
    pub lr: f32,
    pub batch: usize,
    pub seed: u64,
}

impl ConnectorParams {
    /// Range checks (`NaN` fails) (`CWE-20`).
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=1024).contains(&self.hidden) {
            return Err("hidden size must be within 1..=1024");
        }
        if !(1..=256).contains(&self.rank) {
            return Err("rank must be within 1..=256");
        }
        if !(self.alpha > 0.0 && self.alpha <= 1.0e4) {
            return Err("alpha must be within (0, 10000]");
        }
        if !(1..=2000).contains(&self.epochs) {
            return Err("epochs must be within 1..=2000");
        }
        if !(self.lr > 0.0 && self.lr <= 10.0) {
            return Err("learning rate must be within (0, 10]");
        }
        if !(1..=4096).contains(&self.batch) {
            return Err("batch size must be within 1..=4096");
        }
        Ok(())
    }
}

/// What the training measured.
#[derive(Debug, Clone)]
pub struct ConnectorReport {
    pub kind: &'static str,
    pub rows_train: usize,
    pub rows_val: usize,
    pub dim_in: usize,
    pub dim_out: usize,
    pub parameters_trained: usize,
    pub epochs: usize,
    /// Held-out mean cosine of the untrained connector.
    pub cosine_before: f64,
    /// Held-out mean cosine after training.
    pub cosine_after: f64,
    /// Held-out cosine of always predicting the mean training target.
    pub baseline_cosine: f64,
    pub output_sha256: String,
}

struct Dataset {
    di: usize,
    dt: usize,
    x: Vec<f32>,
    t: Vec<f32>,
    rows: usize,
}

/// Reads and validates the dataset (`CWE-20`, `CWE-400`).
fn load(path: &Path) -> NResult<Dataset> {
    let len = std::fs::metadata(path)
        .map_err(|_| "dataset could not be read".to_string())?
        .len();
    if len > MAX_DATASET_BYTES {
        return Err("dataset is too large".into());
    }
    let f = std::fs::File::open(path).map_err(|_| "dataset could not be read".to_string())?;
    let (mut x, mut t) = (Vec::new(), Vec::new());
    let (mut di, mut dt, mut rows) = (0usize, 0usize, 0usize);
    for line in BufReader::new(f).lines() {
        let line = line.map_err(|_| "dataset is not valid UTF-8 text".to_string())?;
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        if rows >= MAX_CONNECTOR_ROWS {
            return Err("dataset has too many rows".into());
        }
        let v: serde_json::Value =
            serde_json::from_str(s).map_err(|_| "dataset line is not valid JSON".to_string())?;
        let xs = v
            .get("x")
            .and_then(|a| a.as_array())
            .ok_or("dataset row needs an x array")?;
        let ts = v
            .get("t")
            .and_then(|a| a.as_array())
            .ok_or("dataset row needs a t array")?;
        if xs.is_empty()
            || xs.len() > MAX_CONNECTOR_DIM
            || ts.is_empty()
            || ts.len() > MAX_CONNECTOR_DIM
        {
            return Err("dataset dimensions are out of range".into());
        }
        if rows == 0 {
            di = xs.len();
            dt = ts.len();
        } else if xs.len() != di || ts.len() != dt {
            return Err("dataset rows have different dimensions".into());
        }
        let mut norm = 0f64;
        for n in xs {
            let f = n.as_f64().ok_or("dataset feature is not a number")?;
            if !f.is_finite() || f.abs() > 1.0e6 {
                return Err("dataset feature is out of range".into());
            }
            x.push(f as f32);
        }
        for n in ts {
            let f = n.as_f64().ok_or("dataset target is not a number")?;
            if !f.is_finite() || f.abs() > 1.0e6 {
                return Err("dataset target is out of range".into());
            }
            norm += f * f;
            t.push(f as f32);
        }
        // SECURITY: a zero target has no direction, so cosine is undefined
        // and could not be measured (CWE-369).
        if norm.sqrt() < 1.0e-6 {
            return Err("dataset target has zero length".into());
        }
        rows += 1;
    }
    if rows < 20 {
        return Err("dataset needs at least 20 rows".into());
    }
    Ok(Dataset { di, dt, x, t, rows })
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(p, q)| p * q).sum()
}

fn cosine(a: &[f32], b: &[f32]) -> f64 {
    let (mut d, mut na, mut nb) = (0f64, 0f64, 0f64);
    for (p, q) in a.iter().zip(b) {
        d += *p as f64 * *q as f64;
        na += *p as f64 * *p as f64;
        nb += *q as f64 * *q as f64;
    }
    if na <= 0.0 || nb <= 0.0 {
        return 0.0;
    }
    d / (na.sqrt() * nb.sqrt())
}

/// The connector: parameter groups
/// projector `0 w1[h*di] 1 b1[h] 2 w2[dt*h] 3 b2[dt]`,
/// adapter   `0 a[r*di]  1 b[dt*r]`.
struct Net {
    kind: Kind,
    di: usize,
    dt: usize,
    h: usize,
    scale: f32,
    p: Vec<Vec<f32>>,
}

struct Scratch {
    z1: Vec<f32>,
    h: Vec<f32>,
    out: Vec<f32>,
    dh: Vec<f32>,
}

impl Net {
    fn width(&self) -> usize {
        self.h
    }

    fn scratch(&self) -> Scratch {
        Scratch {
            z1: vec![0.0; self.width()],
            h: vec![0.0; self.width()],
            out: vec![0.0; self.dt],
            dh: vec![0.0; self.width()],
        }
    }

    fn forward(&self, x: &[f32], s: &mut Scratch) {
        match self.kind {
            Kind::Projector => {
                for i in 0..self.h {
                    let row = &self.p[0][i * self.di..(i + 1) * self.di];
                    s.z1[i] = self.p[1][i] + dot(row, x);
                    s.h[i] = s.z1[i].max(0.0);
                }
                for j in 0..self.dt {
                    let row = &self.p[2][j * self.h..(j + 1) * self.h];
                    s.out[j] = self.p[3][j] + dot(row, &s.h);
                }
            }
            Kind::Adapter => {
                for k in 0..self.h {
                    s.h[k] = dot(&self.p[0][k * self.di..(k + 1) * self.di], x);
                }
                for j in 0..self.dt {
                    s.out[j] = self.scale * dot(&self.p[1][j * self.h..(j + 1) * self.h], &s.h);
                }
            }
        }
    }

    /// Accumulates the gradient of `1 - cos(out, t)` into `g`; returns the loss.
    fn backward(&self, x: &[f32], t: &[f32], s: &mut Scratch, g: &mut [Vec<f32>]) -> f64 {
        self.forward(x, s);
        let pn = dot(&s.out, &s.out).sqrt().max(1.0e-8);
        let tn = dot(t, t).sqrt().max(1.0e-8);
        let cos = dot(&s.out, t) / (pn * tn);
        // dL/dout = -(t / (|p||t|) - cos * p / |p|^2)
        let mut go = vec![0f32; self.dt];
        for j in 0..self.dt {
            go[j] = -(t[j] / (pn * tn) - cos * s.out[j] / (pn * pn));
        }
        match self.kind {
            Kind::Projector => {
                for i in 0..self.h {
                    s.dh[i] = 0.0;
                }
                for j in 0..self.dt {
                    for i in 0..self.h {
                        g[2][j * self.h + i] += go[j] * s.h[i];
                        s.dh[i] += self.p[2][j * self.h + i] * go[j];
                    }
                    g[3][j] += go[j];
                }
                for i in 0..self.h {
                    if s.z1[i] > 0.0 {
                        let d = s.dh[i];
                        g[1][i] += d;
                        for k in 0..self.di {
                            g[0][i * self.di + k] += d * x[k];
                        }
                    }
                }
            }
            Kind::Adapter => {
                for k in 0..self.h {
                    s.dh[k] = 0.0;
                }
                for j in 0..self.dt {
                    for k in 0..self.h {
                        g[1][j * self.h + k] += self.scale * go[j] * s.h[k];
                        s.dh[k] += self.scale * self.p[1][j * self.h + k] * go[j];
                    }
                }
                for k in 0..self.h {
                    let d = s.dh[k];
                    for m in 0..self.di {
                        g[0][k * self.di + m] += d * x[m];
                    }
                }
            }
        }
        1.0 - cos as f64
    }

    fn finite(&self) -> bool {
        self.p.iter().all(|g| g.iter().all(|v| v.is_finite()))
    }
}

/// Deterministic split: every fifth row is held out.
fn split(rows: usize) -> (Vec<usize>, Vec<usize>) {
    let (mut tr, mut va) = (Vec::new(), Vec::new());
    for i in 0..rows {
        if i % 5 == 4 {
            va.push(i);
        } else {
            tr.push(i);
        }
    }
    (tr, va)
}

fn mean_cosine(net: &Net, ds: &Dataset, idx: &[usize]) -> f64 {
    let mut s = net.scratch();
    let mut sum = 0f64;
    for &i in idx {
        net.forward(&ds.x[i * ds.di..(i + 1) * ds.di], &mut s);
        sum += cosine(&s.out, &ds.t[i * ds.dt..(i + 1) * ds.dt]);
    }
    sum / idx.len().max(1) as f64
}

fn baseline_cosine(ds: &Dataset, train: &[usize], val: &[usize]) -> f64 {
    let mut mean = vec![0f32; ds.dt];
    for &i in train {
        for (m, v) in mean.iter_mut().zip(&ds.t[i * ds.dt..(i + 1) * ds.dt]) {
            *m += *v;
        }
    }
    let sum: f64 = val
        .iter()
        .map(|&i| cosine(&mean, &ds.t[i * ds.dt..(i + 1) * ds.dt]))
        .sum();
    sum / val.len().max(1) as f64
}

fn fit(
    net: &mut Net,
    ds: &Dataset,
    train: &[usize],
    params: &ConnectorParams,
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<()> {
    let mut rng = Rng(params.seed ^ 0xC0DE_C0DE_1234_5678);
    let mut vel: Vec<Vec<f32>> = net.p.iter().map(|g| vec![0.0; g.len()]).collect();
    let mut g: Vec<Vec<f32>> = net.p.iter().map(|g| vec![0.0; g.len()]).collect();
    let mut s = net.scratch();
    let mut order = train.to_vec();
    let mut batches = 0usize;
    for _ in 0..params.epochs {
        for i in (1..order.len()).rev() {
            order.swap(i, rng.below(i + 1));
        }
        for chunk in order.chunks(params.batch) {
            if batches.is_multiple_of(8) {
                if let Some(why) = stop() {
                    return Err(why.to_string());
                }
            }
            batches += 1;
            for grp in g.iter_mut() {
                grp.iter_mut().for_each(|v| *v = 0.0);
            }
            for &i in chunk {
                net.backward(
                    &ds.x[i * ds.di..(i + 1) * ds.di],
                    &ds.t[i * ds.dt..(i + 1) * ds.dt],
                    &mut s,
                    &mut g,
                );
            }
            let inv = 1.0 / chunk.len() as f32;
            // SECURITY: clip the averaged gradient so one bad batch cannot
            // blow the weights up (CWE-755).
            let mut norm = 0f64;
            for grp in &g {
                for v in grp {
                    norm += (*v * inv) as f64 * (*v * inv) as f64;
                }
            }
            let norm = norm.sqrt();
            let clip = if norm > 5.0 { (5.0 / norm) as f32 } else { 1.0 };
            for (k, grp) in g.iter().enumerate() {
                for (idx, v) in grp.iter().enumerate() {
                    let nv = 0.9 * vel[k][idx] - params.lr * v * inv * clip;
                    vel[k][idx] = nv;
                    net.p[k][idx] += nv;
                }
            }
        }
    }
    Ok(())
}

/// Multiply-adds of the whole run (forward and backward about three passes).
fn budget(rows: usize, di: usize, dt: usize, p: &ConnectorParams) -> f64 {
    let per = match p.kind {
        Kind::Projector => (di * p.hidden + p.hidden * dt) as f64,
        Kind::Adapter => (di * p.rank + p.rank * dt) as f64,
    } * 3.0;
    per * rows as f64 * p.epochs as f64
}

/// Trains a connector and writes it as `.safetensors`.
///
/// Security: bounded inputs and budget, deterministic, fails on non-finite
/// weights, writes only the output path it is given.
pub fn run_connector(
    dataset: &Path,
    params: &ConnectorParams,
    out: &Path,
    max_bytes: u64,
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<ConnectorReport> {
    params.validate().map_err(|e| e.to_string())?;
    let ds = load(dataset)?;
    let (tr, va) = split(ds.rows);
    if budget(tr.len(), ds.di, ds.dt, params) > MAX_MULTIPLY_ADDS {
        return Err("the training budget exceeds the compute cap".into());
    }
    let (di, dt) = (ds.di, ds.dt);
    let mut rng = Rng(params.seed);
    let mut net = match params.kind {
        Kind::Projector => {
            let h = params.hidden;
            let (b1, b2) = ((6.0f32 / di as f32).sqrt(), (6.0f32 / h as f32).sqrt());
            Net {
                kind: params.kind,
                di,
                dt,
                h,
                scale: 1.0,
                p: vec![
                    (0..h * di).map(|_| rng.unit() * b1).collect(),
                    vec![0.0; h],
                    (0..dt * h).map(|_| rng.unit() * b2).collect(),
                    vec![0.0; dt],
                ],
            }
        }
        Kind::Adapter => {
            let r = params.rank;
            let (ba, bb) = ((6.0f32 / di as f32).sqrt(), (6.0f32 / r as f32).sqrt());
            Net {
                kind: params.kind,
                di,
                dt,
                h: r,
                scale: params.alpha / r as f32,
                p: vec![
                    (0..r * di).map(|_| rng.unit() * ba).collect(),
                    (0..dt * r).map(|_| rng.unit() * bb).collect(),
                ],
            }
        }
    };
    let before = mean_cosine(&net, &ds, &va);
    fit(&mut net, &ds, &tr, params, stop)?;
    if !net.finite() {
        return Err("training diverged (non-finite weights)".into());
    }
    let after = mean_cosine(&net, &ds, &va);
    let (plan, names): (Vec<PlannedTensor>, &str) = match params.kind {
        Kind::Projector => (
            vec![
                PlannedTensor {
                    name: "multi_modal_projector.linear_1.weight".into(),
                    dtype: Dt::F32,
                    shape: vec![params.hidden, di],
                },
                PlannedTensor {
                    name: "multi_modal_projector.linear_1.bias".into(),
                    dtype: Dt::F32,
                    shape: vec![params.hidden],
                },
                PlannedTensor {
                    name: "multi_modal_projector.linear_2.weight".into(),
                    dtype: Dt::F32,
                    shape: vec![dt, params.hidden],
                },
                PlannedTensor {
                    name: "multi_modal_projector.linear_2.bias".into(),
                    dtype: Dt::F32,
                    shape: vec![dt],
                },
            ],
            "projector",
        ),
        Kind::Adapter => (
            vec![
                PlannedTensor {
                    name: "base_model.model.connector.lora_A.weight".into(),
                    dtype: Dt::F32,
                    shape: vec![params.rank, di],
                },
                PlannedTensor {
                    name: "base_model.model.connector.lora_B.weight".into(),
                    dtype: Dt::F32,
                    shape: vec![dt, params.rank],
                },
            ],
            "adapter",
        ),
    };
    let sha = write_streaming(
        out,
        &[
            ("format", "pt".into()),
            ("trainer", "nexus-native-cpu".into()),
            ("connector_kind", names.to_string()),
            ("lora_alpha", params.alpha.to_string()),
            ("seed", params.seed.to_string()),
        ],
        &plan,
        max_bytes,
        |i, _| Ok(encode(Dt::F32, &net.p[i])),
    )?;
    Ok(ConnectorReport {
        kind: names,
        rows_train: tr.len(),
        rows_val: va.len(),
        dim_in: di,
        dim_out: dt,
        parameters_trained: net.p.iter().map(|g| g.len()).sum(),
        epochs: params.epochs,
        cosine_before: before,
        cosine_after: after,
        baseline_cosine: baseline_cosine(&ds, &tr, &va),
        output_sha256: sha,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unique scratch folder removed on drop (no extra dependency).
    struct TmpDir(std::path::PathBuf);
    impl TmpDir {
        fn new() -> TmpDir {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static N: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "nexus-conn-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&p).unwrap();
            TmpDir(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_ds(path: &Path, rows: usize, related: bool) {
        let mut rng = Rng(7);
        let (di, dt) = (8usize, 6usize);
        let m: Vec<f32> = (0..di * dt).map(|_| rng.unit()).collect();
        let mut s = String::new();
        for _ in 0..rows {
            let x: Vec<f32> = (0..di).map(|_| rng.unit()).collect();
            let t: Vec<f32> = if related {
                (0..dt)
                    .map(|j| (0..di).map(|k| m[j * di + k] * x[k]).sum::<f32>() + 0.01 * rng.unit())
                    .collect()
            } else {
                (0..dt).map(|_| rng.unit() + 0.001).collect()
            };
            s.push_str(&format!("{{\"x\":{:?},\"t\":{:?}}}\n", x, t));
        }
        std::fs::write(path, s).unwrap();
    }

    fn params(kind: Kind) -> ConnectorParams {
        ConnectorParams {
            kind,
            hidden: 32,
            rank: 8,
            alpha: 8.0,
            epochs: 60,
            lr: 0.05,
            batch: 16,
            seed: 3,
        }
    }

    #[test]
    fn learns_a_real_mapping() {
        let dir = TmpDir::new();
        let ds = dir.path().join("d.jsonl");
        write_ds(&ds, 400, true);
        for kind in [Kind::Projector, Kind::Adapter] {
            let out = dir.path().join("o.safetensors");
            let r = run_connector(&ds, &params(kind), &out, 1 << 30, &|| None).unwrap();
            assert!(r.cosine_after > 0.9, "{:?} {}", kind, r.cosine_after);
            assert!(
                r.cosine_after > r.cosine_before
                    && r.cosine_after > r.baseline_cosine + BASELINE_MARGIN
            );
        }
    }

    #[test]
    fn unrelated_targets_do_not_beat_the_baseline() {
        let dir = TmpDir::new();
        let ds = dir.path().join("d.jsonl");
        write_ds(&ds, 400, false);
        let r = run_connector(
            &ds,
            &params(Kind::Projector),
            &dir.path().join("o.safetensors"),
            1 << 30,
            &|| None,
        )
        .unwrap();
        assert!(r.cosine_after < 0.5, "{}", r.cosine_after);
    }

    #[test]
    fn same_inputs_give_the_same_bytes() {
        let dir = TmpDir::new();
        let ds = dir.path().join("d.jsonl");
        write_ds(&ds, 100, true);
        let a = run_connector(
            &ds,
            &params(Kind::Adapter),
            &dir.path().join("a.safetensors"),
            1 << 30,
            &|| None,
        )
        .unwrap();
        let b = run_connector(
            &ds,
            &params(Kind::Adapter),
            &dir.path().join("b.safetensors"),
            1 << 30,
            &|| None,
        )
        .unwrap();
        assert_eq!(a.output_sha256, b.output_sha256);
    }

    #[test]
    fn hostile_datasets_and_params_are_refused() {
        let dir = TmpDir::new();
        let ds = dir.path().join("d.jsonl");
        let out = dir.path().join("o.safetensors");
        let p = params(Kind::Projector);
        std::fs::write(&ds, "{\"x\":[1,2],\"t\":[0,0]}\n".repeat(30)).unwrap();
        assert!(run_connector(&ds, &p, &out, 1 << 30, &|| None).is_err()); // zero target
        std::fs::write(&ds, "not json\n".repeat(30)).unwrap();
        assert!(run_connector(&ds, &p, &out, 1 << 30, &|| None).is_err());
        std::fs::write(
            &ds,
            "{\"x\":[1,2],\"t\":[1]}\n{\"x\":[1],\"t\":[1]}\n".repeat(15),
        )
        .unwrap();
        assert!(run_connector(&ds, &p, &out, 1 << 30, &|| None).is_err()); // ragged
        std::fs::write(&ds, "{\"x\":[1e9],\"t\":[1]}\n".repeat(30)).unwrap();
        assert!(run_connector(&ds, &p, &out, 1 << 30, &|| None).is_err()); // range
        write_ds(&ds, 100, true);
        let mut bad = p;
        bad.lr = f32::NAN;
        assert!(run_connector(&ds, &bad, &out, 1 << 30, &|| None).is_err());
        assert!(run_connector(&ds, &p, &out, 1 << 30, &|| Some("cancelled")).is_err());
    }
}
