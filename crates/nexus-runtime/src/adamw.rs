//! File: crates/nexus-runtime/src/adamw.rs
//!
//! Purpose: the AdamW optimiser of `lora_train`, with a state that can be saved and set again (plan row DST-17). It
//! computes exactly what `candle_nn::AdamW` computes, in the same order of operations, so results do not change; that one
//! keeps its moments private, and a training run could not be continued after a restart.
//!
//! Inputs: gradients of the trainer; a saved state (checked for length and finite values by [`AdamW::restore`]).
//! Outputs: updated variables; the state as bytes.
//!
//! Security (CWE and NIST references):
//!  - CWE-130 / CWE-20: a state must have exactly the size of this optimiser; nothing is written before all of it fits.
//!  - CWE-754: values that are not finite, or a negative second moment, are refused. NIST SI-10.
//!
//! Dependencies: candle (tensors, the `Optimizer` trait).

use candle_core::{backprop::GradStore, DType, Device, Result, Tensor, Var};
use candle_nn::optim::{Optimizer, ParamsAdamW};

/// One variable with its running averages.
#[derive(Debug)]
struct Slot {
    var: Var,
    first: Var,
    second: Var,
}

/// AdamW over a fixed list of variables.
#[derive(Debug)]
pub struct AdamW {
    slots: Vec<Slot>,
    step_t: usize,
    params: ParamsAdamW,
}

impl Optimizer for AdamW {
    type Config = ParamsAdamW;

    fn new(vars: Vec<Var>, params: ParamsAdamW) -> Result<Self> {
        let slots = vars
            .into_iter()
            .map(|var| {
                let zeros = || Var::zeros(var.shape(), var.dtype(), var.device());
                let (first, second) = (zeros()?, zeros()?);
                Ok(Slot { var, first, second })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            slots,
            step_t: 0,
            params,
        })
    }

    fn step(&mut self, grads: &GradStore) -> Result<()> {
        self.step_t += 1;
        let ParamsAdamW {
            lr,
            beta1,
            beta2,
            eps,
            weight_decay,
        } = self.params;
        let scale_m = 1.0 / (1.0 - beta1.powi(self.step_t as i32));
        let scale_v = 1.0 / (1.0 - beta2.powi(self.step_t as i32));
        for s in &self.slots {
            let Some(g) = grads.get(&s.var) else { continue };
            let m = ((s.first.as_tensor() * beta1)? + (g * (1.0 - beta1))?)?;
            let v = ((s.second.as_tensor() * beta2)? + (g.sqr()? * (1.0 - beta2))?)?;
            let m_hat = (&m * scale_m)?;
            let v_hat = (&v * scale_v)?;
            let decayed = (s.var.as_tensor() * (1.0 - lr * weight_decay))?;
            let change = (m_hat / (v_hat.sqrt()? + eps)?)?;
            let next = (decayed - (change * lr)?)?;
            s.first.set(&m)?;
            s.second.set(&v)?;
            s.var.set(&next)?;
        }
        Ok(())
    }

    fn learning_rate(&self) -> f64 {
        self.params.lr
    }

    fn set_learning_rate(&mut self, lr: f64) {
        self.params.lr = lr;
    }
}

/// Exact little-endian bytes of `t` (f32 or f64), appended to `out`.
fn put(t: &Tensor, out: &mut Vec<u8>) -> Result<()> {
    let t = t.flatten_all()?;
    match t.dtype() {
        DType::F32 => out.extend(t.to_vec1::<f32>()?.iter().flat_map(|v| v.to_le_bytes())),
        DType::F64 => out.extend(t.to_vec1::<f64>()?.iter().flat_map(|v| v.to_le_bytes())),
        other => candle_core::bail!("optimiser state of type {other:?}"),
    }
    Ok(())
}

/// A tensor shaped like `like` from the bytes of [`put`]; `None` when the size or a value is wrong.
fn take(like: &Tensor, bytes: &[u8], negative_ok: bool) -> Option<Tensor> {
    let good = |v: f64| v.is_finite() && (negative_ok || v >= 0.0);
    match like.dtype() {
        DType::F32 => {
            let v: Vec<f32> = bytes
                .as_chunks()
                .0
                .iter()
                .map(|b| f32::from_le_bytes(*b))
                .collect();
            v.iter()
                .all(|v| good(f64::from(*v)))
                .then(|| Tensor::from_vec(v, like.shape(), &Device::Cpu).ok())?
        }
        DType::F64 => {
            let v: Vec<f64> = bytes
                .as_chunks()
                .0
                .iter()
                .map(|b| f64::from_le_bytes(*b))
                .collect();
            v.iter()
                .all(|v| good(*v))
                .then(|| Tensor::from_vec(v, like.shape(), &Device::Cpu).ok())?
        }
        _ => None,
    }
}

impl AdamW {
    /// Step count, then value, first and second moment of every variable, bit for bit.
    ///
    /// # Errors
    /// A tensor error, or a variable that is neither f32 nor f64.
    pub fn state(&self) -> Result<Vec<u8>> {
        let mut out = (self.step_t as u64).to_le_bytes().to_vec();
        for s in &self.slots {
            for t in [&s.var, &s.first, &s.second] {
                put(t, &mut out)?;
            }
        }
        Ok(out)
    }

    /// Sets variables, moments and step count from [`AdamW::state`] of an optimiser over the same variables.
    ///
    /// # Errors
    /// A state of another size or with impossible values. Nothing is changed then (CWE-130, CWE-754).
    pub fn restore(&mut self, state: &[u8]) -> Result<()> {
        let bad = || candle_core::Error::Msg("the optimiser state does not fit".into()).bt();
        let (step, mut rest) = state.split_at_checked(8).ok_or_else(bad)?;
        let step = u64::from_le_bytes(step.try_into().map_err(|_| bad())?);
        // The bias correction takes the step as an i32.
        let step = usize::try_from(step)
            .ok()
            .filter(|s| *s <= i32::MAX as usize)
            .ok_or_else(bad)?;
        let mut staged = Vec::with_capacity(self.slots.len() * 3);
        for s in &self.slots {
            for (var, negative_ok) in [(&s.var, true), (&s.first, true), (&s.second, false)] {
                let n = var.elem_count() * var.dtype().size_in_bytes();
                let (part, after) = rest.split_at_checked(n).ok_or_else(bad)?;
                staged.push((var, take(var, part, negative_ok).ok_or_else(bad)?));
                rest = after;
            }
        }
        if !rest.is_empty() {
            return Err(bad());
        }
        for (var, t) in staged {
            var.set(&t)?;
        }
        self.step_t = step;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Some steps on a small function whose gradients differ per value and step.
    fn train<O: Optimizer>(opt: &mut O, x: &Var, steps: usize) {
        for _ in 0..steps {
            let loss = (x.as_tensor().sin().unwrap() * x.as_tensor())
                .unwrap()
                .sum_all()
                .unwrap();
            opt.backward_step(&loss).unwrap();
        }
    }

    fn var() -> Var {
        Var::new(&[[0.3f32, -1.7, 2.5], [1e-3, -0.2, 0.9]], &Device::Cpu).unwrap()
    }

    fn bits(v: &Var) -> Vec<u32> {
        let v = v.flatten_all().unwrap().to_vec1::<f32>().unwrap();
        v.iter().map(|v| v.to_bits()).collect()
    }

    fn params() -> ParamsAdamW {
        ParamsAdamW {
            lr: 0.01,
            ..Default::default()
        }
    }

    #[test]
    fn it_is_the_optimiser_that_was_used_before_and_can_go_on() {
        let (a, b) = (var(), var());
        let mut theirs = candle_nn::AdamW::new(vec![a.clone()], params()).unwrap();
        let mut ours = AdamW::new(vec![b.clone()], params()).unwrap();
        train(&mut theirs, &a, 40);
        train(&mut ours, &b, 17);
        let state = ours.state().unwrap();
        // Another program goes on from the saved state.
        let c = var();
        let mut next = AdamW::new(vec![c.clone()], params()).unwrap();
        next.restore(&state).unwrap();
        train(&mut next, &c, 23);
        train(&mut ours, &b, 23);
        assert_eq!(bits(&a), bits(&b));
        assert_eq!(bits(&a), bits(&c));
    }

    #[test]
    fn a_state_that_does_not_fit_changes_nothing() {
        let v = var();
        let mut o = AdamW::new(vec![v.clone()], params()).unwrap();
        train(&mut o, &v, 3);
        let good = o.state().unwrap();
        let mut nan = good.clone();
        nan[8..12].copy_from_slice(&f32::NAN.to_le_bytes());
        // The second moment is a mean of squares.
        let mut negative = good.clone();
        let last = good.len() - 4;
        negative[last..].copy_from_slice(&(-1f32).to_le_bytes());
        let long = [good.as_slice(), &[0]].concat();
        for bad in [&[][..], &good[..good.len() - 1], &long, &nan, &negative] {
            assert!(o.restore(bad).is_err());
            assert_eq!(o.state().unwrap(), good);
        }
    }
}
