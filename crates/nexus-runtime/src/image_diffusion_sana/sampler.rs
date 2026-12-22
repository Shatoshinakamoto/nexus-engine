// =============================================================================
// Security references in this file: CWE-20 (cited in the comments below).
//
// File: crates/nexus-runtime/src/image_diffusion_sana/sampler.rs
// @security CWE-20 (step count checked by the caller and clamped here)
// Purpose: LTX-E31 step 1: the few-step consistency sampler of Sana-Sprint (TrigFlow angles, "SCM").
// How:     a noisy picture is `cos(a) * clean + sin(a) * noise` for an angle `a` from pi/2 (noise) down to 0 (clean).
//          At every angle the model gives an estimate of the clean picture; between two steps fresh noise is mixed in
//          again at the next angle. The transformer was trained on straight-line (flow) steps, so its input and
//          output are converted between the two views.
// Inputs:  the step count, a noise source, the model as a closure.
// Outputs: clean latents, still in the autoencoder's scale.
// Trust boundary: none of its own; the caller has checked the request.
// Security controls: CWE-20: the step count is clamped to 1..=[`MAX_STEPS`].
// Credits: method of "SANA-Sprint" (NVIDIA) and the `SCMScheduler` of Hugging Face diffusers (Apache-2.0), read for
//   the constants; no code was copied.
// Dependencies: candle-core (already in the workspace).
// =============================================================================

use candle_core::{Result, Tensor};

/// Most steps: the model is distilled for 1 to 4.
pub const MAX_STEPS: u32 = 4;
/// The first angle, as the authors write it.
#[allow(clippy::approx_constant)] // the authors' rounded value, 4e-6 above pi / 2, and not pi / 2 itself
const START: f64 = 1.57080;
/// The authors' angle between the two steps of a two-step picture.
const MIDDLE: f64 = 1.3;

/// The angles of a picture with `steps` steps, the final 0 included.
pub fn angles(steps: u32) -> Vec<f64> {
    let steps = steps.clamp(1, MAX_STEPS);
    if steps == 2 {
        return vec![START, MIDDLE, 0.0];
    }
    (0..=steps)
        .map(|i| START * (1.0 - f64::from(i) / f64::from(steps)))
        .collect()
}

/// Runs the sampler. `noise(i)` gives unit noise, `i` = 0 for the start and 1.. for the noise mixed in between two
/// steps; `model(x, t)` gives the transformer's prediction for `x` at step `t` (1 = noise, 0 = clean).
///
/// All values are kept divided by the spread of the training latents (0.5), which therefore never appears.
///
/// # Errors
/// Whatever `noise` or `model` return.
pub fn sample(
    steps: u32,
    mut noise: impl FnMut(usize) -> Result<Tensor>,
    mut model: impl FnMut(&Tensor, f64) -> Result<Tensor>,
) -> Result<Tensor> {
    let angles = angles(steps);
    let mut x = noise(0)?;
    for (i, pair) in angles.windows(2).enumerate() {
        let (sin, cos) = pair[0].sin_cos();
        // The same point on the straight line between picture and noise, and its distance from the origin.
        let t = sin / (cos + sin);
        let length = (t * t + (1.0 - t) * (1.0 - t)).sqrt();
        let input = (&x * length)?;
        let flow = model(&input, t)?;
        // The flow prediction, turned into the direction along the circle.
        let toward = ((input * (1.0 - 2.0 * t))? + (flow * (1.0 - 2.0 * t + 2.0 * t * t))?)?;
        let clean = ((x * cos)? - (toward * (sin / length))?)?;
        x = if i + 2 < angles.len() {
            let (sin, cos) = pair[1].sin_cos();
            ((clean * cos)? + (noise(i + 1)? * sin)?)?
        } else {
            clean
        };
    }
    Ok(x)
}

#[cfg(test)]
mod tests {
    use super::*;
    use candle_core::Device;

    #[test]
    fn angles_run_from_noise_to_clean() {
        assert_eq!(angles(1), [START, 0.0]);
        assert_eq!(angles(2), [START, MIDDLE, 0.0]);
        for steps in 0..=9 {
            let a = angles(steps);
            assert_eq!(a.len(), steps.clamp(1, MAX_STEPS) as usize + 1);
            assert_eq!((a[0], a[a.len() - 1]), (START, 0.0));
            assert!(a.windows(2).all(|p| p[0] > p[1]), "{a:?}");
        }
    }

    /// A model that knows the clean picture exactly gets it back for every step count: the conversion between the
    /// straight line and the circle loses nothing. On the line `x = (1 - t) * clean + t * noise` the model's answer
    /// is `noise - clean`.
    #[test]
    fn a_perfect_model_gets_its_picture_back() {
        let dev = Device::Cpu;
        let clean = Tensor::new(&[[0.3f64, -1.2, 0.8, 2.0]], &dev).unwrap();
        for steps in 1..=MAX_STEPS {
            let mut asked = 0;
            let got = sample(
                steps,
                |i| Tensor::new(&[[0.5f64, 1.0 + i as f64, -0.7, 0.1]], &dev),
                |x, t| {
                    asked += 1;
                    // `x` is on the line at `t`: solve it for the noise.
                    let noise = ((x - (&clean * (1.0 - t))?)? / t)?;
                    noise - &clean
                },
            )
            .unwrap();
            let worst = (got - &clean).unwrap().abs().unwrap().max_all().unwrap();
            assert!(worst.to_scalar::<f64>().unwrap() < 1e-9, "{steps} steps");
            assert_eq!(asked, steps);
        }
    }
}
