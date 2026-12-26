// =============================================================================
// Security references in this file: CWE-20, CWE-754, CWE-400 (cited in the comments below).
//
// File: crates/nexus-runtime/src/image_diffusion_sana/weights.rs
// @security CWE-20 (names and shapes checked), CWE-754 (missing or left-over tensors are refused)
// Purpose: LTX-E31 step 1: hands the tensors of one weight file to the layers of the Sana models, each exactly once,
//          so no tensor is held twice while a model is built, and builds the layers both models share.
// Inputs:  tensors already read and checked by `image_diffusion_sdxl::read_safetensors_f32_where`.
// Outputs: `Conv` and `RmsNorm` layers.
// Trust boundary: names and shapes come from a file on disk (untrusted data).
// Security controls:
//   - CWE-20: every tensor is asked for by a fixed name with its exact shape.
//   - CWE-754: a missing tensor, a wrong shape and (`finish`) a tensor nobody asked for refuse the model.
//   - CWE-400: taking a tensor out of the map frees it as soon as its layer has dropped or copied it.
// Dependencies: candle-core (already in the workspace).
// =============================================================================

use std::collections::HashMap;

use candle_core::{bail, Result, Tensor};

use crate::sd_blocks::conv::{Conv, Layout};
use crate::sd_blocks::planes::RmsNorm;

/// Constant under the root of every RMS norm of the Sana models.
const RMS_EPS: f32 = 1e-5;

/// The tensors of one file that no layer has taken yet.
pub(super) struct Weights(HashMap<String, Tensor>);

impl Weights {
    pub(super) fn new(tensors: HashMap<String, Tensor>) -> Self {
        Self(tensors)
    }

    /// Takes `name` out of the map.
    ///
    /// # Errors
    /// A missing name or another shape than `shape`.
    pub(super) fn take(&mut self, name: &str, shape: &[usize]) -> Result<Tensor> {
        // SECURITY: exact name and shape, else the model is refused (CWE-20, CWE-754).
        match self.0.remove(name) {
            Some(t) if t.dims() == shape => Ok(t),
            Some(t) => bail!("weight {name} has shape {:?}, wanted {shape:?}", t.dims()),
            None => bail!("weight {name} is missing"),
        }
    }

    /// A fully connected layer or 1x1 convolution `inputs -> outputs` over the channels of a picture, or a 3x3
    /// convolution (`side` 3). `flat`: the file stores the layer as a matrix.
    ///
    /// # Errors
    /// As [`Self::take`].
    pub(super) fn conv(
        &mut self,
        name: &str,
        (inputs, outputs): (usize, usize),
        side: usize,
        bias: bool,
        flat: bool,
    ) -> Result<Conv> {
        let (key, full) = (format!("{name}.weight"), [outputs, inputs, side, side]);
        let weight = if flat {
            self.take(&key, &[outputs, inputs])?.reshape(&full)?
        } else {
            self.take(&key, &full)?
        };
        let bias = bias
            .then(|| self.take(&format!("{name}.bias"), &[outputs]))
            .transpose()?;
        Conv::new(&weight, bias.as_ref(), Layout::Shared)
    }

    /// A fully connected layer, applied to every pixel or token.
    ///
    /// # Errors
    /// As [`Self::take`].
    pub(super) fn linear(&mut self, name: &str, size: (usize, usize), bias: bool) -> Result<Conv> {
        self.conv(name, size, 1, bias, true)
    }

    /// Three matrices `width -> width` without bias as one layer `width -> 3 * width`: queries, keys, values.
    ///
    /// # Errors
    /// As [`Self::take`].
    pub(super) fn qkv(&mut self, block: &str, width: usize) -> Result<Conv> {
        let mut part = |n: &str| self.take(&format!("{block}.{n}.weight"), &[width, width]);
        let all = Tensor::cat(&[part("to_q")?, part("to_k")?, part("to_v")?], 0)?;
        Conv::new(
            &all.reshape((3 * width, width, 1, 1))?,
            None,
            Layout::Shared,
        )
    }

    /// An RMS norm over `channels`.
    ///
    /// # Errors
    /// As [`Self::take`].
    pub(super) fn rms(&mut self, name: &str, channels: usize, bias: bool) -> Result<RmsNorm> {
        let weight = self.take(&format!("{name}.weight"), &[channels])?;
        let bias = bias
            .then(|| self.take(&format!("{name}.bias"), &[channels]))
            .transpose()?;
        RmsNorm::new(&weight, bias.as_ref(), channels, RMS_EPS)
    }

    /// A tensor's values.
    ///
    /// # Errors
    /// As [`Self::take`].
    pub(super) fn values(&mut self, name: &str, shape: &[usize]) -> Result<Vec<f32>> {
        self.take(name, shape)?.flatten_all()?.to_vec1()
    }

    /// Refuses a file with tensors that no layer asked for: it belongs to another model than the config says.
    ///
    /// # Errors
    /// Any tensor left.
    pub(super) fn finish(self) -> Result<()> {
        if !self.0.is_empty() {
            bail!("{} weights belong to no layer of this model", self.0.len());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use candle_core::{DType, Device};

    /// A file with the given tensors, all zeros.
    fn file(tensors: &[(&str, &[usize])]) -> Weights {
        Weights::new(
            tensors
                .iter()
                .map(|(name, shape)| {
                    let zeros = Tensor::zeros(*shape, DType::F32, &Device::Cpu).unwrap();
                    ((*name).to_owned(), zeros)
                })
                .collect(),
        )
    }

    #[test]
    fn a_file_must_hold_exactly_the_tensors_of_the_model() {
        // SECURITY: a file of another model is refused, whatever way it differs (CWE-20, CWE-754).
        let right: &[(&str, &[usize])] = &[("a.weight", &[4, 2]), ("a.bias", &[4])];
        let mut weights = file(right);
        weights.linear("a", (2, 4), true).unwrap();
        weights.finish().unwrap();

        let why = |tensors: &[(&str, &[usize])]| {
            let mut weights = file(tensors);
            match weights.linear("a", (2, 4), true) {
                Ok(_) => weights.finish().unwrap_err().to_string(),
                Err(e) => e.to_string(),
            }
        };
        assert!(why(&right[..1]).contains("a.bias is missing"));
        assert!(why(&right[1..]).contains("a.weight is missing"));
        // The same number of values in another shape is another tensor.
        assert!(why(&[("a.weight", &[2, 4]), ("a.bias", &[4])]).contains("has shape"));
        assert!(why(&[right[0], right[1], ("b.weight", &[1])]).contains("belong to no layer"));
    }

    #[test]
    fn a_tensor_can_be_taken_only_once() {
        let mut weights = file(&[("scale", &[3])]);
        assert_eq!(weights.values("scale", &[3]).unwrap(), [0.0; 3]);
        assert!(weights.values("scale", &[3]).is_err());
    }
}
