// =============================================================================
// File: crates/nexus-zk-audit/src/lib.rs
// @security NIST SP 800-53 SC-13 / SC-28 / AC-21, NIST SSDF PW.5, CWE-20 / CWE-200 / CWE-327 / CWE-330 / CWE-400
// Purpose: fourth mode CAP-396, "zero-knowledge selective disclosure of audit findings". A code owner proves to an
//          outside party (a vendor, an auditor) that a pattern-based CWE check PASSED or FAILED on a file whose
//          SHA-256 digest is public, without sending the file or any line of it.
//
// How: one Groth16 circuit (R1CS over BLS12-381) per (rule, file length):
//   - private witness: the file bytes (as bits);
//   - public inputs:   the file's SHA-256 digest (packed bits) and one verdict bit (1 = a forbidden pattern occurs);
//   - constraints:     SHA-256(file) == digest   (bellman's SHA-256 gadget, FIPS 180-4 padding included)
//                      verdict == OR over every position i and pattern p of [file[i..i+len(p)] == p].
//   The verifier (the party who must trust the answer) runs the parameter setup and hands the proving parameters to
//   the prover, so the prover cannot hold the setup trapdoor. The package names the rule, the file length, the
//   digest, the verdict, the proof (192 bytes compressed) and the SHA-256 of the verifying key it was made for.
// Inputs: file bytes (private, never leave the prover), rule definitions (public), packages from a prover
//         (untrusted: parsed with fixed sizes and every field checked).
// Outputs: `Disclosure` packages (JSON) and verification results.
// Security:
//   - Vetted libraries only (zkcrypto bellman / groth16 / bls12_381), exact pins; no home-made cryptography.
//   - Zero knowledge: Groth16 proofs are randomized (fresh CSPRNG blinding per proof, CWE-330); only the length, the
//     digest and the verdict are disclosed. The length is disclosed on purpose (the circuit is sized by it).
//   - Soundness relies on the verifier's own setup; parameters received from the prover are never used to verify.
//   - Bounded work (CWE-400): files up to MAX_FILE_BYTES, patterns 1..=MAX_PATTERN_BYTES bytes, at most
//     MAX_PATTERNS per rule; untrusted package fields are length-checked before decoding (CWE-20).
//   - What it proves is the pattern check, not "the file is secure": a substring rule can miss a call written
//     another way (macros, spacing). The rule text is part of the package so the reader sees exactly what ran.
// Dependencies: bellman =0.15.0, groth16 =0.2.2, bls12_381 =0.9.2, ff/group =0.14.0, pairing =0.24.2, rand =0.10.4,
//               sha2, hex, serde, serde_json, thiserror (workspace).
// =============================================================================

use bellman::gadgets::boolean::{AllocatedBit, Boolean};
use bellman::gadgets::{multipack, sha256::sha256};
use bellman::{Circuit, ConstraintSystem, SynthesisError};
use bls12_381::{Bls12, Scalar};
use ff::Field;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Largest file a disclosure covers (bytes). SHA-256 costs ~27k constraints per 64-byte block, so 4 KiB is about
/// 1.8M constraints: minutes on a laptop CPU. Larger files are refused, never truncated.
pub const MAX_FILE_BYTES: usize = 4096;
/// Longest forbidden pattern.
pub const MAX_PATTERN_BYTES: usize = 32;
/// Most patterns in one rule.
pub const MAX_PATTERNS: usize = 16;
/// Compressed Groth16 proof size over BLS12-381 (G1 48 + G2 96 + G1 48 bytes).
pub const PROOF_BYTES: usize = 192;

/// Errors (no internals, CWE-209).
#[derive(Debug, thiserror::Error)]
pub enum ZkError {
    #[error("invalid rule: {0}")]
    Rule(&'static str),
    #[error("file too large or empty for a disclosure (1..={MAX_FILE_BYTES} bytes)")]
    FileSize,
    #[error("the package does not match this rule, length or verifying key")]
    Mismatch,
    #[error("malformed package field: {0}")]
    Malformed(&'static str),
    #[error("proof system error")]
    Synthesis,
    #[error("i/o error writing proof data")]
    Io,
}

/// A pattern-based CWE check: the file passes when none of the byte patterns occurs anywhere in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CweRule {
    /// e.g. "CWE-120".
    pub cwe: String,
    /// Plain-words description shown to the reader.
    pub title: String,
    /// Forbidden byte strings (exact, case-sensitive substrings).
    pub patterns: Vec<String>,
}

impl CweRule {
    /// CWE-120 (buffer copy without checking size): unbounded C string copies.
    pub fn cwe_120() -> Self {
        Self {
            cwe: "CWE-120".into(),
            title: "No unbounded C string copy (strcpy / strcat / sprintf)".into(),
            patterns: vec!["strcpy(".into(), "strcat(".into(), "sprintf(".into()],
        }
    }

    /// Checks the rule's shape (CWE-20, CWE-400).
    pub fn validate(&self) -> Result<(), ZkError> {
        let cwe_ok = self.cwe.len() <= 12
            && self.cwe.starts_with("CWE-")
            && self.cwe.len() > 4
            && self.cwe[4..].bytes().all(|b| b.is_ascii_digit());
        if !cwe_ok {
            return Err(ZkError::Rule("cwe must look like CWE-<digits>"));
        }
        if self.title.len() > 200 {
            return Err(ZkError::Rule("title too long"));
        }
        if self.patterns.is_empty() || self.patterns.len() > MAX_PATTERNS {
            return Err(ZkError::Rule("1..=16 patterns"));
        }
        if self
            .patterns
            .iter()
            .any(|p| p.is_empty() || p.len() > MAX_PATTERN_BYTES)
        {
            return Err(ZkError::Rule("each pattern 1..=32 bytes"));
        }
        Ok(())
    }

    /// SHA-256 of the canonical rule JSON: binds a package and a setup to the exact rule text.
    pub fn digest(&self) -> String {
        hex::encode(Sha256::digest(serde_json::to_vec(self).unwrap_or_default()))
    }

    /// Plain (non-zero-knowledge) evaluation: true when a forbidden pattern occurs (the check FAILED).
    pub fn violated_by(&self, file: &[u8]) -> bool {
        self.patterns
            .iter()
            .any(|p| file.windows(p.len()).any(|w| w == p.as_bytes()))
    }
}

/// The circuit. `file` is `None` while generating parameters (shape only), `Some` while proving.
/// `claim` is the verdict the prover asserts; it is a public input, and the constraints force it to equal the
/// real OR of all matches, so a false claim yields a proof that does not verify.
#[derive(Clone)]
pub struct DisclosureCircuit {
    pub rule: CweRule,
    pub len: usize,
    pub file: Option<Vec<u8>>,
    pub claim: Option<bool>,
}

impl Circuit<Scalar> for DisclosureCircuit {
    fn synthesize<CS: ConstraintSystem<Scalar>>(self, cs: &mut CS) -> Result<(), SynthesisError> {
        // Private bits of the file, most significant bit of each byte first (the SHA-256 gadget's order).
        let mut bits = Vec::with_capacity(self.len * 8);
        for i in 0..self.len {
            for j in (0..8).rev() {
                let v = self.file.as_ref().map(|f| (f[i] >> j) & 1 == 1);
                bits.push(Boolean::from(AllocatedBit::alloc(
                    cs.namespace(|| format!("bit {i} {j}")),
                    v,
                )?));
            }
        }
        // Public: SHA-256 of the file.
        let digest = sha256(cs.namespace(|| "sha256"), &bits)?;
        multipack::pack_into_inputs(cs.namespace(|| "digest"), &digest)?;
        // any = OR over positions and patterns of (all bits equal). Pattern bits are constants, so each equality
        // is the bit itself or its negation, and AND-ing them costs one constraint per bit.
        let mut any = Boolean::constant(false);
        for (k, pat) in self.rule.patterns.iter().enumerate() {
            let pb = pat.as_bytes();
            if pb.len() > self.len {
                continue;
            }
            for i in 0..=(self.len - pb.len()) {
                let mut m = Boolean::constant(true);
                for (t, &byte) in pb.iter().enumerate() {
                    for j in 0..8 {
                        let want = (byte >> (7 - j)) & 1 == 1;
                        let b = &bits[(i + t) * 8 + j];
                        let eq = if want { b.clone() } else { b.not() };
                        m = Boolean::and(cs.namespace(|| format!("m {k} {i} {t} {j}")), &m, &eq)?;
                    }
                }
                // any = any OR m = NOT(NOT any AND NOT m)
                any = Boolean::and(cs.namespace(|| format!("or {k} {i}")), &any.not(), &m.not())?
                    .not();
            }
        }
        // Public verdict bit, forced equal to `any`.
        let claim = cs.alloc_input(
            || "verdict",
            || {
                self.claim
                    .map(|c| if c { Scalar::ONE } else { Scalar::ZERO })
                    .ok_or(SynthesisError::AssignmentMissing)
            },
        )?;
        cs.enforce(
            || "verdict is the real result",
            |lc| lc + claim,
            |lc| lc + CS::one(),
            |_| any.lc(CS::one(), Scalar::ONE),
        );
        Ok(())
    }
}

/// Parameters the VERIFIER generates for one (rule, length) and gives to the prover.
pub struct Setup {
    pub rule: CweRule,
    pub len: usize,
    pub params: groth16::Parameters<Bls12>,
}

impl Setup {
    /// SHA-256 of the serialized verifying key: names the setup a package was made for.
    pub fn vk_digest(&self) -> Result<String, ZkError> {
        let mut v = Vec::new();
        self.params.vk.write(&mut v).map_err(|_| ZkError::Io)?;
        Ok(hex::encode(Sha256::digest(&v)))
    }
}

/// Verifier side: generates fresh Groth16 parameters for `rule` and files of exactly `len` bytes.
/// Security: the toxic waste lives only inside this call (bellman draws it from `rng` and drops it), so the party
/// running it is the one who must trust the proofs (CWE-330: CSPRNG).
pub fn setup(rule: &CweRule, len: usize) -> Result<Setup, ZkError> {
    rule.validate()?;
    if len == 0 || len > MAX_FILE_BYTES {
        return Err(ZkError::FileSize);
    }
    let c = DisclosureCircuit {
        rule: rule.clone(),
        len,
        file: None,
        claim: None,
    };
    let mut rng = rand::rng();
    let params = groth16::generate_random_parameters::<Bls12, _, _>(c, &mut rng)
        .map_err(|_| ZkError::Synthesis)?;
    Ok(Setup {
        rule: rule.clone(),
        len,
        params,
    })
}

/// The redacted audit proof package: everything an outside party receives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disclosure {
    pub format: String,
    pub rule: CweRule,
    pub rule_sha256: String,
    pub file_len: usize,
    pub file_sha256: String,
    /// "pass" (no pattern occurs) or "fail" (some pattern occurs; where is not disclosed).
    pub verdict: String,
    pub proof_hex: String,
    pub vk_sha256: String,
}

/// Format tag of the package.
pub const FORMAT: &str = "nexus-zk-audit/1";

/// Prover side: proves the true verdict of `setup.rule` on `file`.
pub fn prove(setup: &Setup, file: &[u8]) -> Result<Disclosure, ZkError> {
    let verdict_fail = setup.rule.violated_by(file);
    prove_claim(setup, file, verdict_fail)
}

/// Proves an asserted verdict (`fail = true` means "a forbidden pattern occurs"). A false assertion still produces
/// a proof object, but it does not verify (the circuit forces the verdict); exposed so tests can show exactly that.
pub fn prove_claim(setup: &Setup, file: &[u8], fail: bool) -> Result<Disclosure, ZkError> {
    if file.len() != setup.len {
        return Err(ZkError::FileSize);
    }
    let c = DisclosureCircuit {
        rule: setup.rule.clone(),
        len: setup.len,
        file: Some(file.to_vec()),
        claim: Some(fail),
    };
    let mut rng = rand::rng();
    let proof =
        groth16::create_random_proof(c, &setup.params, &mut rng).map_err(|_| ZkError::Synthesis)?;
    let mut pb = Vec::with_capacity(PROOF_BYTES);
    proof.write(&mut pb).map_err(|_| ZkError::Io)?;
    Ok(Disclosure {
        format: FORMAT.into(),
        rule: setup.rule.clone(),
        rule_sha256: setup.rule.digest(),
        file_len: file.len(),
        file_sha256: hex::encode(Sha256::digest(file)),
        verdict: if fail { "fail" } else { "pass" }.into(),
        proof_hex: hex::encode(pb),
        vk_sha256: setup.vk_digest()?,
    })
}

/// Public inputs in circuit order: packed digest bits, then the verdict bit.
fn public_inputs(digest: &[u8; 32], fail: bool) -> Vec<Scalar> {
    let bits = multipack::bytes_to_bits(digest);
    let mut v: Vec<Scalar> = multipack::compute_multipacking(&bits);
    v.push(if fail { Scalar::ONE } else { Scalar::ZERO });
    v
}

/// Verifier side: checks a package against the verifier's OWN setup. Returns the proven verdict
/// (`true` = the check failed) when the proof verifies; an error otherwise.
/// Security: every untrusted field is checked for shape first (CWE-20); the rule, length and verifying key must be
/// the ones this verifier set up, so a package made with prover-chosen parameters is refused.
pub fn verify(setup: &Setup, d: &Disclosure) -> Result<bool, ZkError> {
    if d.format != FORMAT {
        return Err(ZkError::Malformed("format"));
    }
    if d.rule != setup.rule
        || d.rule_sha256 != setup.rule.digest()
        || d.file_len != setup.len
        || d.vk_sha256 != setup.vk_digest()?
    {
        return Err(ZkError::Mismatch);
    }
    let fail = match d.verdict.as_str() {
        "pass" => false,
        "fail" => true,
        _ => return Err(ZkError::Malformed("verdict")),
    };
    if d.file_sha256.len() != 64 {
        return Err(ZkError::Malformed("file_sha256"));
    }
    let digest: [u8; 32] = hex::decode(&d.file_sha256)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(ZkError::Malformed("file_sha256"))?;
    if d.proof_hex.len() != PROOF_BYTES * 2 {
        return Err(ZkError::Malformed("proof length"));
    }
    let pb = hex::decode(&d.proof_hex).map_err(|_| ZkError::Malformed("proof hex"))?;
    // SECURITY: `Proof::read` checks every point is on the curve and in the prime-order subgroup.
    let proof =
        groth16::Proof::<Bls12>::read(&pb[..]).map_err(|_| ZkError::Malformed("proof points"))?;
    let pvk = groth16::prepare_verifying_key(&setup.params.vk);
    groth16::verify_proof(&pvk, &proof, &public_inputs(&digest, fail))
        .map_err(|_| ZkError::Mismatch)?;
    Ok(fail)
}

/// Constraint count of the circuit for a rule and length (for sizing and the docs). Synthesizes the shape only
/// (no witness values) into a counter that stores nothing.
pub fn constraint_count(rule: &CweRule, len: usize) -> Result<usize, ZkError> {
    rule.validate()?;
    if len == 0 || len > MAX_FILE_BYTES {
        return Err(ZkError::FileSize);
    }
    let mut cs = Counter::default();
    DisclosureCircuit {
        rule: rule.clone(),
        len,
        file: None,
        claim: None,
    }
    .synthesize(&mut cs)
    .map_err(|_| ZkError::Synthesis)?;
    Ok(cs.constraints)
}

/// Constraint system that only counts (values are never computed).
#[derive(Default)]
struct Counter {
    constraints: usize,
    vars: usize,
}

impl ConstraintSystem<Scalar> for Counter {
    type Root = Self;
    fn alloc<F, A, AR>(&mut self, _: A, _: F) -> Result<bellman::Variable, SynthesisError>
    where
        F: FnOnce() -> Result<Scalar, SynthesisError>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        self.vars += 1;
        Ok(bellman::Variable::new_unchecked(bellman::Index::Aux(
            self.vars,
        )))
    }
    fn alloc_input<F, A, AR>(&mut self, _: A, _: F) -> Result<bellman::Variable, SynthesisError>
    where
        F: FnOnce() -> Result<Scalar, SynthesisError>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        self.vars += 1;
        Ok(bellman::Variable::new_unchecked(bellman::Index::Input(
            self.vars,
        )))
    }
    fn enforce<A, AR, LA, LB, LC>(&mut self, _: A, _: LA, _: LB, _: LC)
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
        LA: FnOnce(bellman::LinearCombination<Scalar>) -> bellman::LinearCombination<Scalar>,
        LB: FnOnce(bellman::LinearCombination<Scalar>) -> bellman::LinearCombination<Scalar>,
        LC: FnOnce(bellman::LinearCombination<Scalar>) -> bellman::LinearCombination<Scalar>,
    {
        self.constraints += 1;
    }
    fn push_namespace<NR, N>(&mut self, _: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
    }
    fn pop_namespace(&mut self) {}
    fn get_root(&mut self) -> &mut Self::Root {
        self
    }
}
