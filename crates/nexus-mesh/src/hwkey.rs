// =============================================================================
// File: crates/nexus-mesh/src/hwkey.rs
// Purpose: Hardware-sealed mesh master key (encyclopedia CAP-236): with
//          `[node] key_protection = "tpm"` the 32-byte namespace master key is never written in
//          the clear. It is wrapped to a non-exportable ECDH key that lives in the machine's
//          TPM 2.0 (Windows "Microsoft Platform Crypto Provider"), and only the wrapped blob
//          `master.key.tpm` is stored. Copying the folder or a disk image to another machine gives
//          a blob no other TPM can open.
//
// Scheme (changed 2026-12-12 after PC check FM-PC-13): the owner's firmware TPM refuses RSA-3072
//          (the previous RSA-OAEP design failed closed with `tpm_rsa3072_unsupported`) and RSA-2048
//          breaks this project's RSA >= 3072 rule, so the key is wrapped with ECIES-style ECDH:
//            1. TPM key: persisted ECDH P-384 (fallback P-256 when the TPM refuses P-384).
//            2. seal: a fresh software ephemeral ECDH key (ring, OS CSPRNG) agrees with the TPM
//               public key -> shared secret Z;
//               IKM = Z ("raw" KDF) or SHA-384 single-step KDF of Z (NIST SP 800-56C rev2
//               one-step / SP 800-56A concat, "concat" KDF), whichever the TPM can reproduce;
//               KEK = HKDF-SHA-384(salt = 32 random bytes, IKM, info = label || header);
//               ciphertext = AES-256-GCM(KEK, 96-bit random nonce, AAD = header, master key).
//            3. unseal: the TPM agrees its private key with the stored ephemeral public key
//               (NCryptSecretAgreement + NCryptDeriveKey) and the same derivation follows.
//          `seal` opens its own blob again before returning it, so a blob the TPM cannot
//          reproduce is never written (it tries "raw" first, then "concat").
// Build:   opt-in cargo feature `tpm` (Windows only). Without it, or on other systems, asking
//          for `tpm` protection fails closed with `hardware_key_unavailable` instead of quietly
//          falling back to a key file. The blob format and the derivation are platform-neutral
//          (module `wrap`) and are unit-tested in the cloud against a software stand-in.
// Inputs:  the master key (memory only); the wrapped blob from disk (untrusted size/format).
// Outputs: the wrapped blob; the unwrapped key (memory only).
// Security controls: NIST SC-12 / SC-28 (key at rest bound to hardware), SP 800-57 (key wrapping),
//          SP 800-56A rev3 (ECC CDH), SP 800-56C rev2 + RFC 5869 (HKDF-SHA-384), SP 800-38D
//          (AES-256-GCM, random 96-bit nonce, one message per key); vetted libraries only (ring,
//          Windows CNG); P-384/P-256 approved curves; fail closed (CWE-636); header bound as AAD
//          and in the HKDF info (CWE-345); blob size and fields checked before use (CWE-20).
// Status:  written in the cloud, the Windows TPM path compiled and verified only on the owner's
//          Windows PC (PC check FM-PC-13); the CAP id stays open until that run passes.
// Dependencies: ring (workspace) for ECDH/HKDF/AES-GCM/CSPRNG, sha2 (workspace) for the concat
//          KDF, windows-sys =0.61.2 (already in Cargo.lock) only with feature `tpm`.
// =============================================================================

use crate::{MeshError, Result};

/// A hardware key sealer.
pub trait Sealer {
    /// Short name (`tpm`).
    fn kind(&self) -> &'static str;
    /// Encrypts the 32-byte key to the hardware key.
    fn seal(&self, key: &[u8; 32]) -> Result<Vec<u8>>;
    /// Decrypts a blob made by [`Sealer::seal`] on this machine.
    fn unseal(&self, blob: &[u8]) -> Result<[u8; 32]>;
}

/// Opens the TPM sealer (key names `NEXUS-Mesh-<label>-ecdh384` / `-ecdh256`).
/// Errors: `bad_label`, `hardware_key_unavailable`, `tpm_ecdh_unsupported`.
pub fn open_tpm(label: &str) -> Result<Box<dyn Sealer>> {
    imp::open(label)
}

/// Loads (or on first use creates and seals) the master key at `blob_path` with `sealer`.
pub fn load_master(blob_path: &std::path::Path, sealer: &dyn Sealer) -> Result<[u8; 32]> {
    match std::fs::read(blob_path) {
        Ok(b) => {
            if b.len() > 4096 {
                return Err(MeshError("bad_sealed_key"));
            }
            sealer.unseal(&b)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut k = [0u8; 32];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut k)
                .map_err(|_| MeshError("rng"))?;
            let blob = sealer.seal(&k)?;
            crate::write_atomic(blob_path, &blob)?;
            crate::restrict_file(blob_path);
            Ok(k)
        }
        Err(_) => Err(MeshError("master_key_unreadable")),
    }
}

/// Platform-neutral ECDH key wrapping (blob format + derivation). The private half of the
/// agreement on the unwrap side is supplied by the caller (the TPM on Windows, a software
/// stand-in in tests).
pub mod wrap {
    use crate::{MeshError, Result};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
    use ring::hkdf;
    use ring::rand::{SecureRandom, SystemRandom};
    use sha2::{Digest, Sha384};

    /// Blob magic (version 2 of the sealed-key format; version 1 was RSA-OAEP and never shipped).
    pub const MAGIC: &[u8; 5] = b"NXTW2";
    /// HKDF info label (domain separation).
    const LABEL: &[u8] = b"NEXUS-MESH-TPM-WRAP-V2";
    /// Concat-KDF AlgorithmID (fixed public string, also passed to Windows CNG).
    pub const CONCAT_ALG_ID: &[u8] = b"NEXUS-MESH-KEK";

    /// TPM curve.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Curve {
        /// NIST P-384 (preferred).
        P384 = 1,
        /// NIST P-256 (fallback).
        P256 = 2,
    }

    impl Curve {
        /// Uncompressed SEC1 point length (0x04 || X || Y).
        pub fn point_len(self) -> usize {
            match self {
                Curve::P384 => 97,
                Curve::P256 => 65,
            }
        }
        /// Field size in bytes.
        pub fn coord_len(self) -> usize {
            (self.point_len() - 1) / 2
        }
        fn ring(self) -> &'static agreement::Algorithm {
            match self {
                Curve::P384 => &agreement::ECDH_P384,
                Curve::P256 => &agreement::ECDH_P256,
            }
        }
        fn from_u8(b: u8) -> Result<Self> {
            match b {
                1 => Ok(Curve::P384),
                2 => Ok(Curve::P256),
                _ => Err(MeshError("bad_sealed_key")),
            }
        }
    }

    /// How the IKM is formed from the ECDH shared secret Z (whichever the TPM can reproduce).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Kdf {
        /// IKM = Z (big-endian X coordinate). CNG "TRUNCATE" returns Z little-endian.
        Raw = 1,
        /// IKM = SHA-384(0x00000001 || Z || CONCAT_ALG_ID || eph_pub || tpm_pub)
        /// (SP 800-56A concat KDF, one block, as CNG "SP800_56A_CONCAT" computes it).
        Concat = 2,
    }

    impl Kdf {
        fn from_u8(b: u8) -> Result<Self> {
            match b {
                1 => Ok(Kdf::Raw),
                2 => Ok(Kdf::Concat),
                _ => Err(MeshError("bad_sealed_key")),
            }
        }
    }

    /// SP 800-56A concat KDF, one SHA-384 block (48 bytes).
    pub fn concat_kdf(z: &[u8], eph_pub: &[u8], tpm_pub: &[u8]) -> Vec<u8> {
        let mut h = Sha384::new();
        h.update(1u32.to_be_bytes());
        h.update(z);
        h.update(CONCAT_ALG_ID);
        h.update(eph_pub);
        h.update(tpm_pub);
        h.finalize().to_vec()
    }

    /// Parsed blob.
    pub struct Parsed<'a> {
        /// Curve of the TPM key.
        pub curve: Curve,
        /// KDF used.
        pub kdf: Kdf,
        /// Ephemeral public point (uncompressed SEC1).
        pub eph_pub: &'a [u8],
        salt: &'a [u8],
        nonce: &'a [u8],
        ct: &'a [u8],
        header: &'a [u8],
    }

    /// Parses and size-checks a blob (CWE-20). Errors: `bad_sealed_key`.
    pub fn parse(blob: &[u8]) -> Result<Parsed<'_>> {
        if blob.len() < 7 || &blob[..5] != MAGIC {
            return Err(MeshError("bad_sealed_key"));
        }
        let curve = Curve::from_u8(blob[5])?;
        let kdf = Kdf::from_u8(blob[6])?;
        let pl = curve.point_len();
        let need = 7 + pl + 32 + 12 + 32 + 16;
        if blob.len() != need || blob[7] != 0x04 {
            return Err(MeshError("bad_sealed_key"));
        }
        let header = &blob[..7 + pl + 32 + 12];
        Ok(Parsed {
            curve,
            kdf,
            eph_pub: &blob[7..7 + pl],
            salt: &blob[7 + pl..7 + pl + 32],
            nonce: &blob[7 + pl + 32..7 + pl + 44],
            ct: &blob[7 + pl + 44..],
            header,
        })
    }

    fn kek(
        curve: Curve,
        kdf: Kdf,
        ikm: &[u8],
        salt: &[u8],
        header: &[u8],
        tpm_pub: &[u8],
    ) -> Result<LessSafeKey> {
        let mut info = LABEL.to_vec();
        info.extend_from_slice(header);
        info.extend_from_slice(tpm_pub);
        let _ = (curve, kdf); // both are inside `header`, so they are bound by the info string.
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA384, salt).extract(ikm);
        let parts = [info.as_slice()];
        let okm = prk
            .expand(&parts, &AES_256_GCM)
            .map_err(|_| MeshError("kdf"))?;
        let mut k = [0u8; 32];
        okm.fill(&mut k).map_err(|_| MeshError("kdf"))?;
        let key =
            LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &k).map_err(|_| MeshError("kdf"))?);
        k.iter_mut().for_each(|b| *b = 0);
        Ok(key)
    }

    /// Wraps `key` to the TPM public point `tpm_pub` (uncompressed SEC1) with `kdf`.
    /// Errors: `bad_tpm_public_key`, `rng`, `kdf`, `seal`.
    pub fn seal_to(curve: Curve, kdf: Kdf, tpm_pub: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
        if tpm_pub.len() != curve.point_len() || tpm_pub[0] != 0x04 {
            return Err(MeshError("bad_tpm_public_key"));
        }
        let rng = SystemRandom::new();
        // SECURITY: fresh ephemeral key per seal from the OS CSPRNG (CWE-330); never reused.
        let eph =
            EphemeralPrivateKey::generate(curve.ring(), &rng).map_err(|_| MeshError("rng"))?;
        let eph_pub = eph
            .compute_public_key()
            .map_err(|_| MeshError("rng"))?
            .as_ref()
            .to_vec();
        let mut salt = [0u8; 32];
        let mut nonce = [0u8; 12];
        rng.fill(&mut salt).map_err(|_| MeshError("rng"))?;
        rng.fill(&mut nonce).map_err(|_| MeshError("rng"))?;
        // SECURITY: ring checks the peer point is on the curve (invalid-curve attacks, CWE-347).
        let ikm =
            agreement::agree_ephemeral(eph, &UnparsedPublicKey::new(curve.ring(), tpm_pub), |z| {
                match kdf {
                    Kdf::Raw => z.to_vec(),
                    Kdf::Concat => concat_kdf(z, &eph_pub, tpm_pub),
                }
            })
            .map_err(|_| MeshError("bad_tpm_public_key"))?;
        let mut blob = MAGIC.to_vec();
        blob.push(curve as u8);
        blob.push(kdf as u8);
        blob.extend_from_slice(&eph_pub);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce);
        let k = kek(curve, kdf, &ikm, &salt, &blob, tpm_pub)?;
        let mut ct = key.to_vec();
        k.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(blob.clone()),
            &mut ct,
        )
        .map_err(|_| MeshError("seal"))?;
        blob.extend_from_slice(&ct);
        Ok(blob)
    }

    /// Unwraps a blob. `agree(curve, kdf, eph_pub)` must return the IKM exactly as [`seal_to`]
    /// formed it (Z big-endian for `Raw`, the concat KDF output for `Concat`), computed with the
    /// private key that matches `tpm_pub`. Errors: `bad_sealed_key`, `tpm_unseal`, the agree errors.
    pub fn open_with(
        blob: &[u8],
        curve_expected: Curve,
        tpm_pub: &[u8],
        agree: &dyn Fn(Curve, Kdf, &[u8]) -> Result<Vec<u8>>,
    ) -> Result<[u8; 32]> {
        let p = parse(blob)?;
        if p.curve != curve_expected {
            return Err(MeshError("bad_sealed_key"));
        }
        let ikm = agree(p.curve, p.kdf, p.eph_pub)?;
        let k = kek(p.curve, p.kdf, &ikm, p.salt, p.header, tpm_pub)?;
        let mut buf = p.ct.to_vec();
        let nonce: [u8; 12] = p
            .nonce
            .try_into()
            .map_err(|_| MeshError("bad_sealed_key"))?;
        // SECURITY: GCM tag check binds header (curve, KDF, ephemeral key, salt, nonce) and key.
        let pt = k
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(p.header.to_vec()),
                &mut buf,
            )
            .map_err(|_| MeshError("tpm_unseal"))?;
        if pt.len() != 32 {
            return Err(MeshError("tpm_unseal"));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(pt);
        buf.iter_mut().for_each(|b| *b = 0);
        Ok(out)
    }

    /// Converts CNG "TRUNCATE" (raw secret) output, which is little-endian, to big-endian Z.
    pub fn z_from_cng_raw(le: &[u8]) -> Vec<u8> {
        le.iter().rev().copied().collect()
    }

    /// Converts a CNG BCRYPT_ECCPUBLIC_BLOB (magic, cbKey, X, Y) to an uncompressed SEC1 point.
    /// Errors: `bad_tpm_public_key`.
    pub fn sec1_from_cng(blob: &[u8], curve: Curve) -> Result<Vec<u8>> {
        let c = curve.coord_len();
        if blob.len() != 8 + 2 * c
            || u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize != c
        {
            return Err(MeshError("bad_tpm_public_key"));
        }
        let mut v = vec![0x04];
        v.extend_from_slice(&blob[8..]);
        Ok(v)
    }

    /// Converts an uncompressed SEC1 point to a CNG BCRYPT_ECCPUBLIC_BLOB with `magic`.
    pub fn cng_from_sec1(point: &[u8], curve: Curve, magic: u32) -> Result<Vec<u8>> {
        if point.len() != curve.point_len() || point[0] != 0x04 {
            return Err(MeshError("bad_sealed_key"));
        }
        let mut v = magic.to_le_bytes().to_vec();
        v.extend_from_slice(&(curve.coord_len() as u32).to_le_bytes());
        v.extend_from_slice(&point[1..]);
        Ok(v)
    }
}

#[cfg(not(all(windows, feature = "tpm")))]
mod imp {
    use super::Sealer;
    use crate::{MeshError, Result};
    pub fn open(_label: &str) -> Result<Box<dyn Sealer>> {
        // SECURITY: fail closed: never substitute a software key when hardware was asked for.
        Err(MeshError("hardware_key_unavailable"))
    }
}

#[cfg(all(windows, feature = "tpm"))]
mod imp {
    use super::wrap::{self, Curve, Kdf};
    use super::Sealer;
    use crate::{MeshError, Result};
    use windows_sys::Win32::Security::Cryptography::{
        BCryptBuffer, BCryptBufferDesc, NCryptCreatePersistedKey, NCryptDeriveKey, NCryptExportKey,
        NCryptFinalizeKey, NCryptFreeObject, NCryptImportKey, NCryptOpenKey,
        NCryptOpenStorageProvider, NCryptSecretAgreement, BCRYPTBUFFER_VERSION,
        BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDH_P256_ALGORITHM, BCRYPT_ECDH_P384_ALGORITHM,
        BCRYPT_ECDH_PUBLIC_P256_MAGIC, BCRYPT_ECDH_PUBLIC_P384_MAGIC, BCRYPT_KDF_RAW_SECRET,
        BCRYPT_KDF_SP80056A_CONCAT, BCRYPT_SHA384_ALGORITHM, KDF_ALGORITHMID, KDF_HASH_ALGORITHM,
        KDF_PARTYUINFO, KDF_PARTYVINFO, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_KEY_HANDLE,
        NCRYPT_PROV_HANDLE, NCRYPT_SECRET_HANDLE,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub struct Tpm {
        key: NCRYPT_KEY_HANDLE,
        prov: NCRYPT_PROV_HANDLE,
        curve: Curve,
        /// The TPM key's public point (uncompressed SEC1).
        public: Vec<u8>,
    }

    impl Drop for Tpm {
        fn drop(&mut self) {
            // SAFETY: handles came from NCrypt and are freed once.
            unsafe {
                NCryptFreeObject(self.key);
                NCryptFreeObject(self.prov);
            }
        }
    }

    /// Opens or creates the persisted (non-exportable by default) ECDH key for `curve`.
    unsafe fn open_or_create(
        prov: NCRYPT_PROV_HANDLE,
        label: &str,
        curve: Curve,
    ) -> Option<NCRYPT_KEY_HANDLE> {
        let (alg, suffix) = match curve {
            Curve::P384 => (BCRYPT_ECDH_P384_ALGORITHM, "ecdh384"),
            Curve::P256 => (BCRYPT_ECDH_P256_ALGORITHM, "ecdh256"),
        };
        let name = wide(&format!("NEXUS-Mesh-{label}-{suffix}"));
        let mut key: NCRYPT_KEY_HANDLE = 0;
        if NCryptOpenKey(prov, &mut key, name.as_ptr(), 0, 0) == 0 {
            return Some(key);
        }
        // SECURITY: no export policy is set, so the private key stays non-exportable (TPM default).
        if NCryptCreatePersistedKey(prov, &mut key, alg, name.as_ptr(), 0, 0) != 0 {
            return None;
        }
        if NCryptFinalizeKey(key, 0) != 0 {
            NCryptFreeObject(key);
            return None;
        }
        Some(key)
    }

    unsafe fn export_public(key: NCRYPT_KEY_HANDLE, curve: Curve) -> Result<Vec<u8>> {
        let mut out = vec![0u8; 256];
        let mut n: u32 = 0;
        if NCryptExportKey(
            key,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            std::ptr::null(),
            out.as_mut_ptr(),
            out.len() as u32,
            &mut n,
            0,
        ) != 0
        {
            return Err(MeshError("tpm_export_public"));
        }
        out.truncate(n as usize);
        wrap::sec1_from_cng(&out, curve)
    }

    pub fn open(label: &str) -> Result<Box<dyn Sealer>> {
        if label.is_empty()
            || label.len() > 64
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(MeshError("bad_label"));
        }
        let mut prov: NCRYPT_PROV_HANDLE = 0;
        // SAFETY: out-pointers are valid locals; strings are NUL-terminated UTF-16.
        unsafe {
            if NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) != 0 {
                return Err(MeshError("hardware_key_unavailable"));
            }
            for curve in [Curve::P384, Curve::P256] {
                if let Some(key) = open_or_create(prov, label, curve) {
                    match export_public(key, curve) {
                        Ok(public) => {
                            return Ok(Box::new(Tpm {
                                key,
                                prov,
                                curve,
                                public,
                            }))
                        }
                        Err(_) => {
                            NCryptFreeObject(key);
                        }
                    }
                }
            }
            NCryptFreeObject(prov);
        }
        Err(MeshError("tpm_ecdh_unsupported"))
    }

    impl Tpm {
        /// ECDH on the TPM with the blob's ephemeral public key, then the KDF the blob names.
        fn agree(&self, kdf: Kdf, eph_pub: &[u8]) -> Result<Vec<u8>> {
            let magic = match self.curve {
                Curve::P384 => BCRYPT_ECDH_PUBLIC_P384_MAGIC,
                Curve::P256 => BCRYPT_ECDH_PUBLIC_P256_MAGIC,
            };
            let cng = wrap::cng_from_sec1(eph_pub, self.curve, magic)?;
            // SAFETY: every buffer outlives the calls; handles are freed on every path.
            unsafe {
                let mut peer: NCRYPT_KEY_HANDLE = 0;
                if NCryptImportKey(
                    self.prov,
                    0,
                    BCRYPT_ECCPUBLIC_BLOB,
                    std::ptr::null(),
                    &mut peer,
                    cng.as_ptr(),
                    cng.len() as u32,
                    0,
                ) != 0
                {
                    return Err(MeshError("tpm_import_public"));
                }
                let mut secret: NCRYPT_SECRET_HANDLE = 0;
                let st = NCryptSecretAgreement(self.key, peer, &mut secret, 0);
                NCryptFreeObject(peer);
                if st != 0 {
                    return Err(MeshError("tpm_agreement"));
                }
                let mut out = vec![0u8; 64];
                let mut n: u32 = 0;
                let st = match kdf {
                    Kdf::Raw => NCryptDeriveKey(
                        secret,
                        BCRYPT_KDF_RAW_SECRET,
                        std::ptr::null(),
                        out.as_mut_ptr(),
                        out.len() as u32,
                        &mut n,
                        0,
                    ),
                    Kdf::Concat => {
                        let mut alg = wrap::CONCAT_ALG_ID.to_vec();
                        let mut u = eph_pub.to_vec();
                        let mut v = self.public.clone();
                        let hash: Vec<u16> =
                            std::slice::from_raw_parts(BCRYPT_SHA384_ALGORITHM, 7).to_vec();
                        let mut bufs = [
                            BCryptBuffer {
                                cbBuffer: (hash.len() * 2) as u32,
                                BufferType: KDF_HASH_ALGORITHM,
                                pvBuffer: hash.as_ptr() as *mut _,
                            },
                            BCryptBuffer {
                                cbBuffer: alg.len() as u32,
                                BufferType: KDF_ALGORITHMID,
                                pvBuffer: alg.as_mut_ptr() as *mut _,
                            },
                            BCryptBuffer {
                                cbBuffer: u.len() as u32,
                                BufferType: KDF_PARTYUINFO,
                                pvBuffer: u.as_mut_ptr() as *mut _,
                            },
                            BCryptBuffer {
                                cbBuffer: v.len() as u32,
                                BufferType: KDF_PARTYVINFO,
                                pvBuffer: v.as_mut_ptr() as *mut _,
                            },
                        ];
                        let desc = BCryptBufferDesc {
                            ulVersion: BCRYPTBUFFER_VERSION,
                            cBuffers: bufs.len() as u32,
                            pBuffers: bufs.as_mut_ptr(),
                        };
                        NCryptDeriveKey(
                            secret,
                            BCRYPT_KDF_SP80056A_CONCAT,
                            &desc,
                            out.as_mut_ptr(),
                            48,
                            &mut n,
                            0,
                        )
                    }
                };
                NCryptFreeObject(secret);
                if st != 0 || n == 0 {
                    return Err(MeshError("tpm_kdf_unsupported"));
                }
                out.truncate(n as usize);
                Ok(match kdf {
                    // CNG returns the raw secret little-endian; the wrap uses big-endian Z.
                    Kdf::Raw => wrap::z_from_cng_raw(&out),
                    Kdf::Concat => out,
                })
            }
        }
    }

    impl Sealer for Tpm {
        fn kind(&self) -> &'static str {
            "tpm"
        }

        fn seal(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
            // Try the raw secret first, then the concat KDF; keep the first blob this TPM can
            // open again (never write a blob that cannot be unsealed).
            for kdf in [Kdf::Raw, Kdf::Concat] {
                let blob = wrap::seal_to(self.curve, kdf, &self.public, key)?;
                if matches!(self.unseal(&blob), Ok(k) if &k == key) {
                    return Ok(blob);
                }
            }
            Err(MeshError("tpm_kdf_unsupported"))
        }

        fn unseal(&self, blob: &[u8]) -> Result<[u8; 32]> {
            wrap::open_with(blob, self.curve, &self.public, &|_, kdf, eph| {
                self.agree(kdf, eph)
            })
        }
    }
}

#[cfg(test)]
mod tests {
    //! Logic tests for the sealing wrapper and the platform-neutral ECDH wrap. The real TPM
    //! path is checked on the owner's Windows PC (FM-PC-13).
    use super::wrap::{self, Curve, Kdf};
    use super::*;
    use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
    use std::cell::RefCell;

    /// Test-only sealer: reverses the bytes. NOT a security control.
    struct Reverse;
    impl Sealer for Reverse {
        fn kind(&self) -> &'static str {
            "test"
        }
        fn seal(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
            Ok(key.iter().rev().copied().collect())
        }
        fn unseal(&self, blob: &[u8]) -> Result<[u8; 32]> {
            if blob.len() != 32 {
                return Err(MeshError("tpm_unseal"));
            }
            let mut k = [0u8; 32];
            for (i, b) in blob.iter().rev().enumerate() {
                k[i] = *b;
            }
            Ok(k)
        }
    }

    #[test]
    fn master_key_is_created_once_and_reloaded() {
        let dir = std::env::temp_dir().join(format!("nx-hwkey-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("master.key.tpm");
        let _ = std::fs::remove_file(&p);
        let a = load_master(&p, &Reverse).unwrap();
        let b = load_master(&p, &Reverse).unwrap();
        assert_eq!(a, b);
        // SECURITY: the file on disk is the sealed blob, never the raw key.
        assert_ne!(std::fs::read(&p).unwrap(), a.to_vec());
        // Oversized blobs are refused before unsealing (CWE-400).
        std::fs::write(&p, vec![0u8; 5000]).unwrap();
        assert_eq!(load_master(&p, &Reverse).unwrap_err().0, "bad_sealed_key");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One-shot software stand-in for the TPM private key: ring's ECDH private keys can be used
    /// once, which is all one unwrap needs.
    fn stand_in(curve: Curve) -> (RefCell<Option<EphemeralPrivateKey>>, Vec<u8>) {
        let alg = if curve == Curve::P384 {
            &agreement::ECDH_P384
        } else {
            &agreement::ECDH_P256
        };
        let k = EphemeralPrivateKey::generate(alg, &ring::rand::SystemRandom::new()).unwrap();
        let p = k.compute_public_key().unwrap().as_ref().to_vec();
        (RefCell::new(Some(k)), p)
    }

    #[test]
    fn ecdh_wrap_round_trips_on_both_curves_and_kdfs_and_refuses_tampering() {
        for curve in [Curve::P384, Curve::P256] {
            for kdf in [Kdf::Raw, Kdf::Concat] {
                let alg = if curve == Curve::P384 {
                    &agreement::ECDH_P384
                } else {
                    &agreement::ECDH_P256
                };
                let key = [0x42u8; 32];
                let (sk, tpm_pub) = stand_in(curve);
                let blob = wrap::seal_to(curve, kdf, &tpm_pub, &key).unwrap();
                assert_eq!(blob.len(), 7 + curve.point_len() + 32 + 12 + 48);
                assert!(
                    !blob.windows(32).any(|w| w == key),
                    "key never in the clear"
                );
                let agree = |_: Curve, k: Kdf, eph: &[u8]| -> Result<Vec<u8>> {
                    let s = sk.borrow_mut().take().ok_or(MeshError("used"))?;
                    // Emulate CNG for the raw KDF: it hands back Z little-endian.
                    let z_le =
                        agreement::agree_ephemeral(s, &UnparsedPublicKey::new(alg, eph), |z| {
                            z.iter().rev().copied().collect::<Vec<u8>>()
                        })
                        .unwrap();
                    let z = wrap::z_from_cng_raw(&z_le);
                    Ok(match k {
                        Kdf::Raw => z,
                        Kdf::Concat => wrap::concat_kdf(&z, eph, &tpm_pub),
                    })
                };
                assert_eq!(
                    wrap::open_with(&blob, curve, &tpm_pub, &agree).unwrap(),
                    key,
                    "{curve:?} {kdf:?}"
                );
                // A copy on another machine (another TPM key) cannot open it.
                let (sk2, pub2) = stand_in(curve);
                let other = |_: Curve, _: Kdf, eph: &[u8]| -> Result<Vec<u8>> {
                    let s = sk2.borrow_mut().take().unwrap();
                    Ok(
                        agreement::agree_ephemeral(s, &UnparsedPublicKey::new(alg, eph), |z| {
                            z.to_vec()
                        })
                        .unwrap(),
                    )
                };
                assert_eq!(
                    wrap::open_with(&blob, curve, &pub2, &other).unwrap_err().0,
                    "tpm_unseal"
                );
                // Tampering with any header or ciphertext byte is refused (GCM tag / point check).
                let zero = |_: Curve, _: Kdf, _: &[u8]| -> Result<Vec<u8>> { Ok(vec![0u8; 48]) };
                for i in [5usize, 6, 20, 7 + curve.point_len() + 3, blob.len() - 1] {
                    let mut t = blob.clone();
                    t[i] ^= 1;
                    assert!(wrap::open_with(&t, curve, &tpm_pub, &zero).is_err());
                }
                assert_eq!(
                    wrap::open_with(&blob[..blob.len() - 1], curve, &tpm_pub, &zero)
                        .unwrap_err()
                        .0,
                    "bad_sealed_key"
                );
            }
        }
        // A bad TPM point is refused before sealing.
        assert_eq!(
            wrap::seal_to(Curve::P384, Kdf::Raw, &[4u8; 97], &[0; 32])
                .unwrap_err()
                .0,
            "bad_tpm_public_key"
        );
    }

    #[test]
    fn cng_blob_conversions_round_trip() {
        let (_, p) = stand_in(Curve::P256);
        let cng = wrap::cng_from_sec1(&p, Curve::P256, 0x314B_4345).unwrap();
        assert_eq!(cng.len(), 8 + 64);
        assert_eq!(wrap::sec1_from_cng(&cng, Curve::P256).unwrap(), p);
        assert!(wrap::sec1_from_cng(&cng[..70], Curve::P256).is_err());
    }

    #[cfg(not(all(windows, feature = "tpm")))]
    #[test]
    fn tpm_unavailable_fails_closed() {
        assert_eq!(
            open_tpm("nexus-mesh").err().unwrap().0,
            "hardware_key_unavailable"
        );
    }

    /// Real TPM round trip (Windows with feature `tpm` only; PC check FM-PC-13): opens or creates
    /// the test key, seals and unseals a random key, and checks a blob from a different label
    /// (a different TPM key, like a copy to another PC) is refused.
    #[cfg(all(windows, feature = "tpm"))]
    #[test]
    fn real_tpm_seal_unseal_round_trip() {
        let a = open_tpm("fmpc13-a").unwrap();
        let b = open_tpm("fmpc13-b").unwrap();
        let mut k = [0u8; 32];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut k).unwrap();
        let blob = a.seal(&k).unwrap();
        let p = wrap::parse(&blob).unwrap();
        eprintln!(
            "FM-PC-13: curve {:?}, kdf {:?}, blob {} B",
            p.curve,
            p.kdf,
            blob.len()
        );
        assert_eq!(a.unseal(&blob).unwrap(), k);
        assert!(
            b.unseal(&blob).is_err(),
            "another TPM key must not open the blob"
        );
    }
}
