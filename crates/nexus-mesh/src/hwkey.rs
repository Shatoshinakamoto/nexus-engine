// =============================================================================
// File: crates/nexus-mesh/src/hwkey.rs
// Purpose: Hardware-sealed mesh master key (encyclopedia CAP-236): with
//          `[node] key_protection = "tpm"` the 32-byte namespace master key is never written in
//          the clear; it is encrypted (RSA-3072 OAEP-SHA-256) to a non-exportable key that lives
//          in the machine's TPM 2.0 through the Windows "Microsoft Platform Crypto Provider", and
//          only the sealed blob `master.key.tpm` is stored. Copying the folder or a disk image to
//          another machine gives a blob no other TPM can open.
// Build:   opt-in cargo feature `tpm` (Windows only). Without it, or on other systems, asking
//          for `tpm` protection fails closed with `hardware_key_unavailable` instead of quietly
//          falling back to a key file.
// Inputs:  the master key (memory only); the sealed blob from disk (untrusted size/format).
// Outputs: the sealed blob; the unsealed key (memory only).
// Security controls: NIST SC-12 / SC-28 (key protection at rest bound to hardware), SP 800-57
//          (key wrapping), RSA >= 3072 per this project's crypto rules, OAEP with SHA-256 (no
//          PKCS#1 v1.5); fail closed (CWE-636); blob size checked before use (CWE-20).
// Status:  written in the cloud, compiled and verified only on the owner's Windows PC
//          (PC check FM-PC-13 in docs/qa/single-pc-pass-2026-12.md); the CAP id stays open
//          until that run passes.
// Dependencies: windows-sys =0.61.2 (already in Cargo.lock), only with feature `tpm`.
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

/// Opens the TPM sealer (key name `NEXUS-Mesh-<label>`). Errors: `hardware_key_unavailable`.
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
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut k).map_err(|_| MeshError("rng"))?;
            let blob = sealer.seal(&k)?;
            crate::write_atomic(blob_path, &blob)?;
            crate::restrict_file(blob_path);
            Ok(k)
        }
        Err(_) => Err(MeshError("master_key_unreadable")),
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
    use super::Sealer;
    use crate::{MeshError, Result};
    use windows_sys::Win32::Security::Cryptography::{
        NCryptCreatePersistedKey, NCryptDecrypt, NCryptEncrypt, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey,
        NCryptOpenStorageProvider, NCryptSetProperty, BCRYPT_OAEP_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
        MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_KEY_HANDLE, NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_OAEP_FLAG, NCRYPT_PROV_HANDLE,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub struct Tpm {
        key: NCRYPT_KEY_HANDLE,
        prov: NCRYPT_PROV_HANDLE,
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

    pub fn open(label: &str) -> Result<Box<dyn Sealer>> {
        if label.is_empty() || label.len() > 64 || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(MeshError("bad_label"));
        }
        let name = wide(&format!("NEXUS-Mesh-{label}"));
        let mut prov: NCRYPT_PROV_HANDLE = 0;
        let mut key: NCRYPT_KEY_HANDLE = 0;
        // SAFETY: out-pointers are valid locals; strings are NUL-terminated UTF-16.
        unsafe {
            if NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) != 0 {
                return Err(MeshError("hardware_key_unavailable"));
            }
            if NCryptOpenKey(prov, &mut key, name.as_ptr(), 0, 0) != 0 {
                if NCryptCreatePersistedKey(prov, &mut key, BCRYPT_RSA_ALGORITHM, name.as_ptr(), 0, 0) != 0 {
                    NCryptFreeObject(prov);
                    return Err(MeshError("hardware_key_unavailable"));
                }
                let bits: u32 = 3072;
                let prop = NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, &bits as *const u32 as *const u8, 4, 0);
                if prop != 0 || NCryptFinalizeKey(key, 0) != 0 {
                    NCryptFreeObject(key);
                    NCryptFreeObject(prov);
                    return Err(MeshError("tpm_rsa3072_unsupported"));
                }
            }
        }
        Ok(Box::new(Tpm { key, prov }))
    }

    fn oaep() -> BCRYPT_OAEP_PADDING_INFO {
        BCRYPT_OAEP_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM, pbLabel: std::ptr::null_mut(), cbLabel: 0 }
    }

    impl Sealer for Tpm {
        fn kind(&self) -> &'static str {
            "tpm"
        }

        fn seal(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
            let pad = oaep();
            let mut out = vec![0u8; 512];
            let mut n: u32 = 0;
            // SAFETY: buffers are sized and live for the call.
            let st = unsafe {
                NCryptEncrypt(self.key, key.as_ptr(), 32, &pad as *const _ as *const core::ffi::c_void, out.as_mut_ptr(), out.len() as u32, &mut n, NCRYPT_PAD_OAEP_FLAG)
            };
            if st != 0 {
                return Err(MeshError("tpm_seal"));
            }
            out.truncate(n as usize);
            Ok(out)
        }

        fn unseal(&self, blob: &[u8]) -> Result<[u8; 32]> {
            let pad = oaep();
            let mut out = vec![0u8; 512];
            let mut n: u32 = 0;
            // SAFETY: as above.
            let st = unsafe {
                NCryptDecrypt(self.key, blob.as_ptr(), blob.len() as u32, &pad as *const _ as *const core::ffi::c_void, out.as_mut_ptr(), out.len() as u32, &mut n, NCRYPT_PAD_OAEP_FLAG)
            };
            if st != 0 || n != 32 {
                return Err(MeshError("tpm_unseal"));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&out[..32]);
            out.iter_mut().for_each(|b| *b = 0);
            Ok(k)
        }
    }
}

#[cfg(test)]
mod tests {
    //! Logic tests for the sealing wrapper. The real TPM path is checked on the
    //! owner's Windows PC (FM-PC-13); here a test-only sealer stands in for it.
    use super::*;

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

    #[cfg(not(all(windows, feature = "tpm")))]
    #[test]
    fn tpm_unavailable_fails_closed() {
        assert_eq!(open_tpm("nexus-mesh").err().unwrap().0, "hardware_key_unavailable");
    }
}
