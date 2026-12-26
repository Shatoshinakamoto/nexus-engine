// =============================================================================
// File: crates/nexus-runtime/src/c2pa_manifest.rs
// Purpose: UNX-SEC-08 - C2PA Content Credentials for generated media. When the
//          runtime is built with the opt-in `c2pa` feature, every stored PNG,
//          WAV or GIF output gets an embedded, signed C2PA manifest (claim v2)
//          that says the file was created by a trained algorithm
//          (`c2pa.created`, IPTC digitalSourceType trainedAlgorithmicMedia) and
//          carries a NEXUS generation assertion (model, model digest, backend,
//          payload digest). The NEXUS Art. 50 mark (media_provenance.rs) is
//          written first; the C2PA hard binding then covers the final bytes.
// Inputs:  The marked output bytes and their format; the models folder (the
//          installation's C2PA signing identity lives in
//          `<models>/provenance-signing/c2pa/`). For reading: any client file.
// Outputs: The file with its manifest, or a fixed refusal string; for reading,
//          a bounded summary (validation state, status codes, generator,
//          digital source type, NEXUS assertion).
// Trust boundary: output bytes are our own; files given to `read_summary` are
//          untrusted (c2pa-rs parses them with its own bounds; we cap the size).
// Security controls:
//   - NIST SC-13 / CWE-327: signing via c2pa-rs (the Content Authenticity
//     Initiative's reference SDK) with ECDSA P-256 / SHA-256 (ES256); no home-made
//     crypto. Keys come from the operating system's random source (ring via rcgen).
//   - NIST SC-12 / CWE-732: the private key file is readable by its owner only (mode
//     0600 on Unix, a DACL for the current user on Windows) in an owner-only folder,
//     created atomically (temp folder + rename), never logged, never returned by a
//     route. Only the certificate chain is public. An existing key that another account can
//     read or change is refused (`c2pa-key-not-private`), like the update and media signing keys.
//   - CWE-295: the certificate is a LOCAL installation identity (own root + end
//     entity with the C2PA-required key usage digitalSignature and EKU
//     emailProtection). Validators therefore report it as untrusted
//     (`signingCredential.untrusted`) unless the owner adds the root to their trust
//     list; this is stated in the summary and the docs, never hidden.
//   - CWE-400: inputs to `read_summary` are capped (MAX_READ_BYTES); no network
//     access (the crate is built without HTTP clients, so no remote manifest or
//     OCSP fetch can happen, NIST SC-7).
//   - CWE-209: errors returned to callers are fixed strings.
// Dependencies: c2pa =0.92.5 (default features off, rust_native_crypto) and
//   rcgen =0.14.12 (ring, pem), both optional behind the `c2pa` feature.
// =============================================================================

use std::path::Path;

/// Largest file `read_summary` will parse (64 MiB; the largest stored output is smaller).
pub const MAX_READ_BYTES: usize = 64 * 1024 * 1024;

/// What the NEXUS generation assertion records (no prompt text, no consent ids: those
/// stay in the local generation record, so the manifest leaks nothing personal, CWE-200).
#[derive(Debug, Clone)]
pub struct GenerationInfo<'a> {
    pub media: &'a str,
    pub model: &'a str,
    pub model_sha256: &'a str,
    pub backend: &'a str,
    pub created_utc: &'a str,
    /// SHA-256 of the unmarked payload (the same value the NEXUS mark carries).
    pub payload_sha256: &'a str,
}

/// True when this build carries the feature and the owner has not switched it off with
/// `NEXUS_C2PA=0`.
pub fn enabled() -> bool {
    cfg!(feature = "c2pa")
        && std::env::var("NEXUS_C2PA")
            .map(|v| v != "0")
            .unwrap_or(true)
}

/// MIME type for a stored output extension, or `None` when C2PA does not cover it
/// (plain text is left to the sidecar).
pub fn mime_for_ext(ext: &str) -> Option<&'static str> {
    match ext {
        "png" => Some("image/png"),
        "wav" => Some("audio/wav"),
        "gif" => Some("image/gif"),
        _ => None,
    }
}

#[cfg(feature = "c2pa")]
mod imp {
    use super::*;
    use std::io::Cursor;
    use std::path::PathBuf;

    use c2pa::{Builder, BuilderIntent, Context, DigitalSourceType, Reader, SigningAlg};

    /// Label of the NEXUS assertion inside the manifest (reverse-domain custom label).
    pub const NEXUS_ASSERTION: &str = "org.nexus-engine.generation";

    fn identity_dir(models_dir: &Path) -> PathBuf {
        models_dir.join("provenance-signing").join("c2pa")
    }

    /// Approximate current year from the system clock (certificate validity only needs
    /// whole years: not before Jan 1 of last year, not after Jan 1 ten years on).
    fn this_year() -> i32 {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        1970 + (secs / 31_556_952) as i32
    }

    /// Makes a local root and an end-entity certificate for this installation.
    /// Returns (chain PEM = end entity then root, end-entity private key PEM).
    fn make_identity() -> Result<(String, String), &'static str> {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
            PKCS_ECDSA_P256_SHA256,
        };
        let y = this_year();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "NEXUS Engine local C2PA root");
        dn.push(DnType::OrganizationName, "NEXUS Engine installation");
        let mut ca =
            CertificateParams::new(Vec::<String>::new()).map_err(|_| "c2pa-identity-failed")?;
        ca.distinguished_name = dn;
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        ca.not_before = rcgen::date_time_ymd(y - 1, 1, 1);
        ca.not_after = rcgen::date_time_ymd(y + 10, 1, 1);
        // SECURITY: keys from ring's system random source (NIST SC-12).
        let ca_key =
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| "c2pa-identity-failed")?;
        let ca_cert = ca
            .self_signed(&ca_key)
            .map_err(|_| "c2pa-identity-failed")?;

        let mut edn = DistinguishedName::new();
        edn.push(DnType::CommonName, "NEXUS Engine generator");
        edn.push(DnType::OrganizationName, "NEXUS Engine installation");
        let mut ee =
            CertificateParams::new(Vec::<String>::new()).map_err(|_| "c2pa-identity-failed")?;
        ee.distinguished_name = edn;
        ee.is_ca = IsCa::ExplicitNoCa;
        // SECURITY: the C2PA certificate profile wants digitalSignature and a specific EKU (not anyEKU).
        ee.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        ee.extended_key_usages = vec![ExtendedKeyUsagePurpose::EmailProtection];
        ee.use_authority_key_identifier_extension = true;
        ee.not_before = rcgen::date_time_ymd(y - 1, 1, 1);
        ee.not_after = rcgen::date_time_ymd(y + 10, 1, 1);
        let ee_key =
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| "c2pa-identity-failed")?;
        let issuer = Issuer::new(ca, ca_key);
        let ee_cert = ee
            .signed_by(&ee_key, &issuer)
            .map_err(|_| "c2pa-identity-failed")?;
        Ok((
            format!("{}{}", ee_cert.pem(), ca_cert.pem()),
            ee_key.serialize_pem(),
        ))
    }

    /// Loads the installation identity, creating it on first use.
    ///
    /// Security: the folder is created under a temporary name with the key readable by its owner only,
    /// then renamed into place, so a reader never sees a half-written key and two first
    /// outputs at once agree on one identity (the loser's rename fails and it re-reads).
    pub fn load_or_create(models_dir: &Path) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
        let dir = identity_dir(models_dir);
        let read = |d: &Path| -> Option<(Vec<u8>, Vec<u8>)> {
            Some((
                std::fs::read(d.join("chain.pem")).ok()?,
                std::fs::read(d.join("key.pem")).ok()?,
            ))
        };
        if let Some(found) = read(&dir) {
            // SECURITY: a key that others can read or replace signs nothing: whoever had access could sign files in
            // this installation's name. It is not tightened quietly, so that the person learns of it (CWE-732).
            crate::key_file::check_private(&dir.join("key.pem"))
                .map_err(|_| "c2pa-key-not-private")?;
            return Ok(found);
        }
        let parent = dir.parent().ok_or("c2pa-identity-failed")?;
        std::fs::create_dir_all(parent).map_err(|_| "c2pa-identity-failed")?;
        let mut tag = [0u8; 8];
        getrandom_fill(&mut tag)?;
        let tmp = parent.join(format!(".c2pa-new-{}", hex8(&tag)));
        std::fs::create_dir(&tmp).map_err(|_| "c2pa-identity-failed")?;
        // SECURITY: the new folder is owner-only before anything is written into it, on Unix (0700) and on Windows
        // (one ACE for the current user), and keeps that when it is renamed into place (CWE-732).
        if crate::key_file::lock_new_dir(&tmp, false).is_err() {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err("c2pa-identity-failed");
        }
        let (chain, key) = match make_identity() {
            Ok(v) => v,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&tmp);
                return Err(e);
            }
        };
        let write = || -> std::io::Result<()> {
            std::fs::write(tmp.join("chain.pem"), chain.as_bytes())?;
            write_private(&tmp.join("key.pem"), key.as_bytes())
        };
        if write().is_err() {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err("c2pa-identity-failed");
        }
        if std::fs::rename(&tmp, &dir).is_err() {
            // Another task created it first: use theirs.
            let _ = std::fs::remove_dir_all(&tmp);
        }
        read(&dir).ok_or("c2pa-identity-failed")
    }

    fn getrandom_fill(buf: &mut [u8]) -> Result<(), &'static str> {
        use ring::rand::SecureRandom;
        ring::rand::SystemRandom::new()
            .fill(buf)
            .map_err(|_| "c2pa-identity-failed")
    }

    fn hex8(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Writes a private key readable by the owner only (0600 on Unix, a DACL for the current user on
    /// Windows; created new, never following an existing file, CWE-59, CWE-732).
    fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        let mut f = crate::key_file::create_private(path).map_err(std::io::Error::other)?;
        f.write_all(bytes)?;
        f.sync_all()
    }

    fn context() -> Result<Context, &'static str> {
        // verify_after_sign: c2pa-rs reads the result back and fails the sign on a bad
        // manifest. Trust checking stays on, so the local identity reads as untrusted.
        Context::new()
            .with_settings(r#"{"verify": {"verify_after_sign": true}}"#)
            .map_err(|_| "c2pa-context-failed")
    }

    /// Embeds a signed manifest into `bytes` (already NEXUS-marked).
    pub fn embed(
        models_dir: &Path,
        bytes: &[u8],
        mime: &str,
        info: &GenerationInfo<'_>,
    ) -> Result<Vec<u8>, &'static str> {
        let (chain, key) = load_or_create(models_dir)?;
        let signer = c2pa::create_signer::from_keys(&chain, &key, SigningAlg::Es256, None)
            .map_err(|_| "c2pa-signer-failed")?;
        let title = match mime {
            "image/png" => "output.png",
            "audio/wav" => "output.wav",
            "image/gif" => "output.gif",
            _ => return Err("c2pa-format-not-supported"),
        };
        let def = serde_json::json!({
            "title": title,
            "format": mime,
            "claim_generator_info": [{ "name": "NEXUS Engine", "version": env!("CARGO_PKG_VERSION") }],
        });
        let mut b = Builder::from_context(context()?)
            .with_definition(def.to_string())
            .map_err(|_| "c2pa-manifest-failed")?;
        // The created action with the IPTC trainedAlgorithmicMedia source type (EU AI Act Art. 50(2)).
        b.set_intent(BuilderIntent::Create(
            DigitalSourceType::TrainedAlgorithmicMedia,
        ));
        b.add_assertion(
            NEXUS_ASSERTION,
            &serde_json::json!({
                "media": info.media,
                "model": info.model,
                "model_sha256": info.model_sha256,
                "backend": info.backend,
                "created_utc": info.created_utc,
                "payload_sha256": info.payload_sha256,
                "nexus_mark": "embedded (media_provenance.rs) before this manifest",
            }),
        )
        .map_err(|_| "c2pa-manifest-failed")?;
        let mut src = Cursor::new(bytes.to_vec());
        let mut dst = Cursor::new(Vec::with_capacity(bytes.len() + 32 * 1024));
        b.sign(signer.as_ref(), mime, &mut src, &mut dst)
            .map_err(|_| "c2pa-sign-failed")?;
        Ok(dst.into_inner())
    }

    /// Reads and validates a file's manifest store; bounded summary only.
    pub fn read_summary(bytes: &[u8], mime: &str) -> Result<serde_json::Value, &'static str> {
        if bytes.len() > MAX_READ_BYTES {
            return Err("c2pa-file-too-large");
        }
        let r = Reader::from_context(context()?)
            .with_stream(mime, Cursor::new(bytes))
            .map_err(|_| "c2pa-manifest-not-found")?;
        let m = r.active_manifest().ok_or("c2pa-manifest-not-found")?;
        let codes: Vec<String> = r
            .validation_status()
            .unwrap_or(&[])
            .iter()
            .take(32)
            .map(|s| s.code().to_string())
            .collect();
        let nexus = m
            .assertions()
            .iter()
            .find(|a| a.label() == NEXUS_ASSERTION)
            .and_then(|a| a.value().ok().cloned());
        let created = m
            .assertions()
            .iter()
            .find(|a| a.label().starts_with("c2pa.actions"))
            .and_then(|a| a.value().ok().cloned());
        Ok(serde_json::json!({
            "validation_state": format!("{:?}", r.validation_state()),
            "status_codes": codes,
            "claim_generator": m.claim_generator_info.as_ref().and_then(|v| v.first()).map(|g| g.name.clone()),
            "signature_issuer": m.signature_info().and_then(|s| s.issuer.clone()),
            "signature_alg": m.signature_info().and_then(|s| s.alg.map(|a| a.to_string())),
            "actions": created,
            "nexus_generation": nexus,
            "trust_note": "signed by this installation's local certificate; validators report it untrusted unless its root is on their trust list",
        }))
    }
}

/// Embeds a C2PA manifest (feature `c2pa`); without the feature it refuses by name.
pub fn embed(
    models_dir: &Path,
    bytes: &[u8],
    mime: &str,
    info: &GenerationInfo<'_>,
) -> Result<Vec<u8>, &'static str> {
    #[cfg(feature = "c2pa")]
    {
        imp::embed(models_dir, bytes, mime, info)
    }
    #[cfg(not(feature = "c2pa"))]
    {
        let _ = (models_dir, bytes, mime, info);
        Err("c2pa-not-built")
    }
}

/// Reads and validates a manifest (feature `c2pa`); without the feature it refuses by name.
pub fn read_summary(bytes: &[u8], mime: &str) -> Result<serde_json::Value, &'static str> {
    #[cfg(feature = "c2pa")]
    {
        imp::read_summary(bytes, mime)
    }
    #[cfg(not(feature = "c2pa"))]
    {
        let _ = (bytes, mime);
        Err("c2pa-not-built")
    }
}

#[cfg(all(test, feature = "c2pa"))]
mod tests {
    use super::*;

    fn info() -> GenerationInfo<'static> {
        GenerationInfo {
            media: "image",
            model: "sd2-multistep",
            model_sha256: "ab",
            backend: "test",
            created_utc: "2026-12-08T00:00:00Z",
            payload_sha256: "cd",
        }
    }

    fn tiny_png() -> Vec<u8> {
        let rgb: Vec<u8> = (0..16 * 16)
            .flat_map(|i| [(i % 256) as u8, 40, 200])
            .collect();
        crate::image_diffusion_candle::encode_png_rgb(&rgb, 16, 16).unwrap()
    }

    /// A fresh folder under the system temp dir, removed when dropped.
    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!("nexus_c2pa_{tag}_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            TempDir(d)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_png_gets_a_valid_manifest_and_an_edit_breaks_it() {
        let dir = TempDir::new("png");
        let marked = crate::media_provenance::mark_output(
            &tiny_png(),
            "image",
            "sd2-multistep",
            "ab",
            "test",
            "2026-12-08T00:00:00Z",
        )
        .unwrap();
        let out = embed(dir.path(), &marked.bytes, "image/png", &info()).unwrap();
        // The NEXUS mark is still readable after the manifest went in.
        assert_eq!(
            crate::media_provenance::read_mark(&out).unwrap(),
            marked.mark
        );
        let s = read_summary(&out, "image/png").unwrap();
        let codes = s["status_codes"].to_string();
        assert!(
            codes.contains("claimSignature.validated") || s["validation_state"] == "Valid",
            "{s}"
        );
        assert!(!codes.contains("dataHash.mismatch"), "{s}");
        assert_eq!(s["nexus_generation"]["model"], "sd2-multistep");
        assert!(
            s["actions"].to_string().contains("trainedAlgorithmicMedia"),
            "{s}"
        );
        // The key file is owner-only.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(dir.path().join("provenance-signing/c2pa/key.pem")).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }
        // Flip one pixel byte inside the image data: the hard binding no longer matches.
        let mut bad = out.clone();
        let idat = bad.windows(4).position(|w| w == b"IDAT").unwrap();
        bad[idat + 6] ^= 0x01;
        let s2 = read_summary(&bad, "image/png");
        assert!(s2.is_err() || s2.unwrap()["status_codes"].to_string().contains("mismatch"));
        // The second output reuses the same identity.
        let chain1 = std::fs::read(dir.path().join("provenance-signing/c2pa/chain.pem")).unwrap();
        let _ = embed(dir.path(), &marked.bytes, "image/png", &info()).unwrap();
        assert_eq!(
            chain1,
            std::fs::read(dir.path().join("provenance-signing/c2pa/chain.pem")).unwrap()
        );
    }

    #[test]
    fn hostile_and_unsupported_inputs_are_refused() {
        assert!(read_summary(b"not a picture", "image/png").is_err());
        assert!(read_summary(&vec![0u8; MAX_READ_BYTES + 1], "image/png").is_err());
        let dir = TempDir::new("hostile");
        assert_eq!(
            embed(dir.path(), b"text", "text/plain", &info()).unwrap_err(),
            "c2pa-format-not-supported"
        );
        assert_eq!(mime_for_ext("txt"), None);
    }
}
