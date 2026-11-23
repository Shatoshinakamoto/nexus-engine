//! File: claude-rust/core/src/rng.rs
//!
//! Purpose: the one place the app takes random bytes from: vault and key-store keys, AES-GCM nonces, gateway
//! tokens, stream and download ids, temporary file names.
//! Inputs: none (the operating system's CSPRNG through `getrandom`).
//! Outputs: byte arrays and lowercase hex strings.
//! Security:
//!  - Only the OS CSPRNG is used (getrandom: `getrandom(2)` on Linux, `SecRandomCopyBytes`/`getentropy` on macOS,
//!    `ProcessPrng` on Windows); no user-space generator is seeded or kept (CWE-330, CWE-338, NIST SP 800-90A/B
//!    through the OS).
//!  - A failure is returned, never replaced by a weaker source: callers fail closed (CWE-636).
//!
//! Dependencies: getrandom (the same version aes-gcm uses).

/// Error text when the operating system gives no random bytes (practically only on a broken system).
pub const RNG_FAILED: &str = "the operating system did not provide random bytes";

/// `N` random bytes from the OS CSPRNG.
/// @returns Err(RNG_FAILED) when the OS refuses; callers must then refuse the operation (fail closed).
pub fn random_bytes<const N: usize>() -> Result<[u8; N], &'static str> {
    let mut buf = [0u8; N];
    // SECURITY: OS CSPRNG only (CWE-338).
    getrandom::fill(&mut buf).map_err(|_| RNG_FAILED)?;
    Ok(buf)
}

/// Lowercase hex of `bytes` random bytes (`randomBytes(n).toString("hex")` in the Electron variant).
pub fn random_hex(bytes: usize) -> Result<String, &'static str> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|_| RNG_FAILED)?;
    Ok(hex(&buf))
}

/// Lowercase hex encoding.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_lengths() {
        assert_eq!(hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
        let a = random_hex(8).unwrap();
        let b = random_hex(8).unwrap();
        assert_eq!(a.len(), 16);
        assert!(a
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        // Two 64-bit values colliding would point at a broken generator.
        assert_ne!(a, b);
        assert_eq!(random_bytes::<32>().unwrap().len(), 32);
    }
}
