// =============================================================================
// File: crates/nexus-distil/src/advert.rs
// Purpose: `nexus-lora-offer-v1`, the signed statement with which a provider of LoRA training says on a training board
//          what it does, until when and for how many credits (plan row LTS-6). The board is a P2P gateway; its Go reader
//          is nexus-p2p-network, P2P-AI-Nodes/Go/sharepkg/loraservice.go.
// Inputs / trust boundaries: statements from other machines (UNTRUSTED until `open_advert` accepts them).
// Outputs: signed canonical JSON, or a fixed refusal code.
// Security controls: CWE-347 / NIST SI-7 (one canonical text, signature over it, the format as the domain), CWE-294 (the
//          statement names one board and one account, so a copy is worth nothing anywhere else), CWE-613 (30 days at
//          most), CWE-20 / CWE-400 (exact keys, ranges, size cap before parsing). It carries no address, no host name and
//          no user name (CWE-200).
// Dependencies: handover.rs (signed documents), nexus-bench (UTC times), nexus-pq-sign (signatures).
// =============================================================================

//! A provider's signed advert for a training board.

use serde::{Deserialize, Serialize};

use nexus_bench::decentral::unix_secs;
use nexus_pq_sign::hybrid::Policy;
use nexus_pq_sign::mldsa::PqSigningKey;
use nexus_share::cid::{Cid, CODEC_RAW};
use ring::signature::Ed25519KeyPair;

use crate::handover::{open_doc, sign_doc};
use crate::record::{cid_ok, ensure};

/// Format and signature domain of an advert.
pub const OFFER_FORMAT: &str = "nexus-lora-offer-v1";
/// Longest life of an advert, in days.
pub const MAX_ADVERT_DAYS: u32 = 30;
/// Most base models one advert names.
pub const MAX_BASES: usize = 64;
/// Prices are JSON whole numbers that every reader holds exactly (below 2^53).
pub const MAX_PRICE: u64 = (1 << 53) - 1;
/// Largest memory or disk figure: 64 TiB.
const MAX_MB: u64 = 64 << 20;
/// Longest job in hours.
const MAX_HOURS: u32 = 24;

/// Body of `nexus-lora-offer-v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advert {
    /// Id of the board, 32 lowercase hex characters (`GET /v1/training`).
    pub board: String,
    /// Key id at that board that posts for this provider and receives its credits.
    pub account: String,
    /// CID of the provider's data key statement.
    pub data_key: String,
    /// CID of a benchmark card of this machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_card: Option<String>,
    /// CIDs of the base models it trains on, sorted. Empty: not said.
    pub bases: Vec<String>,
    /// Takes public jobs of requesters it does not know.
    pub open: bool,
    /// Credits asked for an accepted adapter.
    pub price: u64,
    pub max_hours: u32,
    pub ram_mb: u64,
    pub vram_mb: u64,
    pub disk_mb: u64,
    pub created_at: String,
    pub expires_at: String,
}

/// Whether `s` can be a board id.
pub fn board_ok(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `s` can be the id of a key at a gateway.
pub fn account_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

impl Advert {
    /// Checks every field.
    ///
    /// # Errors
    /// `bad_board`, `bad_account`, `bad_data_key`, `bad_host_card`, `bad_bases`, `bad_price`, `bad_max_hours`,
    /// `bad_ram_mb`, `bad_vram_mb`, `bad_disk_mb`, `bad_validity`: the codes of the Go reader.
    pub fn check(&self) -> Result<(), String> {
        ensure(board_ok(&self.board), "bad_board")?;
        ensure(account_ok(&self.account), "bad_account")?;
        ensure(cid_ok(&self.data_key), "bad_data_key")?;
        ensure(
            self.host_card.as_deref().is_none_or(cid_ok),
            "bad_host_card",
        )?;
        ensure(
            self.bases.len() <= MAX_BASES
                && self.bases.iter().all(|c| cid_ok(c))
                // SECURITY: one accepted order, so the same offer has one id (CWE-347).
                && self.bases.windows(2).all(|w| w[0] < w[1]),
            "bad_bases",
        )?;
        ensure(self.price <= MAX_PRICE, "bad_price")?;
        ensure((1..=MAX_HOURS).contains(&self.max_hours), "bad_max_hours")?;
        ensure(self.ram_mb <= MAX_MB, "bad_ram_mb")?;
        ensure(self.vram_mb <= MAX_MB, "bad_vram_mb")?;
        ensure(self.disk_mb <= MAX_MB, "bad_disk_mb")?;
        let life = unix_secs(&self.created_at)
            .zip(unix_secs(&self.expires_at))
            .map(|(a, b)| b - a);
        // SECURITY: a forgotten advert ends by itself (CWE-613).
        ensure(
            life.is_some_and(|d| (1..=i64::from(MAX_ADVERT_DAYS) * 86_400).contains(&d)),
            "bad_validity",
        )
    }

    /// Checks and signs the advert.
    ///
    /// # Errors
    /// The codes of [`Advert::check`], signing errors.
    pub fn sign(&self, ed: &Ed25519KeyPair, pq: Option<&PqSigningKey>) -> Result<Vec<u8>, String> {
        self.check()?;
        Ok(sign_doc(OFFER_FORMAT, self, ed, pq)?.0)
    }
}

/// A verified advert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertised {
    pub cid: String,
    /// The key that claims jobs and signs results, lowercase hex.
    pub signer: String,
    pub body: Advert,
}

/// Parses and verifies an advert.
///
/// # Errors
/// The codes of [`Advert::check`], `too_big`, `bad_json`, `not_canonical`, `unknown_format`, `unsigned`, signature
/// refusal codes.
///
/// # Security
/// It proves who offers, not that the machine can do it: that shows in the signed claim, the benchmark proof and the
/// requester's own check of the adapter.
pub fn open_advert(bytes: &[u8], policy: Policy) -> Result<Advertised, String> {
    let d = open_doc::<Advert>(OFFER_FORMAT, bytes, policy)?;
    d.body.check()?;
    Ok(Advertised {
        cid: Cid::of(CODEC_RAW, bytes).to_string(),
        signer: d.signer,
        body: d.body,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::handover::{key_hex, DATAKEY_FORMAT};
    use crate::select::tests::{cid, key};

    pub(crate) fn advert() -> Advert {
        let mut bases = vec![cid("base one"), cid("base two")];
        bases.sort();
        Advert {
            board: "0123456789abcdef0123456789abcdef".into(),
            account: "key_provider-1".into(),
            data_key: cid("data key"),
            host_card: Some(cid("card")),
            bases,
            open: true,
            price: 40,
            max_hours: 4,
            ram_mb: 8192,
            vram_mb: 0,
            disk_mb: 20_000,
            created_at: "2026-12-22T12:00:00Z".into(),
            expires_at: "2026-12-29T12:00:00Z".into(),
        }
    }

    #[test]
    fn an_advert_opens_as_signed_and_not_after_a_change() {
        let b = advert().sign(&key(5), None).unwrap();
        let got = open_advert(&b, Policy::default()).unwrap();
        assert_eq!((&got.body, &got.signer), (&advert(), &key_hex(&key(5))));

        // SECURITY: a changed price, a data key statement in its place and extra bytes are all refused (CWE-347).
        let text = String::from_utf8(b.clone()).unwrap();
        let dearer = text.replace("\"price\":40", "\"price\":41");
        assert_ne!(text, dearer);
        for (bad, code) in [
            (dearer, "bad_signature"),
            (text.replace(OFFER_FORMAT, DATAKEY_FORMAT), "unknown_format"),
            (format!("{text} "), "not_canonical"),
        ] {
            assert_eq!(
                open_advert(bad.as_bytes(), Policy::default()).unwrap_err(),
                code
            );
        }
        let strict = Policy {
            require_pq: true,
            ..Policy::default()
        };
        assert_eq!(open_advert(&b, strict).unwrap_err(), "pq_required");
        let pq = PqSigningKey::generate().unwrap();
        open_advert(&advert().sign(&key(5), Some(&pq)).unwrap(), strict).unwrap();
    }

    #[test]
    fn fields_outside_their_range_are_not_signed() {
        type Edit = fn(&mut Advert);
        let cases: [(&str, Edit); 14] = [
            ("bad_board", |a| a.board = "0123".into()),
            ("bad_board", |a| a.board = a.board.to_uppercase()),
            ("bad_account", |a| a.account = "two words".into()),
            ("bad_account", |a| a.account = String::new()),
            ("bad_data_key", |a| a.data_key = "../key".into()),
            ("bad_host_card", |a| a.host_card = Some("card".into())),
            ("bad_bases", |a| a.bases.reverse()),
            ("bad_bases", |a| a.bases = vec![cid("same"); 2]),
            ("bad_price", |a| a.price = MAX_PRICE + 1),
            ("bad_max_hours", |a| a.max_hours = 0),
            ("bad_max_hours", |a| a.max_hours = 25),
            ("bad_ram_mb", |a| a.ram_mb = MAX_MB + 1),
            ("bad_validity", |a| a.expires_at = a.created_at.clone()),
            ("bad_validity", |a| {
                a.expires_at = "2027-01-22T12:00:00Z".into()
            }),
        ];
        for (code, edit) in cases {
            let mut a = advert();
            edit(&mut a);
            assert_eq!(a.sign(&key(5), None).unwrap_err(), code);
        }
    }
}
