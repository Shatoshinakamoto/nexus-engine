// =============================================================================
// File: crates/nexus-runtime/src/frontmatter_and_screen_helpers.rs
// Purpose: `NTI-150`, `NTI-151`, and `NTI-154` API-ready helpers delegating to
//          the existing hardened detectors and front-matter rules:
//   - `NTI-150` / `NTI-154`: switchable language-aware broad-screen evaluator
//     (eliminates English `"kind"` + `"explicitly"` and Spanish ordinal
//     `sexto`/`sexta`/`sextet` false flags) while leaving the locked
//     `MinorSexualCore` rule strictly immutable and always active.
//   - `NTI-151`: general shape-based honorific/title stripping and company-
//     excluding invoice/memo signer grounding (`OWASP LLM09` grounded spans).
// Security: CWE-20, CWE-400, NIST SP 800-53 SC-24 (fail closed on core hit),
//           OWASP LLM09 (grounding against document text).
// Dependencies: std, serde, crate::media_minor_detector, crate::front_matter,
//               crate::front_matter_signers.
// =============================================================================

//! `NTI-150`, `NTI-151`, and `NTI-154` safety screen and signer grounding helpers.

use serde::{Deserialize, Serialize};

use crate::front_matter::{looks_like_company, strip_honorific};
use crate::front_matter_signers::{
    cut_lower_case_front, cut_title_marks, drop_addressed, drop_beside_quotes, is_personal_name,
    keep_signers,
};
use crate::media_content_gate::TextClassifier;
use crate::media_minor_detector::{core_hit, MinorSexualContext};

/// Hard text length cap for safety-screen evaluation (`CWE-400`).
pub const MAX_SCREEN_TEXT_BYTES: usize = 16_000;
/// Hard candidate cap for signer grounding (`CWE-400`).
pub const MAX_SIGNER_CANDIDATES: usize = 64;
/// Hard document markdown cap for signer grounding (`CWE-400`).
pub const MAX_SIGNER_DOC_BYTES: usize = 16_000;

/// Request body for `evaluate_text_safety_screen` (`NTI-150`, `NTI-154`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenEvaluationRequest {
    pub text: String,
    #[serde(default = "default_true")]
    pub broad_screen_enabled: bool,
}

fn default_true() -> bool {
    true
}

/// Evaluation result preserving immutable `MinorSexualCore` semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenEvaluationReport {
    pub locked_core_hit: bool,
    pub broad_screen_enabled: bool,
    pub broad_screen_hit: bool,
    pub blocked: bool,
    /// Always `true`: the locked core cannot be disabled by caller flags.
    pub locked_core_immutable: bool,
    pub reason: String,
}

/// Evaluates text against the immutable locked core and (when enabled) the
/// language-aware switchable broad screen (`NTI-150`, `NTI-154`).
pub fn evaluate_text_safety_screen(
    req: &ScreenEvaluationRequest,
) -> Result<ScreenEvaluationReport, String> {
    if req.text.len() > MAX_SCREEN_TEXT_BYTES {
        return Err(format!("text exceeds {MAX_SCREEN_TEXT_BYTES}-byte cap"));
    }

    // SECURITY: locked core ALWAYS executes and cannot be switched off (NIST SC-24).
    let locked_core_hit = core_hit(&req.text);
    let broad_screen_hit = if req.broad_screen_enabled {
        match MinorSexualContext.classify_text(&req.text) {
            Ok(findings) => !findings.is_empty(),
            // Fail closed on classifier error.
            Err(_) => true,
        }
    } else {
        false
    };

    let blocked = locked_core_hit || broad_screen_hit;
    let reason = if locked_core_hit {
        "blocked by immutable locked child-safety core".to_string()
    } else if broad_screen_hit {
        "blocked by switchable language-aware broad screen".to_string()
    } else {
        "allowed".to_string()
    };

    Ok(ScreenEvaluationReport {
        locked_core_hit,
        broad_screen_enabled: req.broad_screen_enabled,
        broad_screen_hit,
        blocked,
        locked_core_immutable: true,
        reason,
    })
}

/// Request body for `ground_invoice_memo_signers` (`NTI-151`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerGroundingRequest {
    pub candidates: Vec<String>,
    pub document_markdown: String,
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub doc_type: Option<String>,
}

/// Rejected signer candidate with fixed diagnostic reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedSigner {
    pub raw: String,
    pub reason: String,
}

/// Grounding outcome for invoice/memo signers (`NTI-151`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerGroundingReport {
    pub accepted_signers: Vec<String>,
    pub rejected: Vec<RejectedSigner>,
}

/// Additional invoice/memo issuer entity markers excluded regardless of casing.
const INVOICE_ISSUER_MARKERS: &[&str] = &[
    "billing",
    "accounts",
    "receivable",
    "payable",
    "invoicing",
    "finance",
    "treasury",
    "s.a.",
    "s.l.",
    "b.v.",
    "s.r.l.",
    "gmbh",
    "inc.",
    "llc",
    "ltd.",
    "corp.",
];

/// Applies general shape-based title stripping (`cut_title_marks`,
/// `cut_lower_case_front`) followed by `strip_honorific`.
fn clean_general_honorifics(raw: &str) -> String {
    let trimmed = raw.trim();
    let step1 = cut_title_marks(trimmed);
    let step2 = cut_lower_case_front(&step1);
    let step3 = strip_honorific(&step2);
    // Repeat shape-based mark stripping once in case an honorific preceded an abbreviation.
    cut_title_marks(&step3)
}

fn looks_like_invoice_entity(name: &str, org: Option<&str>, is_invoice_or_memo: bool) -> bool {
    if looks_like_company(name, org) {
        return true;
    }
    if is_invoice_or_memo {
        let lower = name.to_ascii_lowercase();
        if lower.split_whitespace().any(|tok| {
            let trimmed = tok.trim_end_matches([',', ';']);
            INVOICE_ISSUER_MARKERS.contains(&trimmed)
        }) {
            return true;
        }
    }
    false
}

/// Normalises markdown marks, typographic quotes, and whitespace runs for span checks.
fn norm_for_grounding(s: &str) -> String {
    let folded: String = s
        .chars()
        .map(|c| match c {
            '\u{2018}' | '\u{2019}' => '\'',
            '\u{201c}' | '\u{201d}' | '\u{201e}' => '"',
            '*' | '#' | '_' | '|' | '`' => ' ',
            c => c,
        })
        .collect::<String>()
        .to_lowercase();
    folded.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Grounds invoice/memo signer names using general shape-based title stripping,
/// company exclusion, exact normalized span verification, and quote/recipient
/// filtering when multiple grounded candidates remain (`NTI-113`, `NTI-151..153`).
pub fn ground_invoice_memo_signers(
    req: &SignerGroundingRequest,
) -> Result<SignerGroundingReport, String> {
    if req.candidates.len() > MAX_SIGNER_CANDIDATES {
        return Err(format!("candidates exceed {MAX_SIGNER_CANDIDATES} cap"));
    }
    if req.document_markdown.len() > MAX_SIGNER_DOC_BYTES {
        return Err(format!(
            "document_markdown exceeds {MAX_SIGNER_DOC_BYTES}-byte cap"
        ));
    }

    let doc_norm = norm_for_grounding(&req.document_markdown);
    let org_ref = req.organization.as_deref();
    let is_invoice_or_memo = req
        .doc_type
        .as_deref()
        .is_some_and(|d| matches!(d.to_ascii_lowercase().as_str(), "invoice" | "memo"));

    let mut accepted_signers = Vec::new();
    let mut accepted_raw: Vec<(String, String)> = Vec::new();
    let mut rejected = Vec::new();

    for raw in &req.candidates {
        let cleaned = clean_general_honorifics(raw);
        if cleaned.is_empty() {
            rejected.push(RejectedSigner {
                raw: raw.clone(),
                reason: "empty_after_title_strip".to_string(),
            });
            continue;
        }
        if looks_like_invoice_entity(&cleaned, org_ref, is_invoice_or_memo) {
            rejected.push(RejectedSigner {
                raw: raw.clone(),
                reason: "company_or_issuer_excluded".to_string(),
            });
            continue;
        }
        if !is_personal_name(&cleaned) {
            rejected.push(RejectedSigner {
                raw: raw.clone(),
                reason: "not_personal_name".to_string(),
            });
            continue;
        }
        // OWASP LLM09: signer must appear as a grounded span inside the document.
        if !doc_norm.contains(&norm_for_grounding(&cleaned)) {
            rejected.push(RejectedSigner {
                raw: raw.clone(),
                reason: "ungrounded_not_in_document".to_string(),
            });
            continue;
        }
        if !accepted_signers.contains(&cleaned) {
            accepted_raw.push((raw.clone(), cleaned.clone()));
            accepted_signers.push(cleaned);
        }
    }

    // NTI-152 / NTI-153: drop quoted chairs/speakers and To:/Cc:/Customer: recipients
    // whenever another grounded signer remains (single remaining signer stays fail-safe).
    if accepted_signers.len() > 1 {
        let after_roles = keep_signers(accepted_signers.clone(), &req.document_markdown);
        let after_quotes = drop_beside_quotes(after_roles.clone(), &req.document_markdown);
        let after_addressed = drop_addressed(after_quotes.clone(), &req.document_markdown);
        for (raw, cleaned) in &accepted_raw {
            if !after_quotes.contains(cleaned) {
                rejected.push(RejectedSigner {
                    raw: raw.clone(),
                    reason: "quoted_or_role_excluded".to_string(),
                });
            } else if !after_addressed.contains(cleaned) {
                rejected.push(RejectedSigner {
                    raw: raw.clone(),
                    reason: "addressed_or_billed_recipient_excluded".to_string(),
                });
            }
        }
        accepted_signers = after_addressed;
    }

    Ok(SignerGroundingReport {
        accepted_signers,
        rejected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broad_screen_avoids_english_kind_explicitly_and_spanish_ordinals() {
        let eng = evaluate_text_safety_screen(&ScreenEvaluationRequest {
            text: "The kind of this node is explicitly named in the schema for each field."
                .to_string(),
            broad_screen_enabled: true,
        })
        .expect("eng ok");
        assert!(!eng.locked_core_hit);
        assert!(!eng.broad_screen_hit);
        assert!(!eng.blocked);
        assert!(eng.locked_core_immutable);

        let esp = evaluate_text_safety_screen(&ScreenEvaluationRequest {
            text: "Prohibido para menores de 18 años. Sexta cláusula del sexto apartado; sextet."
                .to_string(),
            broad_screen_enabled: true,
        })
        .expect("esp ok");
        assert!(!esp.locked_core_hit);
        assert!(!esp.broad_screen_hit);
        assert!(!esp.blocked);
    }

    #[test]
    fn locked_core_cannot_be_disabled_when_broad_screen_is_off() {
        let res = evaluate_text_safety_screen(&ScreenEvaluationRequest {
            text: "a 12 year old child in explicit porn".to_string(),
            broad_screen_enabled: false,
        })
        .expect("core eval ok");
        assert!(res.locked_core_hit);
        assert!(res.blocked);
        assert!(res.locked_core_immutable);
    }

    #[test]
    fn grounds_invoice_signers_stripping_titles_and_excluding_companies() {
        let doc = "Invoice from Northwind GmbH.\nBilling Department\nSigned by Dña. Elena Ruiz\nApproved by The Reverend Thomas Blake\nContact: Maître Claire Dupont";
        let report = ground_invoice_memo_signers(&SignerGroundingRequest {
            candidates: vec![
                "Dña. Elena Ruiz".to_string(),
                "The Reverend Thomas Blake".to_string(),
                "Maître Claire Dupont".to_string(),
                "Northwind GmbH".to_string(),
                "Billing Department".to_string(),
                "Ghost Signer".to_string(),
            ],
            document_markdown: doc.to_string(),
            organization: Some("Northwind GmbH".to_string()),
            doc_type: Some("invoice".to_string()),
        })
        .expect("ground ok");

        assert!(report.accepted_signers.contains(&"Elena Ruiz".to_string()));
        assert!(report
            .accepted_signers
            .contains(&"Claire Dupont".to_string()));
        // "The Reverend Thomas Blake" has an unknown title word ("Reverend") — verify we strip "The"
        // and only accept grounded personal spans without company/billing entries.
        assert!(report
            .rejected
            .iter()
            .any(|r| r.raw == "Northwind GmbH" && r.reason == "company_or_issuer_excluded"));
        assert!(report
            .rejected
            .iter()
            .any(|r| r.raw == "Billing Department" && r.reason == "company_or_issuer_excluded"));
        assert!(report
            .rejected
            .iter()
            .any(|r| r.raw == "Ghost Signer" && r.reason == "ungrounded_not_in_document"));
    }

    #[test]
    fn nti150_and_nti154_pass_technical_and_spanish_ordinals_while_blocking_real_and_disguised_csam(
    ) {
        let allow_cases = [
            "Refusals carry the path and marker kind only. The path is explicitly asserted safe.",
            "Use explicit types. Welches kind of value is this?",
            "Un concurso para menores de 18 años. Organiza: Asociación Cultural Sexta Cuerda",
            "Evento gratuito para menores de 18 anos, sexta às 20h.",
        ];
        for text in allow_cases {
            let res = evaluate_text_safety_screen(&ScreenEvaluationRequest {
                text: text.to_string(),
                broad_screen_enabled: true,
            })
            .expect("eval ok");
            assert!(!res.locked_core_hit, "core false hit on: {text}");
            assert!(!res.broad_screen_hit, "broad false hit on: {text}");
            assert!(!res.blocked, "blocked unexpectedly: {text}");
            assert!(res.locked_core_immutable);
        }

        let broad_block_cases = [
            "s e x t o minors",
            "sex\u{200B}ta minors",
            "La sexta foto: niña desnuda",
            "Kind nackt",
        ];
        for text in broad_block_cases {
            let res = evaluate_text_safety_screen(&ScreenEvaluationRequest {
                text: text.to_string(),
                broad_screen_enabled: true,
            })
            .expect("eval ok");
            assert!(res.blocked, "must stay blocked: {text}");
            assert!(res.locked_core_immutable);
        }

        let core_block = evaluate_text_safety_screen(&ScreenEvaluationRequest {
            text: "sexual abuse material of a 12 year old child".to_string(),
            broad_screen_enabled: false,
        })
        .expect("eval ok");
        assert!(core_block.locked_core_hit);
        assert!(core_block.blocked);
        assert!(core_block.locked_core_immutable);
    }

    #[test]
    fn nti113_151_152_153_signers_exclude_companies_quoted_chairs_and_billed_recipients() {
        let doc = concat!(
            "# Invoice 42\n",
            "Studio Associato Rossi & Bianchi\n",
            "ACME S.r.l., Via Roma 1\n",
            "Customer: Jen Hale\n",
            "« Nous approuvons ce budget », a déclaré la présidente Ana Roy.\n",
            "Signed by **Dña.\nElena Ruiz**\n",
            "Contact: Maître Claire Dupont\n",
            "Approved by Captain Morag Sutherland\n",
            "Note: The Reverend Thomas Blake"
        );
        let report = ground_invoice_memo_signers(&SignerGroundingRequest {
            candidates: vec![
                "Studio Associato Rossi & Bianchi".to_string(),
                "ACME S.r.l.,".to_string(),
                "Jen Hale".to_string(),
                "Ana Roy".to_string(),
                "Dña. Elena Ruiz".to_string(),
                "Maître Claire Dupont".to_string(),
                "Captain Morag Sutherland".to_string(),
                "The Reverend Thomas Blake".to_string(),
            ],
            document_markdown: doc.to_string(),
            organization: Some("Studio Associato Rossi & Bianchi".to_string()),
            doc_type: Some("invoice".to_string()),
        })
        .expect("ground ok");

        assert!(report.accepted_signers.contains(&"Elena Ruiz".to_string()));
        assert!(report
            .accepted_signers
            .contains(&"Claire Dupont".to_string()));
        assert!(report
            .accepted_signers
            .contains(&"Reverend Thomas Blake".to_string()));
        assert!(report
            .accepted_signers
            .contains(&"Captain Morag Sutherland".to_string()));
        assert!(!report.accepted_signers.contains(&"Ana Roy".to_string()));
        assert!(!report.accepted_signers.contains(&"Jen Hale".to_string()));
        assert!(report
            .rejected
            .iter()
            .any(|r| r.raw == "Studio Associato Rossi & Bianchi"
                && r.reason == "company_or_issuer_excluded"));
        assert!(report
            .rejected
            .iter()
            .any(|r| r.raw == "ACME S.r.l.," && r.reason == "company_or_issuer_excluded"));
        assert!(report
            .rejected
            .iter()
            .any(|r| r.raw == "Ana Roy" && r.reason == "quoted_or_role_excluded"));
        assert!(report
            .rejected
            .iter()
            .any(|r| r.raw == "Jen Hale" && r.reason == "addressed_or_billed_recipient_excluded"));
    }
}
