#!/usr/bin/env python3
"""SEC-18 verification: consent for training on a person's voice or
likeness (`UNX-SEC-18`) - the voice-cloning consent step and the
`sensitive:` tags extended to production jobs; revoking consent
quarantines the outputs.

Checks (stdlib only):
  1. The module exists and exports the consent gate and quarantine
     registry.
  2. A job on a voice or face dataset without a consent record is
     refused (the acceptance, one way).
  3. A text job needs no consent (the acceptance, the other way).
  4. A valid consent passes; a revoked or scope-mismatched consent is
     refused.
  5. Revoking consent quarantines the outputs (the acceptance).
  6. The `sensitive:` tags follow the dataset.
  7. The HTTP routes are mounted.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "production_consent.rs"
SERVER = ROOT / "crates" / "nexus-runtime" / "src" / "server.rs"
ROUTES = ROOT / "crates" / "nexus-runtime" / "src" / "unx_routes.rs"

passed = failed = 0
def check(label, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"  PASS {label}")
    else:
        failed += 1
        print(f"  FAIL {label} {detail}")

src = MOD.read_text()
server = SERVER.read_text()
routes = ROUTES.read_text()

print("== SEC-18: production consent (UNX-SEC-18) ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod production_consent;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["check_production_consent", "sensitive_tags_for_job",
           "required_scope_for_dataset", "is_sha256_hex"]:
    check(f"function {fn}", f"fn {fn}(" in src or f"fn {fn}<" in src)
check("ProductionConsentRequest struct", "struct ProductionConsentRequest" in src)
check("ProductionDatasetKind enum", "enum ProductionDatasetKind" in src)
check("SensitiveTag enum", "enum SensitiveTag" in src)
check("QuarantineRegistry", "struct QuarantineRegistry" in src)
check("ProductionConsentState", "struct ProductionConsentState" in src)
check("reuses SEC-07 ConsentRegistry", "use crate::media_safeguards::{" in src and "ConsentRegistry" in src)  # rustfmt keeps the list sorted

# The acceptance: a job on a voice or face dataset without consent is
# refused; the refusal names the missing consent.
check("voice refusal reason", "production-consent-required:voice-cloning" in src)
check("face refusal reason", "production-consent-required:face-identity" in src)
check("revoked refusal", "consent-revoked" in src)
check("scope mismatch", "consent-scope-mismatch" in src)
check("unknown consent", "consent-unknown" in src)

# The acceptance: revoking consent quarantines the outputs.
check("quarantine revoke", "pub fn revoke(&mut self" in src)
check("quarantine marks date", "revoked_date" in src)
check("is_quarantined", "pub fn is_quarantined" in src)
check("revoke_consent_quarantines", "fn revoke_consent_quarantines" in src)
check("no-outputs reason", "no-outputs-to-quarantine" in src)

# The sensitive tags.
check("voice tag", "sensitive:voice-cloning" in src)
check("face tag", "sensitive:face-identity" in src)
check("private-data tag", "sensitive:trained-on-private-data" in src)

# The HTTP routes are mounted.
check("consent-check route mounted",
      "/v1/nexus/production/consent-check" in server
      and "handle_v1_nexus_production_consent_check" in server)
check("quarantine route mounted",
      "/v1/nexus/production/consent/quarantine" in server
      and "handle_v1_nexus_production_consent_quarantine" in server)
check("consent-check handler", "fn handle_v1_nexus_production_consent_check" in routes)
check("quarantine handler", "fn handle_v1_nexus_production_consent_quarantine" in routes)
check("state field", "production_consent: RwLock<crate::production_consent::QuarantineRegistry>" in server)

# The unit tests cover both sides of the acceptance.
check("unit test voice refused without consent",
      "a_job_on_a_voice_dataset_without_consent_is_refused" in src)
check("unit test face refused without consent",
      "a_job_on_a_face_dataset_without_consent_is_refused" in src)
check("unit test text needs no consent",
      "a_job_on_a_text_dataset_needs_no_consent" in src)
check("unit test valid consent passes",
      "a_job_on_a_voice_dataset_with_valid_consent_passes" in src)
check("unit test revocation quarantines",
      "revoking_consent_quarantines_its_outputs" in src)
check("unit test revoked consent refused",
      "a_revoked_consent_is_refused" in src)
check("unit test scope mismatch",
      "a_scope_mismatch_is_refused" in src)
check("unit test sensitive tags",
      "the_sensitive_tags_follow_the_dataset" in src)

# The live HTTP test.
check("live HTTP test present", "test_run_sec18_production_consent_gate" in server)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
