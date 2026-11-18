#!/usr/bin/env python3
"""
@file __init__.py
@description Package initialization for the NEXUS Engine Opaque-Box End-to-End (E2E) Test Suite.
@author NEXUS Engine E2E Testing Track
@security Opaque-box test suite enforcing scratch directory isolation and zero credential leakage.
@compliance NIST SP 800-218 SSDF PW.8, NIST SP 800-53 Rev. 5 SA-11, OWASP ASVS L2 V1/V14, DISA STIG
@cwe CWE-20, CWE-89, CWE-200, CWE-400, CWE-798

Purpose:
    Marks `/home/antigravity/Shatoshinakamoto/nexus-engine/tests/e2e` as a Python package
    containing the unified E2E test harness (`harness.py`), CLI runner (`run_e2e.py`),
    and Tier 1–4 test modules (`tier1_*.py`, `tier2_*.py`, `tier3_*.py`, `tier4_*.py`).

Inputs / Outputs / Trust Boundaries:
    - Exposes test registration primitives from `harness.py`.
    - All runtime artifacts are confined strictly to `/home/antigravity/.gemini/jetski/scratch/e2e_runs/`.

Security Controls:
    - SECURITY: Enforces opaque-box boundary isolation and scratch directory containment (CWE-22, CWE-200).
"""

from .harness import (
    ALL_FEATURES,
    CORE_TABLES,
    E2ETestContext,
    FTS_TABLES,
    ProxyInstance,
    REPO_ROOT,
    SCRATCH_BASE,
    SqliteVerifier,
    TEST_REGISTRY,
    TestCaseSpec,
    build_20_mcp_tools_fixture,
    build_synthetic_gguf,
    build_synthetic_safetensors,
    compute_deterministic_embedding,
    e2e_test,
)

__all__ = [
    "ALL_FEATURES",
    "CORE_TABLES",
    "E2ETestContext",
    "FTS_TABLES",
    "ProxyInstance",
    "REPO_ROOT",
    "SCRATCH_BASE",
    "SqliteVerifier",
    "TEST_REGISTRY",
    "TestCaseSpec",
    "build_20_mcp_tools_fixture",
    "build_synthetic_gguf",
    "build_synthetic_safetensors",
    "compute_deterministic_embedding",
    "e2e_test",
]
