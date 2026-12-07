## Security Audit Plan for `demo` Project

As the NEXUS security auditor, I will analyze the provided findings against the specified focus areas for Python: `subprocess` with `shell=True`, `pickle`/`marshal`/`yaml.load` on untrusted data, SQL built with f-strings, `tarfile`/`zipfile` extraction without path checks, `requests` with `verify=False`, and weak hashes.

### 1. What I looked at and what I did not

**What I looked at:**
I analyzed the provided SARIF report findings from the static analysis tools (Gitleaks, Semgrep, Bandit) across the Python source files (`settings.py`, `app.py`).

**What I did not look at:**
Since I only have the findings and not the actual source code content, I cannot perform deep manual code review for:
1.  **SQL Injection:** I have no evidence of SQL queries being constructed using f-strings.
2.  **Path Traversal/Extraction:** I have no evidence of `tarfile` or `zipfile` operations without path validation.
3.  **Insecure Requests:** I have no evidence of `requests` calls using `verify=False`.
4.  **Weak Hashes:** I have no evidence of weak password hashing algorithms being used.
5.  **Supply Chain Risks (General):** I have not checked for dependency vulnerabilities (e.g., using `pip audit` or checking `requirements.txt` against OSV/PyPA advisories).

The analysis is strictly limited to the specific vulnerabilities flagged by the tools provided.

### 2. Findings Table

| ID | Severity | CWE | OWASP Category | File:line | Evidence | Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| F1 | High | CWE-798 | A04:2021-Insecure Design | `settings.py:1` | Secret scan (gitleaks) detected `github-pat` in `settings.py`. | Remove secrets from source code; use environment variables or secret management systems. |
| F2 | High | CWE-78 | A03:2021-Injection | `app.py:4` | `subprocess.call` used with `shell=True`. | Change `shell=True` to `shell=False` and pass commands as a list of arguments. |
| F3 | High | CWE-502 | A08:2021-Software and Data Integrity Failures | `app.py:7` | Use of `pickle` for deserialization on untrusted data. | Replace `pickle` with safer serialization formats like JSON. |
| F4 | Medium | CWE-502 | A08:2021-Software and Data Integrity Failures | `app.py:7` | Bandit warning regarding `pickle` and modules that wrap it. | Address F3 (replace `pickle`). |
| F5 | Low | CWE-259 | A07:2021-Identification and Authentication Failures | `settings.py:1` | Possible hardcoded password: `'ghp_REDACTED'`. | Remove hardcoded credentials; use secure configuration management. |

### 3. Next Steps and Confirmation Checks

The priority is to address the high-severity injection and deserialization risks immediately.

**Step 1: Address Secret Management (F1, F5)**
*   **Action:** Remove hardcoded secrets (`github-pat`) and passwords from `settings.py`.
*   **Confirmation Check:** Run `gitleaks` again to ensure no secrets remain.

**Step 2: Address Command Injection (F2)**
*   **Action:** Modify the `subprocess.call` usage in `app.py` to use `shell=False` and pass arguments as a list.
*   **Confirmation Check:** Run Semgrep/Bandit again to confirm the `subprocess-shell-true` error is resolved.

**Step 3: Address Insecure Deserialization (F3, F4)**
*   **Action:** Replace `pickle.load