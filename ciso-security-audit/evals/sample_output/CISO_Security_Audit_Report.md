# CISO Security Audit Report — vuln-webapp (Eval Case 1)
**Date:** 2026-12-10 | **Classification:** Confidential | **Overall Risk Rating:** **Critical (Incomplete Coverage)**

---

## 1. Executive Summary
- **Overall Risk Rating:** **Critical (Incomplete Coverage)** (5 total findings)
- **Top Risks (Business Language):**
  1. **SQL Injection in /login** (Critical): Full database exfiltration, authentication bypass, and regulatory breach notification liability.
  2. **Hardcoded AWS Access Key in Source Code** (Critical): Unauthorized AWS resource access, data exfiltration, and cloud billing abuse.
  3. **Insecure Direct Object Reference (IDOR) in /orders/<order_id>** (High): Unauthorized disclosure of customer transaction data and privacy violations.
  4. **Stored Cross-Site Scripting (XSS) in /comments** (High): Session hijacking, account takeover, and client-side malware delivery.
  5. **Missing Rate Limiting on Authentication & Comment Endpoints** (Medium): Account compromise risk and service availability degradation.
- **Key Strengths:** Parameterized SQL query used in /orders/<order_id> and /comments INSERT
- **What We Need from Leadership:**
  - Authorize immediate rotation of exposed credentials and deployment of a centralized secrets manager.
  - Allocate immediate engineering sprint capacity to remediate 4 Critical/High finding(s).
  - Approve installation of missing security scanners and scoping for unassessed domains/runtime pentesting.

## 2. Scope, Methodology & Coverage Gaps
- **Target:** `evals/samples/vuln-webapp`
- **Detected Stack:** Languages: Python | Cloud/IaC: None | AI/LLM: No
- Static, read-only code and configuration review only; no runtime/DAST, load testing, or live cloud console access.
- **Missing or Failed Scanners:**
  - `semgrep` (not_installed) — install/fix: `pip install semgrep`
  - `bandit` (not_installed) — install/fix: `pip install bandit`
  - `gitleaks` (not_installed) — install/fix: `brew install gitleaks (or trufflehog)`

## 3. Risk Heatmap (Likelihood × Business Impact)
| Likelihood \ Impact | 1 (Negligible) | 2 (Minor) | 3 (Moderate) | 4 (Major) | 5 (Catastrophic) |
|---|---|---|---|---|---|
| **5 (Almost Certain)** | — | — | — | — | CISO-2026-001, CISO-2026-002 |
| **4 (Likely)** | — | — | — | CISO-2026-003, CISO-2026-004 | — |
| **3 (Possible)** | — | — | CISO-2026-005 | — | — |
| **2 (Unlikely)** | — | — | — | — | — |
| **1 (Rare)** | — | — | — | — | — |

## 4. Security Posture Scorecard
| Domain | Score | Justification |
|---|---|---|
| Threats | 3/5 | 1 Moderate finding(s) (max score 9). |
| AppSec | 1/5 | 3 finding(s) including Critical risk (max score 25). |
| AI | N/A | Domain not applicable to target stack. |
| BlueTeam | 4/5 | Assessed via manual/static review with 0 findings (verify runtime/process controls). |
| RedTeam | 4/5 | Assessed via manual/static review with 0 findings (verify runtime/process controls). |
| Cloud | N/A | Domain not applicable to target stack. |
| SupplyChain | 1/5 | 1 finding(s) including Critical risk (max score 25). |
| GRC | 4/5 | Assessed via manual/static review with 0 findings (verify runtime/process controls). |

## 5. Detailed Findings (Ordered by Risk Score)

### CISO-2026-001 — SQL Injection in /login (Critical, Risk Score: 25)
- **Domain:** AppSec | **CVSS v4.0:** 9.3 | **Likelihood:** 5/5 | **Business Impact:** 5/5
- **Status:** Confirmed | **Source:** manual | **Owner:** Backend Engineering | **Effort:** S
- **Score Rationale:** Unauthenticated internet-facing login endpoint allowing arbitrary SQL execution.
- **Evidence:**
  - `app.py:12` — `conn.execute(f"SELECT id, username, role FROM users WHERE username = '{username}'")`
- **Attack Scenario:** Unauthenticated attacker sends {"username": "' OR '1'='1"} to bypass authentication or dump user records.
- **Business Impact:** Full database exfiltration, authentication bypass, and regulatory breach notification liability.
- **Remediation:** Use parameterized queries: conn.execute("SELECT id, username, role FROM users WHERE username = ?", (username,)).
- **Mappings:** OWASP: `A05:2025` | CWE: `CWE-89` | MITRE ATT&CK: `T1190` | NIST CSF: `PR.DS` | ISO 27001: `A.8.28`

### CISO-2026-002 — Hardcoded AWS Access Key in Source Code (Critical, Risk Score: 25)
- **Domain:** SupplyChain | **CVSS v4.0:** 9.1 | **Likelihood:** 5/5 | **Business Impact:** 5/5
- **Status:** Confirmed | **Source:** manual | **Owner:** Platform / DevOps | **Effort:** S
- **Score Rationale:** Long-lived cloud IAM credential committed directly in repository source.
- **Evidence:**
  - `app.py:5` — `AWS_ACCESS_KEY_ID = "AKIA**** (AWS Access Key)"`
- **Attack Scenario:** Anyone with source/git history access extracts the AWS key and accesses cloud storage or compute resources.
- **Business Impact:** Unauthorized AWS resource access, data exfiltration, and cloud billing abuse.
- **Remediation:** Revoke and rotate the key immediately; remove from git history and load via AWS Secrets Manager or IAM roles.
- **Mappings:** OWASP: `A07:2025` | CWE: `CWE-798` | MITRE ATT&CK: `T1552` | NIST CSF: `PR.DS` | ISO 27001: `A.8.12`

### CISO-2026-003 — Insecure Direct Object Reference (IDOR) in /orders/<order_id> (High, Risk Score: 16)
- **Domain:** AppSec | **CVSS v4.0:** 7.5 | **Likelihood:** 4/5 | **Business Impact:** 4/5
- **Status:** Confirmed | **Source:** manual | **Owner:** Backend Engineering | **Effort:** S
- **Score Rationale:** Unauthenticated endpoint returning arbitrary customer order records by ID.
- **Evidence:**
  - `app.py:19` — `conn.execute("SELECT id, user_id, total FROM orders WHERE id = ?", (order_id,))`
- **Attack Scenario:** Attacker enumerates sequential order_id values to retrieve other customers' order totals and user IDs.
- **Business Impact:** Unauthorized disclosure of customer transaction data and privacy violations.
- **Remediation:** Require authenticated session and enforce ownership filter: WHERE id = ? AND user_id = ?.
- **Mappings:** OWASP: `A01:2025` | CWE: `CWE-639` | MITRE ATT&CK: `T1078` | NIST CSF: `PR.AA` | ISO 27001: `A.8.3`

### CISO-2026-004 — Stored Cross-Site Scripting (XSS) in /comments (High, Risk Score: 16)
- **Domain:** AppSec | **CVSS v4.0:** 7.4 | **Likelihood:** 4/5 | **Business Impact:** 4/5
- **Status:** Confirmed | **Source:** manual | **Owner:** Backend / Frontend Engineering | **Effort:** S
- **Score Rationale:** User-submitted comments are persisted in SQLite and rendered unescaped to all visitors.
- **Evidence:**
  - `app.py:34` — `items = "".join(f"<div class='comment'>{r[0]}</div>" for r in rows)`
- **Attack Scenario:** Attacker posts <script> payload via POST /comments; every user visiting GET /comments executes attacker JS.
- **Business Impact:** Session hijacking, account takeover, and client-side malware delivery.
- **Remediation:** Escape output with markupsafe.escape(r[0]) and enforce a strict Content-Security-Policy (CSP).
- **Mappings:** OWASP: `A05:2025` | CWE: `CWE-79` | MITRE ATT&CK: `T1059` | NIST CSF: `PR.DS` | ISO 27001: `A.8.28`

### CISO-2026-005 — Missing Rate Limiting on Authentication & Comment Endpoints (Medium, Risk Score: 9)
- **Domain:** Threats | **CVSS v4.0:** 5.3 | **Likelihood:** 3/5 | **Business Impact:** 3/5
- **Status:** Confirmed | **Source:** manual | **Owner:** Platform / Backend | **Effort:** S
- **Evidence:**
  - `app.py:9` — `@app.route("/login", methods=["POST"])`
- **Attack Scenario:** Automated bots run credential stuffing against /login or flood /comments with spam payloads.
- **Business Impact:** Account compromise risk and service availability degradation.
- **Remediation:** Add Flask-Limiter or edge WAF rate limiting on all public routes.
- **Mappings:** OWASP: `A06:2025` | CWE: `CWE-770` | MITRE ATT&CK: `T1110` | NIST CSF: `PR.IR` | ISO 27001: `A.8.6`

## 6. Attack-Path Narratives
1. **Unauthenticated SQLi to Full Database Compromise** (CISO-2026-001): Attacker sends crafted JSON to POST /login -> bypasses authentication and reads/modifies SQLite database.
2. **Hardcoded AWS Key Exposure to Cloud Takeover** (CISO-2026-002): Actor with repository read access extracts AKIA**** from app.py:5 -> accesses AWS account resources.
3. **Stored XSS to Session Hijack & IDOR Data Exfiltration** (CISO-2026-003, CISO-2026-004): Attacker persists script payload via POST /comments -> executes in victim browser on GET /comments -> enumerates GET /orders/<id>.

## 7. Compliance Mapping Table
| Framework / Control | Status | Gap Summary | Finding IDs |
|---|---|---|---|
| PR.DS / A.8.28 / A05:2025 | Gap | SQL Injection in /login | CISO-2026-001 |
| PR.DS / A.8.12 / A07:2025 | Gap | Hardcoded AWS Access Key in Source Code | CISO-2026-002 |
| PR.AA / A.8.3 / A01:2025 | Gap | Insecure Direct Object Reference (IDOR) in /orders/<order_id> | CISO-2026-003 |
| PR.DS / A.8.28 / A05:2025 | Gap | Stored Cross-Site Scripting (XSS) in /comments | CISO-2026-004 |
| PR.IR / A.8.6 / A06:2025 | Gap | Missing Rate Limiting on Authentication & Comment Endpoints | CISO-2026-005 |

## 8. MITRE ATT&CK Coverage Summary
| Tactic | Observed Exposure (Finding IDs) | Detection / Defense Status |
|---|---|---|
| Initial Access (TA0001) | CISO-2026-001 | Assessed (see BlueTeam scorecard) |
| Credential Access (TA0006) | CISO-2026-002, CISO-2026-005 | Assessed (see BlueTeam scorecard) |
| Initial Access / Persistence (TA0001/TA0003) | CISO-2026-003 | Assessed (see BlueTeam scorecard) |
| Execution (TA0002) | CISO-2026-004 | Assessed (see BlueTeam scorecard) |

## 9. Remediation Roadmap
- **0–30 Days (Critical Fixes & Quick Wins):** CISO-2026-001, CISO-2026-002, CISO-2026-003, CISO-2026-004
- **31–90 Days (Medium Priorities):** CISO-2026-005
- **90+ Days (Low / Strategic Initiatives):** Address coverage gaps & continuous security automation

## 10. Appendix — Scanners, Versions & Commands Run
| Tool | Status | Version | Exit Code | Command |
|---|---|---|---|---|
| semgrep | skipped | not installed | -1 | semgrep --config p/owasp-top-ten --config p/secrets --json evals/samples/vuln-webapp |
| bandit | skipped | not installed | -1 | bandit -r evals/samples/vuln-webapp -f json |
| gitleaks | skipped | not installed | -1 | gitleaks detect --redact --source evals/samples/vuln-webapp |

- **Raw Output Location:** `audit-output/raw`
- **Risk Register CSV:** `audit-output/risk_register.csv`
