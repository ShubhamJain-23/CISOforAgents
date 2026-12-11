# CISO Security Audit Report — vuln-webapp (Eval Case 1)
**Date:** 2026-12-10 | **Skill Version:** `ciso-security-audit v2.1.0` | **Classification:** Confidential | **Overall Risk Rating:** **Critical (Incomplete Coverage)**

---

## 1. Executive Summary
- **Overall Risk Rating:** **Critical (Incomplete Coverage)** (5 total findings; 5 Confirmed, 0 Downgraded by verification)
- **Top Risks (Business Language):**
  1. **SQL Injection in /login** (Critical, Status: Confirmed): Full database exfiltration, authentication bypass, and regulatory breach notification liability.
  2. **Hardcoded AWS Access Key in Source Code** (Critical, Status: Confirmed): Unauthorized AWS resource access, data exfiltration, and cloud billing abuse.
  3. **Insecure Direct Object Reference (IDOR) in /orders/<order_id>** (High, Status: Confirmed): Unauthorized disclosure of customer transaction data and privacy violations.
  4. **Stored Cross-Site Scripting (XSS) in /comments** (High, Status: Confirmed): Session hijacking, account takeover, and client-side malware delivery.
  5. **Missing Rate Limiting on Authentication & Comment Endpoints** (Medium, Status: Confirmed): Account compromise risk and service availability degradation.
- **Key Strengths:** Parameterized SQL query used in /orders/<order_id> and /comments INSERT
- **What We Need from Leadership:**
  - Authorize immediate rotation of exposed credentials and deployment of a centralized secrets manager.
  - Allocate immediate engineering sprint capacity to remediate and retest 4 Critical/High finding(s).
  - Approve installation of missing scanners and scoping for unassessed modes (Dynamic/Infrastructure/Governance).

## 2. Scope, Assessment Modes & Coverage Gaps
- **Target:** `evals/samples/vuln-webapp`
- **Detected Stack:** Languages: Python | Cloud/IaC: None | AI/LLM: No

| Mode | Status |
|---|---|
| Static | Performed |
| Dynamic | Not Performed |
| Infrastructure | Not Applicable |
| AI Security | Not Applicable |
| Governance | Partial (Repo Only) |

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

## 4. Multi-Dimensional Security Posture Scorecard
| Domain | Findings (C/H/M/L) | Assessment Coverage | Control Effectiveness | Evidence Confidence | Status |
|---|---|---|---|---|---|
| Threats | C:0 H:0 M:1 L:0 | Manual Static Review | Partial Controls (Moderate Gaps) | High | Remediation Planned |
| AppSec | C:1 H:2 M:0 L:0 | Manual Static Review | Failing Controls (Critical/High Gaps) | High | Action Required |
| AI | C:0 H:0 M:0 L:0 | N/A | N/A | N/A | Not Applicable |
| BlueTeam | C:0 H:0 M:0 L:0 | Manual Static Review | No Static Gaps Observed (Runtime Not Verified) | Medium | Static Clean — Verify Runtime |
| RedTeam | C:0 H:0 M:0 L:0 | Manual Static Review | No Static Gaps Observed (Runtime Not Verified) | Medium | Static Clean — Verify Runtime |
| Cloud | C:0 H:0 M:0 L:0 | N/A | N/A | N/A | Not Applicable |
| SupplyChain | C:1 H:0 M:0 L:0 | Manual Static Review | Failing Controls (Critical/High Gaps) | High | Action Required |
| GRC | C:0 H:0 M:0 L:0 | Manual Static Review | No Static Gaps Observed (Runtime Not Verified) | Medium | Static Clean — Verify Runtime |

## 5. Detailed Findings (Ordered by Risk Score)

### CISO-2026-001 — SQL Injection in /login (Critical, Risk Score: 25)
- **Domain:** AppSec | **CVSS v4.0:** 9.1 (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N`)
- **Business Risk:** Likelihood 5/5 × Impact 5/5 = 25 | **Exploitability:** Reachability `confirmed`, Exposure `internet`
- **Status:** Confirmed | **Remediation Lifecycle:** Open | **Source:** manual | **Owner:** Backend Engineering | **Effort:** S
- **Score Rationale:** Unauthenticated internet-facing login endpoint allowing arbitrary SQL execution.
- **Evidence:**
  - `app.py:12` — `conn.execute(f"SELECT id, username, role FROM users WHERE username = '{username}'")`
- **Attack Scenario:** Unauthenticated attacker sends {"username": "' OR '1'='1"} to bypass authentication or dump user records.
- **Business Impact:** Full database exfiltration, authentication bypass, and regulatory breach notification liability.
- **Remediation:** Use parameterized queries: conn.execute("SELECT id, username, role FROM users WHERE username = ?", (username,)).
- **Mappings:** OWASP: `A05:2025` | CWE: `CWE-89` | MITRE ATT&CK: `T1190` | NIST CSF: `PR.DS` | ISO 27001: `A.8.28` (Confidence: High)

### CISO-2026-002 — Hardcoded AWS Access Key in Source Code (Critical, Risk Score: 25)
- **Domain:** SupplyChain | **CVSS v4.0:** 9.3 (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N`)
- **Business Risk:** Likelihood 5/5 × Impact 5/5 = 25 | **Exploitability:** Reachability `confirmed`, Exposure `internal`
- **Status:** Confirmed | **Remediation Lifecycle:** Open | **Source:** manual | **Owner:** Platform / DevOps | **Effort:** S
- **Score Rationale:** Long-lived cloud IAM credential committed directly in repository source.
- **Evidence:**
  - `app.py:5` — `AWS_ACCESS_KEY_ID = "AKIA**** (AWS Access Key)"`
- **Attack Scenario:** Anyone with source/git history access extracts the AWS key and accesses cloud storage or compute resources.
- **Business Impact:** Unauthorized AWS resource access, data exfiltration, and cloud billing abuse.
- **Remediation:** Revoke and rotate the key immediately; remove from git history and load via AWS Secrets Manager or IAM roles.
- **Mappings:** OWASP: `A07:2025` | CWE: `CWE-798` | MITRE ATT&CK: `T1552.001` | NIST CSF: `PR.DS` | ISO 27001: `A.8.12` (Confidence: High)

### CISO-2026-003 — Insecure Direct Object Reference (IDOR) in /orders/<order_id> (High, Risk Score: 16)
- **Domain:** AppSec | **CVSS v4.0:** 8.6 (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`)
- **Business Risk:** Likelihood 4/5 × Impact 4/5 = 16 | **Exploitability:** Reachability `confirmed`, Exposure `internet`
- **Status:** Confirmed | **Remediation Lifecycle:** Open | **Source:** manual | **Owner:** Backend Engineering | **Effort:** S
- **Score Rationale:** Unauthenticated endpoint returning arbitrary customer order records by ID.
- **Evidence:**
  - `app.py:19` — `conn.execute("SELECT id, user_id, total FROM orders WHERE id = ?", (order_id,))`
- **Attack Scenario:** Attacker enumerates sequential order_id values to retrieve other customers' order totals and user IDs.
- **Business Impact:** Unauthorized disclosure of customer transaction data and privacy violations.
- **Remediation:** Require authenticated session and enforce ownership filter: WHERE id = ? AND user_id = ?.
- **Mappings:** OWASP: `A01:2025` | CWE: `CWE-639` | MITRE ATT&CK: `T1078` | NIST CSF: `PR.AA` | ISO 27001: `A.8.3` (Confidence: High)

### CISO-2026-004 — Stored Cross-Site Scripting (XSS) in /comments (High, Risk Score: 16)
- **Domain:** AppSec | **CVSS v4.0:** 7.2 (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N`)
- **Business Risk:** Likelihood 4/5 × Impact 4/5 = 16 | **Exploitability:** Reachability `confirmed`, Exposure `internet`
- **Status:** Confirmed | **Remediation Lifecycle:** Open | **Source:** manual | **Owner:** Backend / Frontend Engineering | **Effort:** S
- **Score Rationale:** User-submitted comments are persisted in SQLite and rendered unescaped to all visitors.
- **Evidence:**
  - `app.py:34` — `items = "".join(f"<div class='comment'>{r[0]}</div>" for r in rows)`
- **Attack Scenario:** Attacker posts <script> payload via POST /comments; every user visiting GET /comments executes attacker JS.
- **Business Impact:** Session hijacking, account takeover, and client-side malware delivery.
- **Remediation:** Escape output with markupsafe.escape(r[0]) and enforce a strict Content-Security-Policy (CSP).
- **Mappings:** OWASP: `A05:2025` | CWE: `CWE-79` | MITRE ATT&CK: `T1059.007` | NIST CSF: `PR.DS` | ISO 27001: `A.8.28` (Confidence: High)

### CISO-2026-005 — Missing Rate Limiting on Authentication & Comment Endpoints (Medium, Risk Score: 9)
- **Domain:** Threats | **CVSS v4.0:** 6.9 (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N`)
- **Business Risk:** Likelihood 3/5 × Impact 3/5 = 9 | **Exploitability:** Reachability `confirmed`, Exposure `internet`
- **Status:** Confirmed | **Remediation Lifecycle:** Open | **Source:** manual | **Owner:** Platform / Backend | **Effort:** S
- **Evidence:**
  - `app.py:9` — `@app.route("/login", methods=["POST"])`
- **Attack Scenario:** Automated bots run credential stuffing against /login or flood /comments with spam payloads.
- **Business Impact:** Account compromise risk and service availability degradation.
- **Remediation:** Add Flask-Limiter or edge WAF rate limiting on all public routes.
- **Mappings:** OWASP: `A06:2025` | CWE: `CWE-770` | MITRE ATT&CK: `T1110` | NIST CSF: `PR.IR` | ISO 27001: `A.8.6` (Confidence: High)

## 6. Evidence-Backed Attack-Path Narratives
### Chain 1: Unauthenticated SQLi to Database Exfiltration — **[Confirmed]**
- **Linked Findings:** CISO-2026-001
- **Summary:** POST /login accepts unauthenticated JSON username and interpolates directly into SQLite query.
| Step | Source Finding | Preconditions | Trust Boundary Crossed | Attacker Privileges | Expected Impact |
|---|---|---|---|---|---|
| 1 | CISO-2026-001 | Network reachability to POST /login | Unauthenticated Client -> SQLite Database | Unauthenticated | Read/modify user records and bypass authentication |

### Chain 2: Stored XSS to Authenticated Order Enumeration (IDOR) — **[Confirmed]**
- **Linked Findings:** CISO-2026-003, CISO-2026-004
- **Summary:** Attacker stores unsanitized script via POST /comments; victim executes JS on GET /comments and exposes /orders/<id>.
| Step | Source Finding | Preconditions | Trust Boundary Crossed | Attacker Privileges | Expected Impact |
|---|---|---|---|---|---|
| 1 | CISO-2026-004 | POST /comments open to unauthenticated/user input | Untrusted Input -> Victim Browser DOM | Unauthenticated | Arbitrary JavaScript execution in victim session |
| 2 | CISO-2026-003 | Sequential order_id values on GET /orders/<order_id> | User Session -> Other Customers' Order Records | Unauthenticated / Any User | Cross-customer order disclosure |

## 7. Compliance Mapping Table
| Framework / Control | Status | Gap Summary | Mapping Confidence | Finding IDs |
|---|---|---|---|---|
| PR.DS / A.8.28 / A05:2025 | Gap | SQL Injection in /login | High | CISO-2026-001 |
| PR.DS / A.8.12 / A07:2025 | Gap | Hardcoded AWS Access Key in Source Code | High | CISO-2026-002 |
| PR.AA / A.8.3 / A01:2025 | Gap | Insecure Direct Object Reference (IDOR) in /orders/<order_id> | High | CISO-2026-003 |
| PR.DS / A.8.28 / A05:2025 | Gap | Stored Cross-Site Scripting (XSS) in /comments | High | CISO-2026-004 |
| PR.IR / A.8.6 / A06:2025 | Gap | Missing Rate Limiting on Authentication & Comment Endpoints | High | CISO-2026-005 |

## 8. MITRE ATT&CK / ATLAS Coverage Summary
| Tactic | Observed Exposure (Finding IDs) | Detection / Defense Status |
|---|---|---|
| Initial Access (TA0001) | CISO-2026-001 | Manual Static Review |
| Credential Access (TA0006) | CISO-2026-002, CISO-2026-005 | Manual Static Review |
| Initial Access / Persistence (TA0001/TA0003) | CISO-2026-003 | Manual Static Review |
| Execution (TA0002) | CISO-2026-004 | Manual Static Review |

## 9. Remediation & Retest Roadmap
- **Lifecycle:** `Discover -> Verify -> Prioritize -> Remediate -> Retest`
- **0–30 Days (Critical/High — Remediate & Retest):** CISO-2026-001, CISO-2026-002, CISO-2026-003, CISO-2026-004
- **31–90 Days (Medium Priorities):** CISO-2026-005
- **90+ Days (Low / Strategic Initiatives):** Address coverage gaps & continuous security automation

## 10. Appendix — Scanners, Lifecycle, Versions & Commands Run
| Tool | Status | Lifecycle Stage | Version | Exit Code | Command |
|---|---|---|---|---|---|
| semgrep | skipped | skipped | not installed | -1 | semgrep --config p/owasp-top-ten --config p/secrets --json evals/samples/vuln-webapp |
| bandit | skipped | skipped | not installed | -1 | bandit -r evals/samples/vuln-webapp -f json |
| gitleaks | skipped | skipped | not installed | -1 | gitleaks detect --redact |

- **Generated By:** `ciso-security-audit v2.1.0`
- **Raw Output Location:** `audit-output/raw`
- **Risk Register CSV:** `audit-output/risk_register.csv`
