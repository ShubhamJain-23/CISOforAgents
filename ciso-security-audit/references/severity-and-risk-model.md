# Severity & Risk Model

## 1. Technical Severity (CVSS v4.0)
Use CVSS v4.0 base metrics (Attack Vector, Attack Complexity, Privileges Required, User Interaction, Vulnerable/Subsequent System Impact) to establish the baseline technical severity (`Critical`, `High`, `Medium`, `Low`, `Info`).

## 2. Business-Risk Adjustment (5x5 Matrix)
Adjust priority using `risk_score = likelihood (1-5) × business_impact (1-5)`:
- **Likelihood (1–5):**
  - `5` (Almost Certain): Internet-facing, unauthenticated, trivial exploit, no compensating controls.
  - `4` (Likely): Internet-facing with auth, or known active exploitation in the wild.
  - `3` (Possible): Requires specific conditions, insider access, or chained weaknesses.
  - `2` (Unlikely): Mitigated by strong compensating controls (WAF, network isolation).
  - `1` (Rare): Theoretical or requires physical/root access.
- **Business Impact (1–5):**
  - `5` (Catastrophic): Mass PII/payment/health breach, full prod outage, major regulatory fine.
  - `4` (Major): Limited sensitive data breach, significant downtime, customer trust impact.
  - `3` (Moderate): Internal data exposure, partial degradation.
  - `2` (Minor): Low-sensitivity data, minimal operational impact.
  - `1` (Negligible): Informational, no direct business impact.

**Priority Bands:**
- `20–25`: Critical (0–30 days / immediate)
- `12–19`: High (0–30 days)
- `6–11`: Medium (31–90 days)
- `1–5`: Low / Info (90+ days / backlog)

Document the adjustment rationale for every **Critical** and **High** finding.

## 3. Deduplication Rules
When multiple scanners (e.g., `semgrep` and `bandit`, or `gitleaks` and `trufflehog`) report the same issue at the same `file:line` (or within ±3 lines for the same rule category), merge them into a single finding, combining `source` (e.g., `"semgrep, bandit"`) and keeping the highest-confidence evidence.
