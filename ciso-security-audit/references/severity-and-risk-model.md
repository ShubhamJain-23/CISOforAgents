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

Document the `adjustment_rationale` for every **Critical** and **High** finding.

## 3. Domain Scoring & Headline Rating Rules
- **No false green:** Never score an unassessed domain `4/5` or `5/5`.
  - `N/A`: Domain does not apply to target (e.g., `AI` when `ai_llm_detected` is false, `Cloud` when no IaC/containers exist).
  - `Not assessed`: Domain applies, but neither automated scanners nor manual review assessed it.
  - `1–5`: Assessed domain, scored from highest risk finding (Critical→1, High→2, Medium→3, Low→4, 0 findings after full assessment→5, or 4 if static-only without runtime/tools).
- **Headline Overall Risk Rating:**
  - If critical/high findings exist AND coverage is incomplete: `<Highest Severity> (Incomplete Coverage)`.
  - If 0 findings (or only Medium/Low) AND key scanners failed/skipped or domains were not assessed: **`Incomplete (Insufficient Coverage)`**. Never claim `"Low Risk"` without coverage!

## 4. Deduplication Rules
Merge findings reported by multiple scanners or manual review when:
1. They point to the **same normalized file path**,
2. Their lines are within **±3 lines** of each other, AND
3. They share the **same CWE or vulnerability category** (e.g., both are `CWE-89` / `sqli`, or both are `CWE-798` / `secrets`).

Two *different* vulnerability categories on the same line (e.g., SQLi and Secret on line 10) must **never** be merged.
