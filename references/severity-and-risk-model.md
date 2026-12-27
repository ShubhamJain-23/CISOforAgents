# Severity, Verification & Risk Model (v2.0.0)

## 1. Three Separated Risk Dimensions
Never derive CVSS from a 5×5 business matrix or treat scanner severity as business risk. Separate:
1. **Technical Severity (CVSS v4.0 Vector + Score):** Every finding must include an explicit `cvss_v4_vector` (e.g., `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N`) computed by `scripts/risk_engine.py`.
2. **Exploitability:** Document `reachability` (`confirmed | partial | isolated | unverified`), `exposure` (`internet | api | internal | dev_only | unknown`), `preconditions`, and `compensating_controls`.
3. **Business Risk (`likelihood × business_impact`):** Contextual 1–5 likelihood and 1–5 business impact factoring in asset criticality, data sensitivity, exposure, and compensating controls.

## 2. 7-Point Evidence Verification Contract (`scripts/verify_findings.py`)
1. Referenced file exists in target repository.
2. Referenced line number is within file bounds.
3. Code snippet matches source context around that line.
4. Exploitability `preconditions` and `reachability` are documented.
5. `cvss_v4_vector` is syntactically valid and deterministically scored.
6. Framework mappings validate against `references/framework_mappings.json`.
7. Status enforcement (`Observed | Confirmed | Likely | Needs validation | False positive | Accepted risk`): a finding retains `Confirmed` **only** if checks 1–4 pass; otherwise it is downgraded to `Needs validation`.

## 3. Multi-Dimensional Scorecard & Assessment Modes
- **Explicit Assessment Modes:** Report `Static`, `Dynamic`, `Infrastructure`, `AI Security`, and `Governance` separately (`Performed`, `Partial`, `Not Performed`).
- **Never collapse clean static scans into 4/5 maturity:** Report `Findings (C/H/M/L)`, `Assessment Coverage`, `Control Effectiveness` (`Not Verified (Static Only)` when clean without runtime verification), `Evidence Confidence`, and `Status` (`Incomplete` if neither manual nor scanner covered the domain).

## 4. Non-Destructive Finding Deduplication
Deduplicate findings **only** when they share:
1. Normalized file path,
2. Same CWE or rule ID, AND
3. Same exact line OR identical `sink_signature` within ±3 lines.

Two distinct vulnerability sinks in the same file (even 2 lines apart) must remain separate findings. When merging cross-tool matches, preserve the highest CVSS/severity and retain all evidence and sources.
