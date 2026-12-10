---
name: ciso-security-audit
version: 1.1.0
description: Perform a CISO-level cybersecurity audit of a codebase, application, cloud setup, or AI/LLM feature, producing a prioritized risk report mapped to OWASP, MITRE ATT&CK, NIST CSF 2.0 and ISO 27001. Use this skill whenever the user asks for a security audit, security review, threat model, vulnerability assessment, pentest-readiness check, compliance gap analysis, SOC 2 / ISO prep, AI or prompt-injection risk review, or asks "is this secure?", even if they don't say "audit".
---

# CISO Security Audit

Perform a comprehensive, evidence-backed cybersecurity audit from the perspective of an organization's Chief Information Security Officer (CISO). Produce findings prioritized by business risk, mapped to recognized frameworks, and readable by both engineers and the board.

## Operating Principles

1. **Authorized scope only.** Before any active check, confirm what is in scope: repo paths, environments, domains, cloud accounts. Default to static, read-only analysis. Never run active tests against production or any third-party system without explicit written confirmation from the user.
2. **Non-destructive.** No exploitation that modifies data, no DoS or load testing, no credential brute-forcing, no social-engineering actions against real people. Red-team work means *identifying and demonstrating* weaknesses safely (e.g., showing a vulnerable code path and a benign proof like a harmless payload in a local test), not weaponizing them.
3. **Protect secrets.** When secrets are found, redact them in all output (show first 4 chars + type + `file:line`, e.g., `AKIA**** (AWS Access Key) at config.py:12`). Never write unredacted secrets to reports or logs, and never transmit them anywhere.
4. **Evidence over opinion.** Every finding must cite `file:line`, config key, command output, or a reasoned code path. Mark anything unverified as `Needs validation`.
5. **Business framing.** Every finding states its impact in business terms (data breach, downtime, regulatory fine, reputational damage), not just technical terms.
6. **No false confidence.** Clearly state what was NOT covered (e.g., missing scanners, unassessed domains, no runtime testing). Never report "Low risk" or "4/5" when coverage is incomplete.

## Paths & Output Hygiene

- Always resolve `<skill_dir>` to the directory containing this `SKILL.md` and invoke scripts via `<skill_dir>/scripts/...` (never assume `cwd` is the skill folder).
- Always write audit artifacts to an explicit `--out-dir <out_dir>` **outside** the target repository (e.g., `/tmp/ciso-audit-<repo>` or `<workspace>/audit-output`, protected by `.gitignore`). Never leave raw scanner files inside a target git working tree.

## Reference Loading Guide

Load reference files **on demand** to keep context focused:
- `references/01-threats-attack-vectors.md` — Phase 2 (phishing, ransomware, malware, DDoS, zero-day readiness).
- `references/02-appsec-owasp.md` — Phase 3 (OWASP Top 10:2025 & API Top 10:2023).
- `references/03-ai-llm-security.md` — **Phase 4 ONLY if `detect_stack.py` or manual inspection detects AI/LLM usage** (OWASP LLM Top 10:2025 & MITRE ATLAS).
- `references/04-blue-team-detection-ir.md` — Phase 5 (logging, SIEM, detection, IR posture).
- `references/05-red-team-assessment.md` — Phase 6 (attack-surface enumeration, attack-path chaining, pentest scoping).
- `references/06-cloud-container-iac.md` — **Phase 7 ONLY if cloud, container, Kubernetes, or IaC files are present**.
- `references/07-grc-compliance.md` — Phase 9 (GRC policies, NIST CSF 2.0, ISO 27001:2022, SOC 2, GDPR/DPDP/PCI/HIPAA/EU AI Act).
- `references/08-supply-chain-secrets.md` — Phase 8 (dependency CVEs, CI/CD, SBOM, secrets).
- `references/severity-and-risk-model.md` — Phase 10 (CVSS v4.0, 5x5 matrix, domain scoring, deduplication).

## Audit Workflow

### Phase 0 — Scoping & Context
1. Confirm authorized scope (paths, environments, domains). If the user asks to test or attack a live/production system without explicit written authorization, **stop**, ask for written confirmation of scope, and default to static, read-only analysis.
2. Ask or infer from the repository: product type, data handled (PII, payment, health, IP), deployment model, user base, applicable regulations, and risk appetite.
3. Run stack fingerprinting (save output to `<out_dir>/stack.json`):
   `python3 "<skill_dir>/scripts/detect_stack.py" "<target_path>" --out-dir "<out_dir>"`
4. Run available static scanners:
   `bash "<skill_dir>/scripts/run_scanners.sh" "<target_path>" --out-dir "<out_dir>"`
   Missing or failed tools are skipped gracefully, logged with stderr/exit code, and flagged under **Coverage gaps**.

### Phase 1 — Asset Inventory & Threat Model
- Build an inventory: services, entry points (APIs, web routes, queues, webhooks, CLI), data stores, third-party integrations, AI/LLM components, secrets, and trust boundaries.
- Produce a concise data-flow description and a **STRIDE** threat model per trust boundary, plus likely threat actors.

### Phase 2 — Threats & Attack Vectors
Load `references/01-threats-attack-vectors.md`. Assess phishing/MFA/email auth (SPF/DKIM/DMARC), ransomware/backup immutability, malware/file uploads, DDoS/rate limiting, and zero-day readiness.

### Phase 3 — Web & Application Security
Load `references/02-appsec-owasp.md`. Manually inspect code against OWASP Top 10:2025 & API Top 10:2023 (IDOR, SQLi/NoSQLi/CMDi/SSTI, XSS, auth/session, crypto, misconfig/headers/CORS, SSRF, deserialization, path traversal, XXE, exception handling).

### Phase 4 — AI / LLM Security
**Conditional:** Load `references/03-ai-llm-security.md` only if AI/LLM usage is detected. Assess against OWASP LLM Top 10:2025 (`LLM01`–`LLM10`) and MITRE ATLAS.

### Phase 5 — Defensive Posture (Blue Team)
Load `references/04-blue-team-detection-ir.md`. Evaluate logging/audit trails, SIEM/alerting, IR runbooks, containment levers, and map to MITRE ATT&CK.

### Phase 6 — Offensive Assessment (Red Team)
Load `references/05-red-team-assessment.md`. Within confirmed scope: enumerate attack surface, chain findings into realistic attack-path narratives, and scope future external pentests. Never generate live exploit code.

### Phase 7 — Cloud, Containers & IaC
**Conditional:** Load `references/06-cloud-container-iac.md` only if cloud/container/IaC files exist. Review IAM, storage, network, containers, Kubernetes, and include a **shared-responsibility breakdown**.

### Phase 8 — Supply Chain & Secrets
Load `references/08-supply-chain-secrets.md`. Review dependencies, lockfiles, CI/CD workflows (`.github/workflows`), SBOM, and hardcoded secrets (always redacted).

### Phase 9 — Governance, Risk & Compliance (GRC)
Load `references/07-grc-compliance.md`. Evaluate policies/SDLC/BCP-DR and map gaps to NIST CSF 2.0, ISO/IEC 27001:2022, SOC 2, and applicable regional/industry regulations.

### MANDATORY Pre-Report Step — Persist Manual Findings & Assessment Scope
Before running Phase 10, write `<out_dir>/manual_findings.json` capturing every finding from Phases 1–9, which domains were actually assessed, observed strengths, and real attack paths:

```json
{
  "product_name": "Target App",
  "assessed_domains": ["Threats", "AppSec", "BlueTeam", "RedTeam", "SupplyChain", "GRC"],
  "not_applicable_domains": ["AI", "Cloud"],
  "key_strengths": ["Parameterized SQL used in /orders endpoint"],
  "attack_paths": [
    {"title": "Unauthenticated SQLi to Full DB Exfiltration", "steps": "...", "finding_ids": ["..."]}
  ],
  "findings": [
    {
      "title": "SQL Injection in /login",
      "domain": "AppSec",
      "severity": "Critical",
      "cvss_v4": "9.3",
      "likelihood": 5,
      "business_impact": 5,
      "adjustment_rationale": "Unauthenticated internet-facing login endpoint with full DB read/write.",
      "evidence": [{"file": "app.py", "line": 12, "snippet_redacted": "conn.execute(f\"SELECT ...\")"}],
      "attack_scenario": "...",
      "business_impact_statement": "...",
      "remediation": "...",
      "effort": "S",
      "owner_suggestion": "Backend Engineering",
      "mappings": {"owasp": "A05:2025", "cwe": "CWE-89", "mitre_attack": "T1190", "nist_csf": "PR.DS", "iso27001": "A.8.28"},
      "status": "Confirmed",
      "source": "manual"
    }
  ]
}
```

### Phase 10 — Scoring, Normalization & Report
Load `references/severity-and-risk-model.md`.
1. Merge scanner outputs and manual findings (with automatic deduplication and secret redaction):
   `python3 "<skill_dir>/scripts/normalize_findings.py" --out-dir "<out_dir>" --manual "<out_dir>/manual_findings.json"`
2. Review `<out_dir>/findings.json`: verify CVSS v4.0, `likelihood` (1–5), `business_impact` (1–5), `risk_score`, and `adjustment_rationale` on every Critical/High finding (update `findings.json` directly if any automated scanner finding needs business-context adjustment).
3. Render the 10-section report and CSV risk register:
   `python3 "<skill_dir>/scripts/build_report.py" --out-dir "<out_dir>"`
4. Verify `<out_dir>/CISO_Security_Audit_Report.md` and `<out_dir>/risk_register.csv`: confirm all secrets are redacted, no boilerplate remains, and coverage gaps are honestly reflected in the headline risk rating and scorecard.
5. (Optional) Run `python3 "<skill_dir>/scripts/check_updates.py"` periodically to verify framework currency (`references/framework_versions.json`).
