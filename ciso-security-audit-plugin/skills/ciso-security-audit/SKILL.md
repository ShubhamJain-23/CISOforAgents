---
name: ciso-security-audit
version: 3.0.0
description: Perform a CISO-level cybersecurity audit of a codebase, application, cloud setup, or AI/LLM/MCP agent feature, producing an independently verified, evidence-backed risk report mapped to OWASP, MITRE ATT&CK/ATLAS, NIST CSF 2.0, and ISO 27001. Use this skill whenever the user asks for a security audit, security review, threat model, vulnerability assessment, pentest-readiness check, compliance gap analysis, SOC 2 / ISO prep, AI/MCP/RAG prompt-injection risk review, or asks "is this secure?", even if they don't say "audit".
---

# CISO Security Audit Orchestrator (v3.0.0)

Operate as a modular CISO security audit orchestrator separating **Discovery**, **Independent Verification**, **Risk & Compliance Scoring**, **Remediation/Retest**, and **Board Reporting**.

## Operating Principles

1. **Authorized scope & explicit assessment modes.** Confirm authorized paths, environments, and domains first. Explicitly declare which assessment modes were executed (`Static`, `Dynamic`, `Infrastructure`, `AI Security`, `Governance`) — never imply unperformed runtime or cloud-console checks ran.
2. **Non-destructive.** No data modification, DoS/load testing, credential brute-forcing, or real-target exploitation.
3. **Protect secrets.** Redact all secrets immediately (`AKIA**** (AWS Access Key) at file:line`) via `scripts/redact.py`. Never write unredacted secrets to disk or reports.
4. **Evidence verification over LLM claims.** Every finding must satisfy the 7-point verification contract (`scripts/verify_findings.py`): valid file, valid line, matching snippet, preconditions, reachability, CVSS v4.0 vector, and registry-validated mappings. Only findings passing full verification earn `Confirmed`.
5. **Separated risk dimensions.** Never derive CVSS from a 5×5 business matrix or treat clean static scans as 4/5 security maturity.
6. **Evidence-backed attack paths only.** Never manufacture attack chains from isolated findings; any unverified edge must be marked `Hypothetical (Needs validation)`.

## Paths & Output Hygiene

- Always resolve `<skill_dir>` to the directory containing this `SKILL.md` and run `<skill_dir>/scripts/...`.
- Always pass `--out-dir <out_dir>` (defaults to `<target_path>/ciso-audit-report`, auto-protected with `.gitignore`).

## Reference Loading Guide (On-Demand)

- `references/01-asset-inventory-threat-model.md` — Phase 1 (Assets, Trust Boundaries, STRIDE, Threat Actors).
- `references/02-threats-attack-vectors.md` — Phase 2 (Phishing, Ransomware, Malware, DDoS, Zero-Day).
- `references/03-appsec-owasp.md` — Phase 3 (OWASP Top 10:2025 & API Top 10:2023).
- `references/04-ai-llm-security.md` — **Phase 4 ONLY if `detect_stack.py` (`ai_llm_detected`) or manual review finds AI/LLM/MCP/RAG/Agent usage** (OWASP LLM Top 10:2025, MCP/Agent security, MITRE ATLAS).
- `references/05-blue-team-detection-ir.md` — Phase 5 (Logging, SIEM, IR, MITRE ATT&CK).
- `references/06-red-team-assessment.md` — Phase 6 (Attack surface, evidence-backed chains, pentest scope).
- `references/07-cloud-container-iac.md` — **Phase 7 ONLY if cloud, container, k8s, or IaC files exist**.
- `references/08-supply-chain-secrets.md` — Phase 8 (Dependencies, CI/CD, SBOM, secrets).
- `references/09-grc-compliance.md` — Phase 9 (GRC, NIST CSF 2.0, ISO 27001:2022, SOC 2, GDPR/DPDP/PCI/HIPAA/EU AI Act).
- `references/severity-and-risk-model.md` — Phase 10 (CVSS v4.0 vectors, Exploitability, Business Risk, Verification Contract, Multi-Dimensional Scorecard).

## Audit & Remediation Lifecycle

### Phase 0 — Scoping, Modes & Automated Discovery
1. Confirm scope and authorized **Assessment Modes** (`Static`, `Dynamic`, `Infrastructure`, `AI Security`, `Governance`). If asked to attack live production without written authorization, stop and default to `Static` read-only analysis.
2. Run cross-platform built-in static audit + native external scanners (writes `<out_dir>/stack.json`, `builtin_findings.json`, and `raw/`):
   `python3 "<skill_dir>/scripts/builtin_audit.py" "<target_path>" --out-dir "<out_dir>"`
3. *(Optional on Linux/macOS with additional CLI tools)* Run `bash "<skill_dir>/scripts/run_scanners.sh" "<target_path>" --out-dir "<out_dir>"`.
4. *(Direct LLM Mode without an interactive coding agent)* Run `python3 "<skill_dir>/scripts/llm_auditor.py" "<target_path>" --out-dir "<out_dir>" --provider auto` (supports OpenAI, Anthropic, Gemini, and local Ollama via `urllib.request`, redacting secrets before transmission and writing `<out_dir>/manual_findings.json`).

### Phases 1–9 — Specialist Discovery (Manual Analysis)
Execute applicable specialist phases (loading references on demand) and inspect code/configs directly:
- **Phase 1 (Asset & Threat Model):** Services, entry points, data stores, trust boundaries, STRIDE, threat actors.
- **Phase 2 (Threats):** Phishing/MFA/SPF-DKIM-DMARC, ransomware backups, malware uploads, DDoS limits, zero-day readiness.
- **Phase 3 (AppSec):** OWASP Top 10:2025 & API Top 10:2023 code review.
- **Phase 4 (AI / Agent / MCP Security — Conditional):** OWASP LLM Top 10:2025, MCP server permissions, tool-call least privilege, RAG/memory isolation, multi-agent delegation, unbounded consumption.
- **Phase 5 (Blue Team):** Audit logs, SIEM alerts, IR playbooks, containment levers.
- **Phase 6 (Red Team):** Static attack-surface enumeration and **evidence-backed** attack-path edges (only link findings with explicit preconditions and trust boundaries).
- **Phase 7 (Cloud / Containers / IaC — Conditional):** IAM, storage, network, containers, k8s RBAC/NetworkPolicy, shared responsibility.
- **Phase 8 (Supply Chain & Secrets):** Lockfiles, monorepo deps, `.github/workflows`, SBOM, redacted secrets.
- **Phase 9 (GRC):** Access reviews, SDLC, BCP/DR, compliance mappings.

### MANDATORY Specialist Output — Persist `manual_findings.json`
Write `<out_dir>/manual_findings.json` with `product_name`, `assessment_modes`, `assessed_domains`, `not_applicable_domains`, `key_strengths`, explicit edge-based `attack_paths`, and `findings` (each including `cvss_v4_vector`, `exploitability` with `reachability`/`exposure`/`preconditions`, `likelihood`, `business_impact`, `evidence[]`, `mappings`, and `status`).

### Phase 10 — Normalize, Independent Verification, Report & Retest
Load `references/severity-and-risk-model.md`.
1. **Normalize & Deduplicate:**
   `python3 "<skill_dir>/scripts/normalize_findings.py" --out-dir "<out_dir>" --manual "<out_dir>/manual_findings.json"`
2. **Independent Evidence Verification (Mandatory Gate):**
   Run the verification engine to check file/line/snippet existence, CVSS vector validity, preconditions, framework mappings (`references/framework_mappings.json`), and attack-path edges:
   `python3 "<skill_dir>/scripts/verify_findings.py" --out-dir "<out_dir>" --target "<target_path>"`
   Any finding failing verification is automatically downgraded from `Confirmed` to `Needs validation`; unverified attack paths are marked `Hypothetical (Needs validation)`.
3. **Render Report & Risk Register:**
   `python3 "<skill_dir>/scripts/build_report.py" --out-dir "<out_dir>"`
4. **Remediation & Retest Loop:** When fixes are applied (`Discover -> Verify -> Prioritize -> Remediate -> Retest`), re-run `run_scanners.sh` → `normalize_findings.py` → `verify_findings.py` → `build_report.py` and mark resolved findings `Verified Fixed`.
