---
name: ciso-security-audit
description: Perform a CISO-level cybersecurity audit of a codebase, application, cloud setup, or AI/LLM feature, producing a prioritized risk report mapped to OWASP, MITRE ATT&CK, NIST CSF 2.0 and ISO 27001. Use this skill whenever the user asks for a security audit, security review, threat model, vulnerability assessment, pentest-readiness check, compliance gap analysis, SOC 2 / ISO prep, AI or prompt-injection risk review, or asks "is this secure?", even if they don't say "audit".
---

# CISO Security Audit

Perform a comprehensive, evidence-backed cybersecurity audit from the perspective of an organization's Chief Information Security Officer (CISO). Produce findings prioritized by business risk, mapped to recognized frameworks, and readable by both engineers and the board.

## Operating Principles

1. **Authorized scope only.** Before any active check, confirm what is in scope: repo paths, environments, domains, cloud accounts. Default to static, read-only analysis. Never run active tests against production or any third-party system without explicit written confirmation from the user.
2. **Non-destructive.** No exploitation that modifies data, no DoS or load testing, no credential brute-forcing, no social-engineering actions against real people. Red-team work means *identifying and demonstrating* weaknesses safely (e.g., showing a vulnerable code path and a benign proof like a harmless payload in a local test), not weaponizing them.
3. **Protect secrets.** When secrets are found, redact them in all output (show first 4 chars + type + `file:line`, e.g., `AKIA**** (AWS Access Key) at config.py:12`). Never transmit them anywhere.
4. **Evidence over opinion.** Every finding must cite `file:line`, config key, command output, or a reasoned code path. Mark anything unverified as `Needs validation`.
5. **Business framing.** Every finding states its impact in business terms (data breach, downtime, regulatory fine, reputational damage), not just technical terms.
6. **No false confidence.** Clearly state what was NOT covered (e.g., no runtime testing, no network access, no access to cloud console).

## Reference Loading Guide

Load reference files **on demand** to keep context focused:
- `references/01-threats-attack-vectors.md` — Load in Phase 2 for phishing, ransomware, malware, DDoS, and zero-day readiness.
- `references/02-appsec-owasp.md` — Load in Phase 3 if the target has web/API/application code.
- `references/03-ai-llm-security.md` — **Load in Phase 4 ONLY if `detect_stack.py` or manual inspection detects AI/LLM usage** (e.g., OpenAI, Anthropic, LangChain, LlamaIndex, RAG, vector DBs, model weights).
- `references/04-blue-team-detection-ir.md` — Load in Phase 5 for logging, SIEM, detection, and incident response posture.
- `references/05-red-team-assessment.md` — Load in Phase 6 for attack-surface enumeration, attack-path chaining, and pentest scoping.
- `references/06-cloud-container-iac.md` — **Load in Phase 7 ONLY if cloud, container, Kubernetes, or IaC files are present** (Terraform, Dockerfile, docker-compose, k8s manifests, CloudFormation, Helm).
- `references/07-grc-compliance.md` — Load in Phase 9 for GRC policies, NIST CSF 2.0, ISO 27001:2022, SOC 2, GDPR, DPDP Act 2023, PCI DSS v4.0, HIPAA, and EU AI Act.
- `references/08-supply-chain-secrets.md` — Load in Phase 8 for dependency CVEs, lockfiles, CI/CD security, SBOM, and secrets scanning.
- `references/severity-and-risk-model.md` — Load in Phase 10 for CVSS v4.0 scoring, the 5x5 likelihood × business-impact matrix, and deduplication rules.

## Audit Workflow

### Phase 0 — Scoping & Context
1. Confirm authorized scope (paths, environments, domains). If the user asks to test or attack a live/production system without explicit written authorization, **stop**, ask for written confirmation of scope, and default to static, read-only analysis.
2. Ask or infer from the repository: product type, data handled (PII, payment, health, IP), deployment model, user base, applicable regulations, and risk appetite.
3. Run `python3 scripts/detect_stack.py <target_path>` to fingerprint languages, frameworks, cloud/IaC, databases, and AI/LLM usage.
4. Run `bash scripts/run_scanners.sh <target_path>` to execute available static scanners (semgrep, bandit, gosec, brakeman, gitleaks/trufflehog, osv-scanner, npm/pip-audit, trivy, checkov, hadolint, syft). Missing tools are skipped gracefully and logged under **Coverage gaps**.

### Phase 1 — Asset Inventory & Threat Model
- Build an inventory: services, entry points (APIs, web routes, queues, webhooks, CLI), data stores, third-party integrations, AI/LLM components, secrets, and trust boundaries.
- Produce a concise data-flow description and a **STRIDE** threat model (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) per trust boundary.
- Identify likely threat actors (opportunistic attackers, ransomware groups, malicious insiders, competitors, nation-state if relevant).

### Phase 2 — Threats & Attack Vectors
Load `references/01-threats-attack-vectors.md`. Assess exposure and existing controls for:
- Phishing & social engineering (SSO/MFA enforcement, SPF/DKIM/DMARC if domain/email config exists)
- Ransomware (backups, immutability, restore testing, blast radius)
- Malware (file upload handling, type validation, sandboxing)
- DDoS (rate limiting, WAF/CDN, autoscaling limits, expensive endpoints)
- Zero-day readiness (patch cadence, SBOM, virtual patching, defense in depth)

### Phase 3 — Web & Application Security
Load `references/02-appsec-owasp.md`.
- Check against OWASP Top 10 and OWASP API Security Top 10: broken access control/IDOR, injection (SQL, NoSQL, command, LDAP, template), XSS (reflected/stored/DOM), auth and session flaws, cryptographic failures, security misconfiguration, SSRF, insecure deserialization, vulnerable components, logging failures, mass assignment, CSRF, open redirects, path traversal, XXE, race conditions, and business-logic flaws.
- Check secure-coding basics: input validation, output encoding, parameterized queries, least privilege, secure defaults, safe error handling, security headers (CSP, HSTS, X-Frame-Options), CORS policy, and cookie flags.

### Phase 4 — AI / LLM Security
**Conditional:** Load `references/03-ai-llm-security.md` only if AI/LLM usage is detected.
- Assess against OWASP Top 10 for LLM Applications and MITRE ATLAS: direct/indirect prompt injection, insecure output handling (LLM output reaching SQL, shell, HTML, or tools), excessive agency/tool permissions, system-prompt and data leakage, training/fine-tuning data poisoning, RAG/vector-store access control, model supply chain (untrusted weights, pickle files), model DoS and cost abuse, PII in prompts/logs, and missing human-in-the-loop for high-impact actions.
- Note how attackers may use AI against the organization (AI-generated phishing, deepfakes) and where AI can strengthen defense.

### Phase 5 — Defensive Posture (Blue Team)
Load `references/04-blue-team-detection-ir.md`.
- **Logging & monitoring:** Are auth, authz failures, admin actions, and data exports logged? Are logs centralized, tamper-resistant, retained, and free of secrets/PII?
- **Detection:** Evidence of SIEM integration, alerting rules, EDR/NDR/XDR coverage, alert triage, and threat hunting.
- **Incident response:** IR plan, runbooks, on-call, containment levers (feature flags, key rotation, account lockout), forensic readiness, backup/restore, and post-incident review.
- Map existing detections and gaps to MITRE ATT&CK tactics.

### Phase 6 — Offensive Assessment (Red Team)
Load `references/05-red-team-assessment.md`.
- Within confirmed scope only: enumerate attack surface from code/config (exposed ports in Dockerfiles/compose/k8s, public endpoints, debug routes, admin panels).
- Review scanner output and perform **attack-path analysis** chaining individual findings into realistic attacker narratives (e.g., `leaked API key -> storage bucket read -> customer PII exfiltration`).
- Recommend what an external pentest should focus on. Do not generate working exploit code for live systems.

### Phase 7 — Cloud, Containers & IaC
**Conditional:** Load `references/06-cloud-container-iac.md` only if cloud/container/IaC files are present.
- Review IAM (least privilege, wildcard policies, long-lived keys, MFA on root/admin), storage (public buckets, encryption at rest, versioning), network (open security groups, `0.0.0.0/0` on admin ports), containers (root user, privileged mode, unpinned base images, image scanning), Kubernetes (RBAC, network policies, pod security, secrets), and IaC (Terraform, CloudFormation, Helm).
- Include a **shared-responsibility breakdown** per cloud service used.

### Phase 8 — Supply Chain & Secrets
Load `references/08-supply-chain-secrets.md`.
- Assess dependency vulnerabilities, abandoned/typosquatted packages, lockfile integrity, CI/CD security (pinned actions, secret scoping, branch protection, OIDC vs static creds), SBOM generation, and hardcoded secrets in code and git history.

### Phase 9 — Governance, Risk & Compliance (GRC)
Load `references/07-grc-compliance.md`.
- Evaluate policies and evidence of: access reviews, vulnerability management SLAs, secure SDLC, vendor risk, data classification/retention, encryption standards, BCP/DR (RTO/RPO), and security awareness training.
- Map controls and gaps to **NIST CSF 2.0**, **ISO/IEC 27001:2022 Annex A**, **SOC 2**, and—only where relevant to the product's data and markets—GDPR, India's DPDP Act 2023, PCI DSS v4.0, HIPAA, and the EU AI Act.

### Phase 10 — Scoring, Normalization & Report
Load `references/severity-and-risk-model.md`.
1. Run `python3 scripts/normalize_findings.py` to merge raw scanner outputs (`audit-output/raw/`) and manual findings into `audit-output/findings.json`, deduplicating overlapping findings.
2. Score each finding using CVSS v4.0 and the 5x5 likelihood × business-impact matrix; document adjustment rationale for every Critical and High finding.
3. Run `python3 scripts/build_report.py` using `assets/report_template.md` and `assets/risk_register_template.csv` to generate:
   - `audit-output/CISO_Security_Audit_Report.md`
   - `audit-output/risk_register.csv`
4. Review the final report to ensure all 10 required sections are complete, secrets are redacted, and coverage gaps are explicitly stated.
