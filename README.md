# ciso-security-audit

A modular, evidence-verified **CISO-level cybersecurity audit skill & CLI** for AI coding agents (**Antigravity**, **Claude Code**, **Cursor**, **Windsurf**, **OpenAI Codex CLI**).

Performs a 10-phase cybersecurity audit from the perspective of an organization's CISO and produces board-ready Markdown reports and CSV risk registers mapped to **OWASP Top 10:2025**, **OWASP API Security Top 10:2023**, **OWASP Top 10 for LLM Applications 2025**, **MITRE ATT&CK / ATLAS**, **NIST CSF 2.0**, and **ISO/IEC 27001:2022**—backed by deterministic **CVSS v4.0** scoring and a **7-point independent evidence verification engine**.

---

## Installation

### Via npm / npx (Node.js >= 18)
```bash
# One-shot install into your AI agent (no global install needed)
npx ciso-security-audit install --agent claude

# Or install globally
npm install -g ciso-security-audit
ciso-security-audit install --agent all
```

### Via pip (PyPI, Python >= 3.10)
```bash
pip install ciso-security-audit
ciso-security-audit install --agent antigravity
```

Supported `--agent` targets: `antigravity`, `claude`, `cursor`, `windsurf`, `codex`, `plugin` (Antigravity full plugin bundle), `all` (add `--project` to install into the current workspace instead of your home directory).

---

## CLI Commands

| Command | Description |
|---|---|
| `ciso-security-audit install --agent <name> [--project]` | Install `SKILL.md`, playbooks, and scripts into your AI coding agent |
| `ciso-security-audit path` | Print the installed skill directory containing `SKILL.md` |
| `ciso-security-audit version` | Print the installed skill version (`v3.0.0`) |
| `ciso-security-audit detect [target] --out-dir <dir>` | Multi-layer stack, monorepo, Cloud/IaC, and AI/MCP/RAG detection |
| `ciso-security-audit scan [target] --out-dir <dir>` | Run built-in AST/multi-lang static analyzer + available external scanners |
| `ciso-security-audit normalize --out-dir <dir> [--manual file]` | Merge scanner + manual findings with CVSS v4.0 & non-destructive dedup |
| `ciso-security-audit verify [target] --out-dir <dir>` | Run 7-point independent evidence verification gate |
| `ciso-security-audit report --out-dir <dir>` | Render 10-section `CISO_Security_Audit_Report.md` & `risk_register.csv` |
| `ciso-security-audit audit [target] [--llm] [--provider ...] [--out-dir dir]` | Run built-in AST/multi-lang audit + optional Direct LLM deep review + verification + report (saves to `<target>/ciso-audit-report/`) |
| `ciso-security-audit llm-audit [target] [--provider auto\|openai\|anthropic\|gemini\|ollama]` | Force Direct LLM audit (OpenAI, Anthropic, Gemini, or local Ollama) with secret redaction before transmission |
| `ciso-security-audit eval` | Run the built-in automated test & verification suite |

---

## Direct LLM Mode (`v3.0.0`)

Run a CISO-level deep audit directly against an LLM from your terminal (zero extra dependencies, secrets redacted before transmission, and all findings checked by `verify_findings.py`):

```bash
# Auto-detect OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY / OLLAMA_HOST
ciso-security-audit audit . --llm

# Explicit providers
ciso-security-audit audit . --llm --provider openai --model gpt-4o
ciso-security-audit audit . --llm --provider anthropic --model claude-sonnet-4-20250514
ciso-security-audit audit . --llm --provider gemini --model gemini-2.5-flash
ciso-security-audit audit . --llm --provider ollama --model llama3.1
```

---

## 10-Phase CISO Audit Methodology

Each phase maps 1:1 to an on-demand playbook in `references/`:

1. **Phase 1 (`01-asset-inventory-threat-model.md`)** — Asset inventory, data flows, trust boundaries, STRIDE threat model, threat actors
2. **Phase 2 (`02-threats-attack-vectors.md`)** — Phishing/MFA/SPF-DKIM-DMARC, ransomware backups, malware uploads, DDoS limits, zero-day readiness
3. **Phase 3 (`03-appsec-owasp.md`)** — OWASP Top 10:2025 & API Top 10:2023 (IDOR, SQLi/CMDi/SSTI, XSS, auth, crypto, SSRF, headers/CORS)
4. **Phase 4 (`04-ai-llm-security.md`)** — Conditional AI/LLM/MCP/RAG security (OWASP LLM Top 10:2025, tool permissions, multi-agent trust, ATLAS)
5. **Phase 5 (`05-blue-team-detection-ir.md`)** — Security logging, SIEM alerting, incident response & MITRE ATT&CK coverage
6. **Phase 6 (`06-red-team-assessment.md`)** — Static attack-surface enumeration, evidence-backed attack-path edges, pentest scoping
7. **Phase 7 (`07-cloud-container-iac.md`)** — Conditional IAM, storage, network, Docker, Kubernetes & shared-responsibility breakdown
8. **Phase 8 (`08-supply-chain-secrets.md`)** — Lockfiles, monorepo SCA, GitHub Actions CI/CD, SBOM & redacted secrets
9. **Phase 9 (`09-grc-compliance.md`)** — NIST CSF 2.0, ISO/IEC 27001:2022, SOC 2, GDPR, DPDP Act 2023, PCI DSS v4.0, HIPAA, EU AI Act
10. **Phase 10 (`severity-and-risk-model.md`)** — Separated CVSS v4.0 vector scoring, exploitability, 5×5 business risk, 7-point verification & 10-section report

---

## Supported Scanners (`run_scanners.sh`)

Missing tools are skipped gracefully and documented under **Coverage Gaps** (never silently reported as "Low Risk"):
- **SAST:** `semgrep`, `bandit`, `gosec`, `brakeman`
- **Secrets (Redacted):** `gitleaks --redact`, `trufflehog`
- **Dependencies / SCA:** `osv-scanner`, `pip-audit`, `npm audit`, `yarn audit`, `pnpm audit`
- **IaC, Containers & CI/CD:** `trivy` (`vuln,secret,misconfig`), `checkov`, `hadolint`, `zizmor`, `actionlint`
- **SBOM:** `syft` (CycloneDX JSON)

---

## Operating Guarantees
- **Authorized scope & explicit modes:** Defaults to `Static` read-only analysis; separates `Static`, `Dynamic`, `Infrastructure`, `AI Security`, and `Governance` modes.
- **7-point evidence gate (`verify_findings.py`):** Verifies file existence, line bounds, snippet match, preconditions/reachability, CVSS v4.0 vector, and registry mappings before allowing `Confirmed` status.
- **Secret redaction (`redact.py`):** Redacts credentials across raw scanner JSONs, `findings.json`, reports, and CSVs (`AKIA****`).
- **No false green:** Unassessed domains score `Incomplete` / `Not assessed` — never `4/5`.

---

## License

MIT © [Shubham Jain](https://github.com/ShubhamJain-23) — [GitHub Repository](https://github.com/ShubhamJain-23/CISOforAgents)
