# CISO Security Audit (`ciso-security-audit` v1.1.0)

A reusable, evidence-backed **CISO-level cybersecurity audit skill** for AI coding agents. It evaluates codebases, web/API applications, AI/LLM features, cloud/IaC configurations, CI/CD pipelines, and GRC posture—producing a prioritized, board-ready 10-section report and CSV risk register mapped to **OWASP Top 10:2025**, **OWASP LLM Top 10:2025**, **MITRE ATT&CK**, **NIST CSF 2.0**, and **ISO/IEC 27001:2022**.

---

## Repository Structure

```text
ciso-security-audit/
├── SKILL.md                      # Core 10-phase audit workflow & operating principles
├── CHANGELOG.md
├── references/                   # On-demand domain playbooks (01–08, severity model, framework_versions.json)
├── scripts/
│   ├── detect_stack.py           # Fingerprint languages, cloud/IaC, CI/CD, and AI/LLM imports
│   ├── run_scanners.sh           # Run installed SAST/SCA/secret/IaC/CI scanners with redaction & telemetry
│   ├── normalize_findings.py     # Parse all scanner outputs + manual_findings.json with +-3-line dedup
│   ├── build_report.py           # Generate 10-section Markdown report + CSV risk register
│   ├── redact.py                 # Secret redaction helper for raw outputs, findings, and reports
│   └── check_updates.py          # Framework currency check & feedback logger
├── assets/
│   ├── report_template.md
│   └── risk_register_template.csv
└── evals/
    ├── evals.json                # 5 evaluation test cases
    ├── run_evals.py              # End-to-end automated pipeline & regression test suite
    ├── samples/                  # Vulnerable, LLM, Cloud/IaC, and clean test fixtures
    └── sample_output/            # Pipeline-generated sample report, manual_findings.json, and risk_register.csv
```

---

## How to Use Across AI Agents

### 1. Antigravity (Google)
- **Install:** Place `ciso-security-audit/` in `~/.gemini/antigravity/skills/` or `.gemini/skills/`, or import `ciso-security-audit.skill`.
- **Invoke:** *"Run a CISO security audit on this repository."*

### 2. Claude Code
- **Install:** Copy `ciso-security-audit/` to `~/.claude/skills/ciso-security-audit/` (global) or `.claude/skills/ciso-security-audit/` (project).
- **Invoke:** *"Use `ciso-security-audit` to audit this codebase and generate the CISO report."*

### 3. Cursor
- **Install:** Copy `ciso-security-audit/` into `.cursor/skills/ciso-security-audit/` (or reference `ciso-security-audit/SKILL.md` in `.cursorrules`).
- **Invoke:** Reference `@SKILL.md` in Agent chat and ask for a security audit or threat model.

### 4. Windsurf / Codeium
- **Install:** Add `ciso-security-audit/SKILL.md` to `.windsurf/rules/` or `.windsurfrules`.
- **Invoke:** Ask Cascade to run a CISO security audit following `ciso-security-audit/SKILL.md`.

### 5. OpenAI Codex CLI / ChatGPT
- **Codex CLI:** Place `ciso-security-audit/` in `~/.codex/skills/ciso-security-audit/` or reference `ciso-security-audit/SKILL.md` in `AGENTS.md`.
- **ChatGPT:** Upload `ciso-security-audit.skill` and ask it to audit your uploaded files.

### 6. Standalone CLI Usage (Any Agent or Human)
```bash
OUT_DIR="/tmp/ciso-audit-$(basename /path/to/repo)"

# 1. Fingerprint the stack
python3 ciso-security-audit/scripts/detect_stack.py /path/to/repo --out-dir "$OUT_DIR"

# 2. Run available static scanners (captures stderr/versions, redacts secrets)
bash ciso-security-audit/scripts/run_scanners.sh /path/to/repo --out-dir "$OUT_DIR"

# 3. Normalize scanner outputs + manual findings (and deduplicate within +-3 lines)
python3 ciso-security-audit/scripts/normalize_findings.py --out-dir "$OUT_DIR" --manual "$OUT_DIR/manual_findings.json"

# 4. Build the 10-section report & CSV risk register
python3 ciso-security-audit/scripts/build_report.py --out-dir "$OUT_DIR"

# 5. Run automated evals & pipeline tests
python3 ciso-security-audit/evals/run_evals.py
```

Outputs are written outside the target repo to `$OUT_DIR/CISO_Security_Audit_Report.md` and `$OUT_DIR/risk_register.csv`.
