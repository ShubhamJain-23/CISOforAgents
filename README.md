# CISO Security Audit (`ciso-security-audit`)

A reusable, evidence-backed **CISO-level cybersecurity audit skill** for AI coding agents. It evaluates codebases, web/API applications, AI/LLM features, cloud/IaC configurations, CI/CD pipelines, and GRC posture—producing a prioritized, board-ready 10-section report and CSV risk register mapped to **OWASP**, **MITRE ATT&CK**, **NIST CSF 2.0**, and **ISO/IEC 27001:2022**.

---

## Repository Structure

```text
ciso-security-audit/
├── SKILL.md                      # Core 10-phase audit workflow & operating principles
├── references/                   # On-demand domain playbooks (01–08 + severity model)
├── scripts/
│   ├── detect_stack.py           # Fingerprint languages, frameworks, cloud/IaC, AI usage
│   ├── run_scanners.sh           # Run installed SAST/SCA/secret/IaC scanners gracefully
│   ├── normalize_findings.py     # Merge & deduplicate findings into JSON
│   └── build_report.py           # Generate 10-section Markdown report + CSV risk register
├── assets/
│   ├── report_template.md
│   └── risk_register_template.csv
└── evals/
    ├── evals.json                # 5 evaluation test cases
    ├── samples/                  # Vulnerable & clean test fixtures
    └── sample_output/            # Example 10-section CISO report
```

---

## How to Use Across AI Agents

### 1. Antigravity (Google)
- **Install:** Place `ciso-security-audit/` in `~/.gemini/antigravity/skills/` or your workspace `.gemini/skills/`, or import `ciso-security-audit.skill`.
- **Invoke:** Ask naturally:
  > *"Run a CISO security audit on this repository."*
  > *"Review our AI chatbot for prompt injection and excessive agency."*

### 2. Claude Code
- **Install:** Copy `ciso-security-audit/` to `~/.claude/skills/ciso-security-audit/` (global) or `.claude/skills/ciso-security-audit/` (project).
- **Invoke:** Mention the skill or ask for a security audit:
  > *"Use `ciso-security-audit` to audit this codebase and generate the CISO report."*

### 3. Cursor
- **Install:** Copy `ciso-security-audit/` into `.cursor/skills/ciso-security-audit/` (or reference `ciso-security-audit/SKILL.md` in `.cursorrules`).
- **Invoke:** In Agent/Composer chat, reference `@SKILL.md` and ask for a security audit, threat model, or compliance gap analysis.

### 4. Windsurf / Codeium
- **Install:** Add `ciso-security-audit/SKILL.md` to `.windsurf/rules/` or `.windsurfrules`.
- **Invoke:** Ask Cascade to perform a CISO security audit following `ciso-security-audit/SKILL.md`.

### 5. OpenAI Codex CLI / ChatGPT
- **Codex CLI:** Place `ciso-security-audit/` in `~/.codex/skills/ciso-security-audit/` or reference `ciso-security-audit/SKILL.md` in `AGENTS.md`.
- **ChatGPT:** Upload `ciso-security-audit.skill` (zip archive) or paste `SKILL.md` and ask it to audit your uploaded repo/files.

### 6. Standalone CLI Usage (Any Agent or Human)
```bash
# 1. Fingerprint the stack
python3 ciso-security-audit/scripts/detect_stack.py /path/to/repo

# 2. Run available static scanners (skips missing tools gracefully)
bash ciso-security-audit/scripts/run_scanners.sh /path/to/repo

# 3. Normalize & deduplicate findings
python3 ciso-security-audit/scripts/normalize_findings.py

# 4. Build the 10-section report & CSV risk register
python3 ciso-security-audit/scripts/build_report.py
```

Outputs are written to `audit-output/CISO_Security_Audit_Report.md` and `audit-output/risk_register.csv`.

---

## Operating Principles
1. **Authorized scope only** — Defaults to static, read-only analysis; never attacks production without explicit written confirmation.
2. **Non-destructive** — No data modification, DoS, or brute-forcing.
3. **Secret redaction** — Secrets are always redacted (`AKIA**** (AWS Access Key) at file:line`).
4. **Evidence over opinion** — Every finding cites `file:line`, config keys, or command output.
5. **No false confidence** — Coverage gaps and missing scanners are explicitly documented.
