# CISO Security Audit (`ciso-security-audit` v2.1.0)

A modular, evidence-verified **CISO-level cybersecurity audit skill** for AI coding agents. It separates **Discovery**, **Independent Evidence Verification**, **CVSS v4.0 & Business Risk Scoring**, **Compliance Mapping**, **Remediation/Retest**, and **Board Reporting**—covering traditional AppSec/Cloud/Supply Chain alongside **AI Agent, MCP, and RAG security**.

---

## Quick Start for Coding Agents

Give either of these Markdown playbooks directly to your AI coding agent (Antigravity, Claude Code, Cursor, Windsurf, OpenAI Codex CLI):

1. **Install the skill automatically:** [`INSTALL_FOR_AGENTS.md`](./INSTALL_FOR_AGENTS.md)
   > *"Follow `INSTALL_FOR_AGENTS.md` (from https://github.com/ShubhamJain-23/CISOforAgents) to install and verify `ciso-security-audit`."*
2. **Run an audit & test on a Python product:** [`RUN_AUDIT_ON_PYTHON.md`](./RUN_AUDIT_ON_PYTHON.md)
   > *"Follow `RUN_AUDIT_ON_PYTHON.md` to run a CISO security audit on this Python repository and generate the report."*

---

## Architecture Pipeline

```text
detect_stack.py      --> Multi-layer stack, monorepo & AI/MCP/endpoint fingerprinting
run_scanners.sh      --> Shell-safe, monorepo-aware static scanners + redaction
manual_findings.json --> Specialist manual discovery (Phases 1-9) + edge-based chains
normalize_findings.py--> Merge, non-destructive dedup, CVSS v4.0 & registry mapping
verify_findings.py   --> 7-point independent evidence gate (file/line/snippet/mappings)
build_report.py      --> 10-section report (Assessment Modes + Multi-Dimensional Scorecard)
```

---

## Manual Installation Across AI Agents

See [`INSTALL_FOR_AGENTS.md`](./INSTALL_FOR_AGENTS.md) for full automated agent instructions, or install manually:

- **Antigravity:** Place `ciso-security-audit/` in `~/.gemini/antigravity/skills/` or import `ciso-security-audit.skill`.
- **Claude Code:** Copy `ciso-security-audit/` to `~/.claude/skills/ciso-security-audit/` or `.claude/skills/ciso-security-audit/`.
- **Cursor:** Copy `ciso-security-audit/` into `.cursor/skills/ciso-security-audit/` and reference `@SKILL.md`.
- **Windsurf:** Add `ciso-security-audit/SKILL.md` to `.windsurf/rules/` or `.windsurfrules`.
- **OpenAI Codex CLI / ChatGPT:** Place in `~/.codex/skills/ciso-security-audit/` or upload `ciso-security-audit.skill`.

---

## Running on a Python Product & Testing the Skill

See [`RUN_AUDIT_ON_PYTHON.md`](./RUN_AUDIT_ON_PYTHON.md) for the complete Python product audit playbook, or run the CLI pipeline directly:

```bash
OUT_DIR="/tmp/ciso-audit-$(basename /path/to/python-product)"

python3 ciso-security-audit/scripts/detect_stack.py /path/to/python-product --out-dir "$OUT_DIR"
bash ciso-security-audit/scripts/run_scanners.sh /path/to/python-product --out-dir "$OUT_DIR"
python3 ciso-security-audit/scripts/normalize_findings.py --out-dir "$OUT_DIR" --manual "$OUT_DIR/manual_findings.json"
python3 ciso-security-audit/scripts/verify_findings.py --out-dir "$OUT_DIR" --target /path/to/python-product
python3 ciso-security-audit/scripts/build_report.py --out-dir "$OUT_DIR"

# Run the skill's built-in automated eval & verification test suite
python3 ciso-security-audit/evals/run_evals.py
```

---

## Versioning & Release Management

This skill follows **Semantic Versioning (`MAJOR.MINOR.PATCH`)** with [`ciso-security-audit/VERSION`](./ciso-security-audit/VERSION) as the single source of truth and [`ciso-security-audit/CHANGELOG.md`](./ciso-security-audit/CHANGELOG.md) tracking every release.

```bash
# Check that SKILL.md, VERSION, framework_versions.json, evals.json, CHANGELOG.md, and docs match
python3 ciso-security-audit/scripts/bump_version.py --check

# Bump version (major | minor | patch | X.Y.Z), update CHANGELOG.md, and rebuild .skill package
python3 ciso-security-audit/scripts/bump_version.py patch --note "Describe change" --package
```
