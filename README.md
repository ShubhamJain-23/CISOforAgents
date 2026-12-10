# CISO Security Audit (`ciso-security-audit` v2.0.0)

A modular, evidence-verified **CISO-level cybersecurity audit skill** for AI coding agents. It separates **Discovery**, **Independent Evidence Verification**, **CVSS v4.0 & Business Risk Scoring**, **Compliance Mapping**, **Remediation/Retest**, and **Board Reporting**—covering traditional AppSec/Cloud/Supply Chain alongside **AI Agent, MCP, and RAG security**.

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

## How to Use Across AI Agents

- **Antigravity:** Place `ciso-security-audit/` in `~/.gemini/antigravity/skills/` or import `ciso-security-audit.skill`.
- **Claude Code:** Copy `ciso-security-audit/` to `~/.claude/skills/ciso-security-audit/` or `.claude/skills/ciso-security-audit/`.
- **Cursor:** Copy `ciso-security-audit/` into `.cursor/skills/ciso-security-audit/` and reference `@SKILL.md`.
- **Windsurf:** Add `ciso-security-audit/SKILL.md` to `.windsurf/rules/` or `.windsurfrules`.
- **OpenAI Codex CLI / ChatGPT:** Place in `~/.codex/skills/ciso-security-audit/` or upload `ciso-security-audit.skill`.

### Standalone CLI Pipeline
```bash
OUT_DIR="/tmp/ciso-audit-$(basename /path/to/repo)"

python3 ciso-security-audit/scripts/detect_stack.py /path/to/repo --out-dir "$OUT_DIR"
bash ciso-security-audit/scripts/run_scanners.sh /path/to/repo --out-dir "$OUT_DIR"
python3 ciso-security-audit/scripts/normalize_findings.py --out-dir "$OUT_DIR" --manual "$OUT_DIR/manual_findings.json"
python3 ciso-security-audit/scripts/verify_findings.py --out-dir "$OUT_DIR" --target /path/to/repo
python3 ciso-security-audit/scripts/build_report.py --out-dir "$OUT_DIR"

# Run automated verification & pipeline test suite
python3 ciso-security-audit/evals/run_evals.py
```
