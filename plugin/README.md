# CISO Security Audit Plugin (`ciso-security-audit` v3.0.0)

An Antigravity plugin bundling the `ciso-security-audit` skill, specialist discovery/verification subagents, and non-destructive CISO guardrails into a single toggleable unit.

## Included Components
- **Skill (`skills/ciso-security-audit/`):** 10-phase CISO audit workflow, `references/01`–`09`, CVSS v4.0 risk engine, built-in static AST/config scanner, Direct LLM auditor, and 7-point evidence verification gate.
- **Agents (`agents/`):**
  - `ciso-discovery-auditor`: Deep code, AI/MCP, Cloud/IaC, and GRC discovery specialist.
  - `ciso-evidence-verifier`: Independent verification and reporting specialist.
- **Rules (`rules/AGENTS.md`):** Enforces authorized scope, secret redaction, evidence verification, and `<target>/ciso-audit-report/` output hygiene during security audits.

## Manage in Antigravity
Install into `%USERPROFILE%\.gemini\config\plugins\ciso-security-audit\` (Windows) or `~/.gemini/config/plugins/ciso-security-audit/` (macOS/Linux), or run:

```bash
npx ciso-security-audit install --agent plugin
```
