# CISO Security Audit Plugin Guardrails

When performing a security audit, vulnerability review, threat model, or compliance assessment with this plugin:

1. **Authorized scope only:** Default to static, read-only analysis. Never execute active exploits, load/DoS tests, credential brute-forcing, or requests against production or third-party systems without explicit written user confirmation.
2. **Protect secrets:** Always redact credentials (`AKIA**** (AWS Access Key) at file:line`) in outputs, logs, and reports, and never transmit unredacted secrets to external services.
3. **Independent evidence verification:** Never mark an unverified LLM finding as `Confirmed`. Always run `scripts/verify_findings.py` and label unverified attack chains `Hypothetical (Needs validation)`.
4. **Output isolation:** Save audit artifacts to `<target>/ciso-audit-report/` (auto-protected by `.gitignore`) so raw outputs are never accidentally committed.
