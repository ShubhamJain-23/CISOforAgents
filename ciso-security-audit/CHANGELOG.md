# Changelog

## [1.1.0] - 2026-12-10
### Fixed
- **Pipeline completeness:** Added mandatory `manual_findings.json` + `assessed_domains` workflow in `SKILL.md` so Phases 1–9 manual findings flow into `normalize_findings.py` and `build_report.py`.
- **Full scanner parsing:** Added dedicated parsers in `normalize_findings.py` for Bandit, Gosec, Brakeman, Gitleaks, Trufflehog, OSV-Scanner, pip-audit, npm/yarn/pnpm audit, Trivy (vuln/secret/misconfig), Checkov, Hadolint, Zizmor, and Actionlint (in addition to Semgrep).
- **Secret redaction:** Implemented centralized secret redaction before disk output and during normalization/reporting, plus `--redact` on Gitleaks.
- **Honest scoring & ratings:** Domains with no assessment or failed/missing scanners now score `Not assessed` instead of `4/5`, and headline risk rating marks `Incomplete` when coverage is partial.
- **No boilerplate:** Sections 6 (Attack Paths), 8 (MITRE ATT&CK), Executive Summary, and Leadership Asks are now generated dynamically from actual findings and coverage status.
- **Scanner & path fixes:** Fixed `pip-audit` targeting, `trivy` misconfig scanning, multi-Dockerfile `hadolint`, yarn/pnpm audit, CI/CD workflow scanning (`zizmor`/`actionlint`), stderr/exit-code capture, absolute script path resolution, and `.gitignore` protection for `audit-output/`.
- **Deduplication:** Implemented ±3-line deduplication scoped by `(file, cwe_or_category)` so distinct bugs on the same line are preserved while cross-tool duplicates merge.
- **Framework updates:** Updated to OWASP Top 10:2025 and OWASP Top 10 for LLM Applications 2025; added `framework_versions.json` and `scripts/check_updates.py`.
- **Evals & packaging:** Stripped giveaway comments from eval fixtures, added true stored XSS and Kubernetes manifest fixtures, added `evals/run_evals.py`, regenerated `evals/sample_output/` directly from the pipeline, and repackaged `.skill` with POSIX forward slashes.

## [1.0.0] - 2026-12-10
- Initial release of `ciso-security-audit`.
