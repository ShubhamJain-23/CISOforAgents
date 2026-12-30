# Changelog

## [3.0.2] - 2026-12-30
### Changed
- Fix npm-audit deduplication, idempotent secret redaction, local .env scoring/Top-5 grouping, and MITRE tactic mappings (plus PR #2 by @Nushkiee404)

## [3.0.1] - 2026-12-30
### Changed
- Require valid CVSS v4.0 vector and framework mappings for Confirmed status (PR #2 by @Nushkiee404)

## [3.0.0] - 2026-12-27
### Added
- **Direct LLM Audit Mode (`scripts/llm_auditor.py` + `--llm` / `llm-audit` CLI):** Run a full CISO deep audit directly against **OpenAI**, **Anthropic Claude**, **Google Gemini**, or local **Ollama / OpenAI-compatible** models using pure Python stdlib (`urllib.request`, zero extra dependencies).
- **Secret Redaction Before LLM Transmission:** Automatically strips credentials from source snippets via `redact.py` before sending code context to external LLM APIs.
- **Anti-Hallucination Verification:** All direct-LLM findings flow into `manual_findings.json` and pass through the 7-point `verify_findings.py` gate before reaching the report.

## [2.2.0] - 2026-12-27
### Added
- **Cross-Platform Built-In Static Audit Engine (`scripts/builtin_audit.py`):** Performs zero-dependency Python AST, JS/TS, Secrets, AI/LLM/MCP, Dockerfile, Terraform, Kubernetes, and GitHub Actions security analysis plus Windows/Unix-native external scanner execution (no `bash` required).
- **Project-Local Output Folder (`<target>/ciso-audit-report/`):** `ciso-security-audit audit` and `scan` now store `CISO_Security_Audit_Report.md`, `risk_register.csv`, `findings.json`, and `raw/` directly inside `<target>/ciso-audit-report/` (auto-protected by `.gitignore`), printing a clear CLI summary on completion.

## [2.1.1] - 2026-12-26
### Changed
- Enriched `package.json` (`main`, `readme`, `preferGlobal`, `repository.directory`, `author` object, expanded `keywords`) and `README.md` for full metadata display on npmjs.com and PyPI.
- Recalibrated `scripts/risk_engine.py` CVSS v4.0 subsequent-system penalty and fixed `scripts/normalize_findings.py` `_load_json` default parameter.

## [2.1.0] - 2026-12-11
### Added
- **Single-Source-of-Truth Versioning (`VERSION` + `scripts/bump_version.py`):** Added SemVer bump/drift-check CLI (`--check`, `major|minor|patch|X.Y.Z`, `--package`) and automated version consistency check in `evals/run_evals.py`.
- **Report Traceability:** `build_report.py` now stamps the exact `ciso-security-audit` version into generated reports.
- **Agent Playbooks:** Added `INSTALL_FOR_AGENTS.md` and `RUN_AUDIT_ON_PYTHON.md` integrated into `README.md`.
- **1:1 Phase-to-Reference Ordering (`01`–`09`):** Added `references/01-asset-inventory-threat-model.md` for Phase 1 and aligned `01`–`09` strictly 1:1 with Phases 1–9.
- **PyPI & npm Distribution:** Added `pyproject.toml`, `ciso_security_audit/` CLI package, `package.json`, `bin/ciso-security-audit.js`, `LICENSE`, `README.md`, and `PUBLISHING.md`.

### Fixed
- Synchronized `references/framework_versions.json` (`skill_version`) with the active release version.

## [2.0.0] - 2026-12-10
### Added
- **Independent Evidence Verification Engine (`scripts/verify_findings.py`):** Enforces a 7-point contract (file existence, line bounds, snippet match, preconditions/reachability, valid CVSS v4.0 vector, centralized framework mapping check, and strict `Confirmed` vs `Needs validation` enforcement).
- **CVSS v4.0 & Contextual Risk Engine (`scripts/risk_engine.py`):** Separates Technical Severity (deterministic CVSS v4.0 vector calculation), Exploitability (reachability, exposure, preconditions), and Business Risk.
- **Centralized Framework Mapping Registry (`references/framework_mappings.json`):** Versioned CWE-to-OWASP/MITRE/NIST/ISO mappings with rationale, confidence, and applicability conditions.
- **Multi-Dimensional Scorecard & Assessment Modes:** Explicitly tracks `Static`, `Dynamic`, `Infrastructure`, `AI Security`, and `Governance` modes and separates Findings, Coverage, Control Effectiveness, and Evidence Confidence.
- **Evidence-Backed Attack-Path Graph:** Attack chains require explicit edge metadata (`source_finding_id`, `preconditions`, `trust_boundary_crossed`, `attacker_privileges`, `expected_impact`); unverified chains are labeled `Hypothetical (Needs validation)`.
- **Expanded AI / MCP / Multi-Agent Security & Multi-Layer Detection:** `detect_stack.py` checks 5 layers (`manifest`, `import`, `endpoint`, `mcp_tools`, `env_config`); `references/03-ai-llm-security.md` covers MCP tool permissions, RAG/memory isolation, and inter-agent trust.
- **Expanded Eval Suite:** Added monorepo, MCP/agent, custom HTTP/Ollama AI, and adversarial safe-code fixtures plus automated verification/CVSS/dedup tests in `evals/run_evals.py`.

### Fixed
- Eliminated `bash -c` string interpolation in `scripts/run_scanners.sh` (shell safety).
- Scanned ALL nested `requirements*.txt`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, and `go.mod` directories in monorepos.
- Fixed finding deduplication to prevent merging distinct sinks within ±3 lines while preserving highest CVSS across tools.

## [1.1.0] - 2026-12-10
- Added multi-scanner parsing, secret redaction, honest Incomplete/Not assessed scoring, OWASP 2025 updates, eval runner, and POSIX `.skill` packaging.

## [1.0.0] - 2026-12-10
- Initial release of `ciso-security-audit`.
