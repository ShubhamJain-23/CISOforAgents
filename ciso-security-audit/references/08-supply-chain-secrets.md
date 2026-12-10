# Phase 8: Supply Chain & Secrets

## 1. Dependency & Lockfile Security
- **What to look for:** Known CVEs in dependencies (`package.json`, `requirements.txt`, `go.mod`, `Gemfile`), missing lockfiles (`package-lock.json`, `poetry.lock`, `go.sum`), unpinned versions (`*`, `latest`), abandoned or typosquatted packages.
- **What good looks like:** Committed lockfiles, automated SCA (`osv-scanner`, `npm audit`, `pip-audit`, `trivy fs`), Dependabot/Renovate enabled, SBOM generated in CI (`syft`).
- **Mappings:** OWASP `A06`, NIST CSF `ID.SC`, ISO 27001 `A.8.8`.

## 2. CI/CD Pipeline Security
- **Problem patterns:**
  - GitHub Actions: `uses: actions/checkout@v4` (mutable tag instead of full commit SHA), `pull_request_target` with untrusted checkout, `permissions: write-all`, static cloud keys in secrets instead of OIDC.
- **What good looks like:** Actions pinned to full commit SHAs, minimal `permissions` block, OIDC federation for cloud deploys, branch protection requiring PR reviews + status checks.
- **Mappings:** MITRE ATT&CK `T1195` (Supply Chain Compromise), NIST CSF `PR.PS`.

## 3. Hardcoded Secrets & Git History
- **What to look for:** AWS keys (`AKIA...`), GCP/Azure keys, Stripe/OpenAI/Anthropic keys (`sk-...`), private keys (`-----BEGIN ... PRIVATE KEY-----`), database URLs with passwords, JWT secrets.
- **Redaction rule:** Always redact in output: show first 4 chars + type + `file:line` (e.g., `AKIA**** (AWS Access Key) at config.py:12`).
- **What good looks like:** Secrets stored in a secrets manager (AWS Secrets Manager, Vault, GCP Secret Manager), `.env` in `.gitignore`, pre-commit + CI secret scanning (`gitleaks`/`trufflehog`).
- **Mappings:** CWE-798, MITRE ATT&CK `T1552`, NIST CSF `PR.DS`.
