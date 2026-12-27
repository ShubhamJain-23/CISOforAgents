# Phase 2: Threats & Attack Vectors

Assess exposure and existing controls for macro-level threats: phishing/social engineering, ransomware, malware, DDoS, and zero-day readiness.

## 1. Phishing & Social Engineering
- **What to look for:** Password-only login flows, lack of MFA/WebAuthn enforcement, missing SSO/SAML/OIDC configuration, missing email authentication (SPF, DKIM, DMARC) in DNS/IaC configs.
- **Problem patterns:**
  - Auth config with `mfa_enabled: false` or optional MFA for admin/privileged roles.
  - Terraform/DNS records missing `v=DMARC1; p=reject` or `v=spf1 ... -all`.
- **What good looks like:** Phishing-resistant MFA (FIDO2/WebAuthn) for admins and SSO for workforce; DMARC `p=reject`, DKIM enabled, strict SPF.
- **Mappings:** MITRE ATT&CK `T1566` (Phishing), NIST CSF `PR.AA`, ISO 27001 `A.8.5`.
- **Remediation:** Enforce MFA on all privileged and user accounts; publish strict SPF/DKIM/DMARC records.

## 2. Ransomware Readiness
- **What to look for:** Mutable backups, backups stored in the same account/credentials as production, lack of automated restore testing, overly broad network/IAM blast radius.
- **Problem patterns:**
  - Terraform S3 backup bucket without `object_lock_configuration` or `versioning { enabled = true }`.
  - Database backup scripts using the same admin role as the app.
- **What good looks like:** Immutable/air-gapped backups (Object Lock / WORM), cross-account backup isolation, documented & tested restore drills (RTO/RPO verified).
- **Mappings:** MITRE ATT&CK `T1486` (Data Encrypted for Impact), `T1490` (Inhibit System Recovery), NIST CSF `PR.DS`, `RC.RP`, ISO 27001 `A.8.13`.
- **Remediation:** Enable backup immutability, isolate backup credentials, and schedule quarterly restore tests.

## 3. Malware & File Upload Handling
- **What to look for:** Unvalidated file uploads, trusting `Content-Type` or file extensions alone, executing or serving uploaded files from the same origin, missing AV/CDR scanning.
- **Problem patterns:**
  - Python/Node: saving `file.filename` directly to `public/uploads/` without magic-byte inspection or renaming.
  - Serving user uploads without `Content-Disposition: attachment` or from the main app domain.
- **What good looks like:** Strict allowlist of MIME + magic bytes, random UUID filenames, isolated object storage (S3) on a separate domain, async malware scanning (ClamAV/cloud AV) before processing.
- **Mappings:** OWASP `A04:2021` / `A03:2021`, MITRE ATT&CK `T1204`, NIST CSF `PR.DS`, ISO 27001 `A.8.7`.

## 4. DDoS & Resource Exhaustion
- **What to look for:** Missing rate limiting on auth, search, export, or AI endpoints; unbounded pagination (`limit=999999`); missing WAF/CDN; unbounded autoscaling (cost/wallet DoS).
- **Problem patterns:**
  - Express/FastAPI routes with no rate-limiter middleware (`express-rate-limit`, `slowapi`).
  - GraphQL without query depth/complexity limits.
  - Kubernetes HPA or cloud autoscaling without `maxReplicas` / budget alerts.
- **What good looks like:** Edge WAF/CDN rate limiting, per-IP and per-tenant API throttling, bounded pagination, query complexity caps, and autoscaling ceilings.
- **Mappings:** MITRE ATT&CK `T1498` / `T1499`, NIST CSF `PR.IR`, ISO 27001 `A.8.6`.

## 5. Zero-Day Readiness
- **What to look for:** Unpinned dependencies, stale base images, no SBOM, no virtual patching/WAF rules, lack of defense-in-depth (e.g., app runs as root with full DB/cloud access).
- **What good looks like:** Automated dependency updates (Dependabot/Renovate), SBOM generation in CI, WAF virtual-patching capability, and least-privilege runtime isolation.
- **Mappings:** NIST CSF `ID.RA`, `PR.PS`, ISO 27001 `A.8.8`.
