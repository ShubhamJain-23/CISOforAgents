# Phase 5: Defensive Posture (Blue Team)

Assess logging, monitoring, detection engineering, and incident response readiness, mapped to **MITRE ATT&CK**.

## 1. Security Logging & Audit Trails
- **What to look for:**
  - Are authentication events (login success/failure, MFA changes, password resets), authorization failures (403s), admin actions, and bulk data exports logged?
  - Are logs structured (JSON), centralized, tamper-resistant (append-only/WORM), and retained per policy?
  - **Negative check:** Are secrets, tokens, passwords, or raw PII logged?
- **Problem patterns:**
  - `console.log("User login failed")` with no user ID, IP, or timestamp.
  - Logging `req.headers` (leaks `Authorization` / `Cookie`) or `req.body` (leaks passwords).
- **What good looks like:** Structured JSON logs with `timestamp`, `actor_id`, `action`, `resource`, `outcome`, `source_ip`, `correlation_id`, shipped to a central SIEM/log store with sensitive fields redacted.
- **Mappings:** OWASP `A09`, MITRE ATT&CK `T1078` detection, NIST CSF `DE.CM`, ISO 27001 `A.8.15`.

## 2. Detection & Monitoring
- **What to look for:** Evidence of SIEM integration, alerting rules (e.g., Terraform/YAML alert definitions for brute force, impossible travel, privilege escalation, unusual API spikes), EDR/XDR on hosts/containers.
- **What good looks like:** Automated alerts for high-severity security events routed to on-call/SOC with documented triage playbooks.
- **Mappings:** NIST CSF `DE.AE`, ISO 27001 `A.8.16`.

## 3. Incident Response (IR) Readiness
- **What to look for:**
  - Documented IR plan and runbooks (`docs/incident-response.md`, `RUNBOOK.md`).
  - Technical containment levers: feature flags/kill switches, API key/session revocation, account lockout, IP blocking.
  - Forensic readiness (preserved logs, snapshots) and post-incident review (blameless postmortem) process.
- **What good looks like:** Tested IR runbooks, one-click key/session revocation, automated containment, and defined escalation contacts.
- **Mappings:** NIST CSF `RS.MA`, `RS.MI`, `RC.RP`, ISO 27001 `A.5.24`–`A.5.28`.

## 4. MITRE ATT&CK Coverage Summary
Map observed detections and gaps across key tactics:
- **Initial Access** (`TA0001`): WAF, rate limiting, auth failure alerts
- **Execution / Persistence** (`TA0002`, `TA0003`): Container runtime security, CI/CD audit logs
- **Privilege Escalation / Credential Access** (`TA0004`, `TA0006`): IAM/RBAC change alerts, secret scanning
- **Exfiltration / Impact** (`TA0010`, `TA0040`): DLP, egress monitoring, backup immutability
