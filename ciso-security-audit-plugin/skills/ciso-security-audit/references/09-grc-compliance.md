# Phase 9: Governance, Risk & Compliance (GRC)

Evaluate organizational controls and map gaps to relevant frameworks. **Only map frameworks relevant to the product's data and markets.**

## 1. Core GRC Controls to Check
- **Access reviews:** Periodic review of user/admin/cloud access.
- **Vulnerability management SLAs:** Defined remediation timelines (e.g., Critical: 24–72h, High: 7–14d, Medium: 30d).
- **Secure SDLC:** PR reviews, branch protection, automated SAST/SCA in CI, security champions.
- **Vendor risk:** Third-party/subprocessor security review (SOC 2 / DPA).
- **Data classification & retention:** PII/payment/health tagging, retention & deletion schedules.
- **Encryption standards:** TLS 1.2+ in transit, AES-256 at rest, key rotation.
- **BCP/DR:** Defined RTO/RPO, tested backup/failover.
- **Security awareness:** Annual training, phishing simulations.

## 2. Framework Mappings
- **NIST CSF 2.0:** Govern (`GV`), Identify (`ID`), Protect (`PR`), Detect (`DE`), Respond (`RS`), Recover (`RC`).
- **ISO/IEC 27001:2022 Annex A:** Organizational (`A.5`), People (`A.6`), Physical (`A.7`), Technological (`A.8`).
- **SOC 2 Trust Services Criteria:** Security (CC6–CC8), Availability, Confidentiality, Processing Integrity, Privacy.
- **Domain/Regional Regulations (apply only if relevant):**
  - **GDPR / India DPDP Act 2023:** Consent, data minimization, breach notification, data subject rights (erasure/access).
  - **PCI DSS v4.0:** Cardholder data environment isolation, tokenization, strong cryptography.
  - **HIPAA:** ePHI encryption, BAA, audit controls, access controls.
  - **EU AI Act:** Risk classification, transparency, human oversight, logging for high-risk AI.
