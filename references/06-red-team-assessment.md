# Phase 6: Offensive Assessment (Red Team)

Perform **authorized, non-destructive** attack-surface enumeration and attack-path analysis. Never generate working exploit code for live systems.

## 1. Attack-Surface Enumeration (Static)
- **Exposed ports & services:** Check `Dockerfile` (`EXPOSE`), `docker-compose.yml` (`ports`), Kubernetes `Service` (`LoadBalancer`, `NodePort`, `Ingress`).
- **Public & hidden endpoints:** Unauthenticated API routes, `/debug`, `/metrics`, `/swagger`, `/graphql`, `/admin`, health endpoints leaking environment/version info.
- **Problem patterns:**
  - `docker-compose.yml` binding `0.0.0.0:5432:5432` or `0.0.0.0:6379:6379` (exposing DB/Redis).
  - Admin or debug routes without auth middleware.
- **What good looks like:** Internal services bound to private networks only; admin/metrics endpoints behind VPN/zero-trust/auth; debug routes disabled in production.

## 2. Attack-Path Analysis (Chaining Findings)
Chain individual weaknesses into realistic attacker narratives to demonstrate business risk:
- Example 1: `Hardcoded AWS key in repo -> S3 bucket read -> Customer PII exfiltration`
- Example 2: `IDOR on /api/users/{id} -> Email/token leak -> Account takeover`
- Example 3: `Prompt injection in RAG doc -> Excessive agency tool call -> Internal data exfiltration`

## 3. External Pentest Scoping Recommendations
Recommend focused areas for a future authorized human pentest:
- Authentication, session management, and MFA bypasses
- Multi-tenant authorization boundaries (IDOR/BOLA)
- Business-logic abuse (payment, rate limits, race conditions)
- AI/LLM prompt injection and tool-calling boundaries (if applicable)

## 4. Mappings
- MITRE ATT&CK: `TA0043` (Reconnaissance), `TA0001` (Initial Access), `TA0009` (Collection), `TA0010` (Exfiltration).
- NIST CSF `ID.RA`, ISO 27001 `A.8.8`.
