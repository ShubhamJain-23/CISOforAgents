# Phase 1: Asset Inventory & STRIDE Threat Model

Build a complete system inventory, map trust boundaries and data flows, apply **STRIDE** per boundary, and profile likely threat actors before diving into domain-specific checks.

## 1. Asset & Attack-Surface Inventory
- **Services & Entry Points:** Web routes, REST/GraphQL/gRPC APIs, background workers/queues, webhooks, scheduled jobs, CLI commands, and admin interfaces.
- **Data Stores & Classification:** SQL/NoSQL databases, caches (Redis), object storage (S3/GCS), vector databases, and logs — classify data handled (PII, PCI/payment, PHI/health, IP, credentials).
- **Third-Party Integrations & AI/MCP:** Payment gateways, SSO/IdP providers, email/SMS APIs, LLM APIs, vector stores, and MCP servers/tools.
- **Secrets & Trust Boundaries:** Where untrusted internet/user input crosses into authenticated app code, where app code talks to internal services/databases, and where agents call external tools.

## 2. Data-Flow & Trust-Boundary Mapping
- **What to look for:** Routes missing auth middleware, internal microservices trusting unverified headers (`X-User-Id`, `X-Forwarded-For`), webhooks lacking HMAC signature verification, multi-tenant stores lacking tenant isolation.
- **What good looks like:** Explicit trust-boundary diagrams/descriptions, authenticated and authorized boundaries at every service hop, signed webhooks, and encrypted transport (TLS 1.2+).

## 3. STRIDE Threat Model (Per Trust Boundary)
Evaluate each trust boundary across all six STRIDE categories:
- **Spoofing:** Can an attacker impersonate a user, service, or webhook? (`CWE-287`, MITRE `T1078`)
- **Tampering:** Can data in transit, in DB, in RAG corpora, or in CI artifacts be altered? (`CWE-345`, `T1565`)
- **Repudiation:** Are critical state changes and auth events logged with actor + timestamp? (`CWE-778`, NIST `DE.CM`)
- **Information Disclosure:** Can PII, secrets, stack traces, or cross-tenant records leak? (`CWE-200`, `T1005`)
- **Denial of Service:** Can unauthenticated callers exhaust CPU, DB connections, storage, or LLM tokens? (`CWE-400`, `T1499`)
- **Elevation of Privilege:** Can a standard user invoke admin actions, escape a container, or abuse an agent tool? (`CWE-269`, `T1068`)

## 4. Threat Actor Profiling
Identify realistic adversaries based on product exposure and data value:
- Opportunistic internet scanners / automated credential-stuffing bots
- Ransomware & extortion groups targeting backups and internet-facing services
- Malicious or compromised insiders / overly privileged developers
- Competitors / scrapers / abusive tenants
- Targeted / nation-state actors (for critical infrastructure, defense, or high-value fintech/healthcare)

## 5. Framework Mappings
- **NIST CSF 2.0:** `ID.AM` (Asset Management), `ID.RA` (Risk Assessment)
- **ISO/IEC 27001:2022:** `A.5.9` (Inventory of Information Assets), `A.5.12` (Classification), `A.8.25` (Secure Development Lifecycle)
