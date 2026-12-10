# Phase 4: AI / LLM Security (OWASP Top 10 for LLM Applications 2025 & MITRE ATLAS)

Load this reference **only** when the target uses or builds AI/LLM features. Assess against **OWASP Top 10 for LLM Applications 2025** and **MITRE ATLAS**.

## 1. Prompt Injection (LLM01:2025)
- **What to look for:** Untrusted user input, web-scraped content, emails, or RAG documents concatenated directly into system/developer prompts without delimiters or isolation.
- **Problem patterns:**
  - `prompt = f"You are a helpful assistant. Summarize this document: {user_doc}"`
  - Indirect injection: RAG retrieving external/user-submitted docs and passing them verbatim into system instructions.
- **What good looks like:** Strict separation of system instructions and untrusted data, privilege separation so untrusted text cannot trigger privileged tools, input/output guardrails.
- **Mappings:** OWASP `LLM01:2025`, MITRE ATLAS `AML.T0051`.

## 2. Sensitive Information Disclosure (LLM02:2025)
- **What to look for:** PII, secrets, or proprietary data leaked in LLM responses, training/fine-tuning sets, or logged verbatim in prompt/completion telemetry.
- **Problem patterns:**
  - `logger.info(f"LLM prompt: {full_prompt}")` containing user PII, API keys, or session tokens.
- **What good looks like:** PII redaction/scrubbing before sending to external LLM APIs and before logging; output filtering.
- **Mappings:** OWASP `LLM02:2025`, ISO 27001 `A.8.11`.

## 3. Supply Chain (LLM03:2025)
- **What to look for:** Loading untrusted model weights via `pickle` / `torch.load()` without `weights_only=True` or `safetensors`; unverified third-party adapters, datasets, or MCP/tool plugins.
- **What good looks like:** Use `safetensors`, verify model/dataset provenance and SHA-256 checksums, pin model versions.
- **Mappings:** OWASP `LLM03:2025`, CWE-502, MITRE ATLAS `AML.T0010`.

## 4. Data and Model Poisoning (LLM04:2025)
- **What to look for:** Unvalidated user feedback, public web scrapes, or unauthenticated uploads feeding directly into fine-tuning or RAG knowledge bases.
- **What good looks like:** Data provenance validation, anomaly filtering, and human moderation before ingestion into training/RAG corpora.
- **Mappings:** OWASP `LLM04:2025`, MITRE ATLAS `AML.T0020`.

## 5. Improper Output Handling (LLM05:2025)
- **What to look for:** LLM output passed directly into SQL queries, shell commands, `eval()`, HTML/DOM (`innerHTML`), or downstream APIs without validation or sanitization.
- **Problem patterns:**
  - `cursor.execute(llm_response)` or `subprocess.run(llm_cmd, shell=True)`
  - Rendering LLM markdown/HTML directly in browser without DOMPurify.
- **What good looks like:** Treat LLM output as untrusted input; use parameterized queries, strict JSON schema validation, and HTML sanitization.
- **Mappings:** OWASP `LLM05:2025`, CWE-89, CWE-79, CWE-78.

## 6. Excessive Agency (LLM06:2025)
- **What to look for:** LLM agents granted broad tool permissions (`delete_user`, `execute_sql`, `send_email`, `transfer_funds`, `shell_exec`) without scoping, least privilege, or human-in-the-loop (HITL) approval.
- **What good looks like:** Read-only tools by default, least-privilege scoped tokens, explicit HITL confirmation for state-changing or irreversible actions.
- **Mappings:** OWASP `LLM06:2025`, NIST CSF `PR.AA`.

## 7. System Prompt Leakage (LLM07:2025)
- **What to look for:** Secrets, API keys, internal database schemas, authorization rules, or confidential business logic embedded inside system prompts (which attackers can extract via prompt-extraction attacks).
- **What good looks like:** Never place secrets or security enforcement inside system prompts; enforce authorization and secret isolation in deterministic backend code.
- **Mappings:** OWASP `LLM07:2025`, CWE-200.

## 8. Vector and Embedding Weaknesses (LLM08:2025)
- **What to look for:** Multi-tenant vector databases (Pinecone, Chroma, pgvector, Weaviate) queried without tenant/user ACL filters, allowing cross-tenant data leakage via semantic search, or unauthenticated embedding ingestion.
- **Problem patterns:**
  - `vector_db.similarity_search(query, k=5)` without `filter={"tenant_id": current_user.tenant_id}`.
- **What good looks like:** Mandatory metadata/ACL filtering enforced at query time, access-controlled ingestion, and tenant isolation.
- **Mappings:** OWASP `LLM08:2025`, CWE-284.

## 9. Misinformation (LLM09:2025)
- **What to look for:** High-stakes domains (medical, legal, financial, security decisions) relying on ungrounded LLM outputs without citations, deterministic verification, or disclaimers.
- **Mappings:** OWASP `LLM09:2025`.

## 10. Unbounded Consumption (LLM10:2025)
- **What to look for:** Missing `max_tokens`, missing per-user/IP rate limits, unbounded agent loops, or missing spend caps enabling denial-of-wallet / resource exhaustion.
- **What good looks like:** Hard token budgets, iteration limits on agent loops, rate limiting, and billing alerts/hard caps.
- **Mappings:** OWASP `LLM10:2025`, CWE-400.

## 11. Organizational AI Threats & Defensive AI
- Note exposure to AI-assisted phishing and voice/video deepfakes targeting finance/IT, plus opportunities to use AI defensively (alert triage, log summarization, automated PR security review).
