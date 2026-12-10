# Phase 4: AI / LLM Security

Load this reference **only** when the target uses or builds AI/LLM features. Assess against **OWASP Top 10 for LLM Applications** and **MITRE ATLAS**.

## 1. Prompt Injection (LLM01)
- **What to look for:** Untrusted user input, web-scraped content, emails, or RAG documents concatenated directly into system prompts or instructions without delimiters or isolation.
- **Problem patterns:**
  - `prompt = f"You are a helpful assistant. Summarize this document: {user_doc}"`
  - Indirect injection: RAG retrieving external/user-submitted docs and passing them verbatim into the system/developer message.
- **What good looks like:** Clear separation of system instructions and untrusted data, input/output guardrails, privilege separation so untrusted text cannot trigger privileged tools.
- **Mappings:** OWASP `LLM01`, MITRE ATLAS `AML.T0051`.

## 2. Insecure Output Handling (LLM02)
- **What to look for:** LLM output passed directly into SQL queries, shell commands, `eval()`, HTML/DOM (`innerHTML`), or downstream APIs without validation or sanitization.
- **Problem patterns:**
  - `cursor.execute(llm_response)` or `subprocess.run(llm_cmd, shell=True)`
  - Rendering LLM markdown/HTML directly in browser without DOMPurify.
- **What good looks like:** Treat LLM output as untrusted user input; use parameterized queries, strict JSON schema validation, and HTML sanitization.
- **Mappings:** OWASP `LLM02`, CWE-79, CWE-89, CWE-78.

## 3. Excessive Agency & Missing Human-in-the-Loop (LLM08)
- **What to look for:** LLM agents granted broad tool permissions (e.g., `delete_user`, `execute_sql`, `send_email`, `transfer_funds`, `shell_exec`) without scoping, least privilege, or human approval for high-impact actions.
- **Problem patterns:**
  - Tool definitions exposing destructive or write operations to an autonomous loop with no confirmation step.
- **What good looks like:** Read-only tools by default, least-privilege API tokens, explicit human-in-the-loop (HITL) confirmation for state-changing or irreversible actions.
- **Mappings:** OWASP `LLM08`, NIST CSF `PR.AA`.

## 4. Sensitive Information Disclosure & PII in Logs (LLM06)
- **What to look for:** Secrets or PII embedded in system prompts, training data, or logged verbatim in prompt/completion telemetry.
- **Problem patterns:**
  - `logger.info(f"LLM prompt: {full_prompt}")` containing user PII, API keys, or session tokens.
  - System prompts containing internal API keys or confidential business logic.
- **What good looks like:** PII redaction before sending to external LLM APIs and before logging; no secrets in system prompts.
- **Mappings:** OWASP `LLM06`, ISO 27001 `A.8.11`.

## 5. RAG & Vector Store Access Control
- **What to look for:** Multi-tenant vector databases (Pinecone, Chroma, pgvector, Weaviate) queried without tenant/user ACL filters, allowing cross-tenant data leakage via semantic search.
- **Problem patterns:**
  - `vector_db.similarity_search(query, k=5)` without `filter={"tenant_id": current_user.tenant_id}`.
- **What good looks like:** Mandatory metadata/ACL filtering enforced at the query layer before returning chunks to the LLM.

## 6. Model Supply Chain & Cost/DoS Abuse (LLM04, LLM05)
- **What to look for:** Loading untrusted model weights via `pickle` / `torch.load()` without `weights_only=True` or `safetensors`; missing token/rate/budget limits on LLM endpoints.
- **What good looks like:** Use `safetensors`, verify model hashes, enforce `max_tokens`, per-user rate limits, and spend caps.

## 7. Organizational AI Threats & Defensive AI
- Note exposure to AI-assisted phishing, voice/video deepfakes targeting finance/IT, and opportunities to use AI defensively (alert triage, log summarization, automated PR security review).
