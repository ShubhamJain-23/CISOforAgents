# Phase 4: AI, LLM, RAG, MCP & Multi-Agent Security (OWASP LLM Top 10:2025 & MITRE ATLAS)

Load this reference **only** when `detect_stack.py` (`ai_llm_detected`) or manual review identifies AI/LLM, RAG, MCP, or agentic features.

## 1. Prompt Injection (LLM01:2025)
- **What to look for:** Untrusted user input, scraped web content, emails, or RAG chunks concatenated directly into system/developer prompts without isolation.
- **What good looks like:** Strict instruction/data separation, untrusted inputs cannot trigger privileged tools, deterministic input/output policy enforcement.
- **Mappings:** OWASP `LLM01:2025`, CWE-77, MITRE ATLAS `AML.T0051`.

## 2. Sensitive Information Disclosure (LLM02:2025)
- **What to look for:** PII, credentials, or internal metadata leaked in completions, fine-tuning data, or telemetry logs (`logger.info(full_prompt)`).
- **What good looks like:** PII/secret redaction before external LLM API calls and before logging; output DLP checks.

## 3. Supply Chain (LLM03:2025)
- **What to look for:** Untrusted model weights (`pickle` / `torch.load()` without `weights_only=True`), unverified HuggingFace adapters, third-party MCP servers or plugins loaded without pinning/checksums.
- **What good looks like:** Use `safetensors`, pin model/MCP server versions and digests, audit third-party tool schemas.

## 4. Data and Model Poisoning (LLM04:2025)
- **What to look for:** Unvalidated user feedback or public scrapes ingested directly into fine-tuning or RAG corpora.
- **What good looks like:** Provenance tracking, ingestion access control, anomaly filtering.

## 5. Improper Output Handling (LLM05:2025)
- **What to look for:** LLM output passed directly into SQL (`conn.execute(output)`), OS shell (`subprocess(..., shell=True)`), `eval()`, or browser HTML (`innerHTML` / `dangerouslySetInnerHTML`).
- **What good looks like:** Treat all LLM outputs as untrusted; enforce parameterized queries, strict JSON schema validation, and HTML escaping/DOMPurify.

## 6. Excessive Agency & MCP Tool Permissions (LLM06:2025)
- **What to look for:** Agents or MCP servers exposing destructive/write tools (`execute_sql`, `delete_user`, `shell_exec`, `transfer_funds`, unrestricted filesystem/HTTP tools) without least privilege or human-in-the-loop (HITL) approval.
- **MCP-specific checks:**
  - Unauthenticated local/remote MCP transports, overly broad filesystem roots (`/`), wildcard OAuth scopes, tool-description prompt injection (poisoned MCP tool metadata).
- **What good looks like:** Read-only tools by default, scoped per-user/per-tenant OAuth tokens, explicit HITL confirmation for state-changing actions, pinned/trusted MCP servers.

## 7. System Prompt Leakage (LLM07:2025)
- **What to look for:** API keys, database schemas, or authorization logic embedded inside system prompts.
- **What good looks like:** Zero secrets or security boundaries inside system prompts; enforce authz in deterministic backend code.

## 8. Vector, RAG & Memory Weaknesses (LLM08:2025)
- **What to look for:** Multi-tenant vector stores (Pinecone, Chroma, pgvector, Weaviate) or persistent agent memory queried without mandatory `tenant_id` / user ACL filters; cross-session memory poisoning.
- **What good looks like:** Mandatory metadata/ACL filters enforced at the DB query layer, isolated per-tenant namespaces, and signed/validated memory writes.

## 9. Multi-Agent Trust & Delegation
- **What to look for:** Orchestrator agents blindly trusting subagent responses as system instructions, forwarding full parent credentials to untrusted subagents, or unguarded inter-agent message queues.
- **What good looks like:** Least-privilege credential scoping per subagent, structured schema validation on inter-agent messages, and explicit trust boundaries between agents.

## 10. Misinformation (LLM09:2025) & Unbounded Consumption (LLM10:2025)
- **What to look for:** Missing `max_tokens`, missing per-user/IP rate limits, unbounded agent retry loops, or missing spend caps enabling denial-of-wallet.
- **What good looks like:** Hard token budgets, max loop/step ceilings, rate limits, and spend alerts/caps.
