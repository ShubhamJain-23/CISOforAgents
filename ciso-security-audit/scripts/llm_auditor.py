#!/usr/bin/env python3
"""Direct LLM CISO Auditor (v3.0.0): pure-stdlib OpenAI, Anthropic, Gemini & Ollama client with secret redaction."""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
SKILL_DIR = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))
from redact import redact_text  # noqa: E402

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__",
    "dist", "build", ".next", ".nuxt", "audit-output", "ciso-audit-report",
}

CODE_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".go", ".rb", ".java",
    ".cs", ".php", ".tf", ".yaml", ".yml", ".json", ".toml", ".env", ".sh",
}

PRIORITY_KEYWORDS = (
    "auth", "login", "session", "token", "jwt", "admin", "route", "api",
    "controller", "middleware", "db", "sql", "query", "agent", "mcp", "llm",
    "rag", "prompt", "docker", "k8s", "deploy", "terraform", "workflow", "main", "app", "server",
)

DEFAULT_MODELS = {
    "openai": "gpt-4o",
    "anthropic": "claude-sonnet-4-20250514",
    "gemini": "gemini-2.5-flash",
    "ollama": "llama3.1",
    "openai-compatible": "gpt-4o",
}


def detect_provider(requested: str = "auto") -> str:
    if requested and requested != "auto":
        return requested
    if os.environ.get("OPENAI_API_KEY"):
        return "openai"
    if os.environ.get("ANTHROPIC_API_KEY"):
        return "anthropic"
    if os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"):
        return "gemini"
    if os.environ.get("OLLAMA_HOST") or os.environ.get("OLLAMA_BASE_URL"):
        return "ollama"
    if os.environ.get("LLM_BASE_URL") or os.environ.get("OPENAI_BASE_URL"):
        return "openai-compatible"
    raise RuntimeError(
        "No LLM API key or endpoint found. Set OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY, "
        "or pass --provider ollama --base-url http://localhost:11434/v1"
    )


def collect_code_context(target_dir: Path, max_files: int = 25, max_chars: int = 60_000, redact_before_send: bool = True) -> list[dict]:
    """Collect prioritized, line-numbered, secret-redacted source files within token budget."""
    candidates: list[tuple[int, str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(target_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            ext = fpath.suffix.lower()
            if ext not in CODE_EXTS and not fname.startswith("Dockerfile") and not fname.startswith(".env"):
                continue
            try:
                size = fpath.stat().st_size
                if size == 0 or size > 200_000:
                    continue
            except OSError:
                continue
            rel = str(fpath.relative_to(target_dir)).replace("\\", "/")
            low = rel.lower()
            score = sum(3 for kw in PRIORITY_KEYWORDS if kw in low)
            if ext in {".py", ".js", ".ts", ".tf"} or fname.startswith("Dockerfile"):
                score += 2
            candidates.append((-score, rel, fpath))

    candidates.sort()
    packed: list[dict] = []
    total_chars = 0
    for _, rel, fpath in candidates[:max_files]:
        raw = fpath.read_text(encoding="utf-8", errors="ignore")
        if redact_before_send:
            raw = redact_text(raw)
        numbered = "\n".join(f"{i}: {ln}" for i, ln in enumerate(raw.splitlines(), 1))
        if total_chars + len(numbered) > max_chars:
            remaining = max(500, max_chars - total_chars)
            numbered = numbered[:remaining] + "\n... [truncated]"
        packed.append({"file": rel, "content": numbered})
        total_chars += len(numbered)
        if total_chars >= max_chars:
            break
    return packed


def load_applicable_references(stack: dict) -> str:
    refs_dir = SKILL_DIR / "references"
    selected = [
        "01-asset-inventory-threat-model.md",
        "02-threats-attack-vectors.md",
        "03-appsec-owasp.md",
        "05-blue-team-detection-ir.md",
        "06-red-team-assessment.md",
        "08-supply-chain-secrets.md",
        "09-grc-compliance.md",
    ]
    if stack.get("ai_llm_detected"):
        selected.insert(3, "04-ai-llm-security.md")
    if stack.get("cloud_iac"):
        selected.insert(-2, "07-cloud-container-iac.md")

    chunks = []
    for name in selected:
        p = refs_dir / name
        if p.exists():
            chunks.append(p.read_text(encoding="utf-8")[:2500])
    return "\n\n---\n\n".join(chunks)


def build_audit_prompt(target_dir: Path, stack: dict, builtin_findings: list[dict], files_ctx: list[dict], refs_text: str) -> tuple[str, str]:
    system_prompt = (
        "You are an independent CISO-level security auditor. Analyze the provided codebase, stack fingerprint, "
        "and static baseline findings using OWASP Top 10:2025, OWASP LLM Top 10:2025, MITRE ATT&CK/ATLAS, "
        "NIST CSF 2.0, and ISO/IEC 27001:2022.\n\n"
        "STRICT RULES:\n"
        "1. Return ONLY valid JSON matching the exact schema below—no markdown fences or prose.\n"
        "2. Every finding MUST cite an exact file path and 1-based line number from the provided files.\n"
        "3. Never fabricate files, lines, or unverified attack chains. Mark uncertain items 'Needs validation'.\n"
        "4. Include a valid CVSS:4.0 vector (CVSS:4.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN]) for every finding.\n"
        "5. Never output unredacted secrets.\n\n"
        "REQUIRED JSON SCHEMA:\n"
        "{\n"
        '  "product_name": "string",\n'
        '  "assessment_modes": {"Static": "Performed (Direct LLM + Static)", "Dynamic": "Not Performed", "Infrastructure": "...", "AI Security": "...", "Governance": "..."},\n'
        '  "assessed_domains": ["Threats", "AppSec", "BlueTeam", "RedTeam", "SupplyChain", "GRC"],\n'
        '  "not_applicable_domains": [],\n'
        '  "key_strengths": ["..."],\n'
        '  "attack_paths": [{"title": "...", "finding_ids": [], "steps": "...", "edges": [{"source_finding_id": "", "preconditions": "", "trust_boundary_crossed": "", "attacker_privileges": "", "expected_impact": ""}]}],\n'
        '  "findings": [{\n'
        '    "title": "...", "domain": "AppSec|AI|Cloud|SupplyChain|BlueTeam|RedTeam|GRC|Threats",\n'
        '    "cvss_v4_vector": "CVSS:4.0/AV:.../AC:.../AT:.../PR:.../UI:.../VC:.../VI:.../VA:.../SC:.../SI:.../SA:...",\n'
        '    "exploitability": {"reachability": "confirmed|partial|unverified", "exposure": "internet|api|internal|unknown", "preconditions": "..."},\n'
        '    "likelihood": 1, "business_impact": 1, "adjustment_rationale": "...",\n'
        '    "evidence": [{"file": "relative/path", "line": 1, "snippet_redacted": "exact code snippet"}],\n'
        '    "attack_scenario": "...", "business_impact_statement": "...", "remediation": "...",\n'
        '    "effort": "S|M|L", "owner_suggestion": "...",\n'
        '    "mappings": {"owasp": "A05:2025", "cwe": "CWE-89", "mitre_attack": "T1190", "nist_csf": "PR.DS", "iso27001": "A.8.28"},\n'
        '    "status": "Confirmed|Likely|Observed|Needs validation", "source": "llm-direct"\n'
        "  }]\n"
        "}\n\n"
        "REFERENCE PLAYBOOKS:\n" + refs_text[:14000]
    )

    files_blob = "\n\n".join(f"=== FILE: {f['file']} ===\n{f['content']}" for f in files_ctx)
    user_prompt = (
        f"TARGET: {target_dir.name}\n"
        f"STACK FINGERPRINT:\n{json.dumps(stack, indent=2)}\n\n"
        f"BUILTIN STATIC BASELINE ({len(builtin_findings)} findings — focus on deeper cross-file IDOR/authz, business logic, STRIDE, AI/MCP, BlueTeam & GRC gaps, and confirm/refine baseline items):\n"
        f"{json.dumps(builtin_findings[:25], indent=2)}\n\n"
        f"SOURCE FILES (secrets already redacted before transmission):\n{files_blob}"
    )
    return system_prompt, user_prompt


def _http_post_json(url: str, headers: dict, body: dict, timeout: int = 120) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="ignore")[:500]
        raise RuntimeError(f"LLM API HTTP {e.code} from {url}: {err_body}") from e


def call_llm(provider: str, model: str, system_prompt: str, user_prompt: str, base_url: str | None = None) -> str:
    if provider in {"openai", "ollama", "openai-compatible"}:
        default_url = "http://localhost:11434/v1" if provider == "ollama" else "https://api.openai.com/v1"
        url_root = (base_url or os.environ.get("LLM_BASE_URL") or os.environ.get("OPENAI_BASE_URL") or os.environ.get("OLLAMA_HOST") or default_url).rstrip("/")
        if not url_root.endswith("/v1") and "ollama" in provider and "/v1" not in url_root:
            url_root += "/v1"
        api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("LLM_API_KEY") or ("ollama" if provider == "ollama" else "")
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        resp = _http_post_json(
            f"{url_root}/chat/completions",
            headers,
            {
                "model": model,
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
        )
        return resp["choices"][0]["message"]["content"]

    if provider == "anthropic":
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            raise RuntimeError("ANTHROPIC_API_KEY is not set.")
        url_root = (base_url or "https://api.anthropic.com").rstrip("/")
        resp = _http_post_json(
            f"{url_root}/v1/messages",
            {"x-api-key": api_key, "anthropic-version": "2023-06-01"},
            {
                "model": model,
                "max_tokens": 8192,
                "temperature": 0.1,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            },
        )
        return "".join(blk.get("text", "") for blk in resp.get("content", []) if blk.get("type") == "text")

    if provider == "gemini":
        api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        if not api_key:
            raise RuntimeError("GEMINI_API_KEY is not set.")
        url_root = (base_url or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
        resp = _http_post_json(
            f"{url_root}/models/{model}:generateContent?key={api_key}",
            {},
            {
                "systemInstruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
            },
        )
        return resp["candidates"][0]["content"]["parts"][0]["text"]

    raise ValueError(f"Unsupported LLM provider: {provider}")


def extract_json_payload(raw_text: str) -> dict:
    txt = raw_text.strip()
    fence = re.search(r"```(?:json)?\s*([\s\S]*?)```", txt)
    if fence:
        txt = fence.group(1).strip()
    start = txt.find("{")
    end = txt.rfind("}")
    if start != -1 and end != -1 and end > start:
        txt = txt[start:end + 1]
    data = json.loads(txt)
    if not isinstance(data, dict) or "findings" not in data:
        raise ValueError("LLM response JSON must be an object containing a 'findings' list.")
    for f in data.get("findings", []):
        f.setdefault("source", "llm-direct")
        for ev in f.get("evidence", []):
            ev["snippet_redacted"] = redact_text(ev.get("snippet_redacted", ""))
    return data


def run_llm_audit(
    target_dir: Path,
    out_dir: Path,
    provider: str = "auto",
    model: str | None = None,
    base_url: str | None = None,
    max_files: int = 25,
    max_chars: int = 60_000,
) -> dict:
    prov = detect_provider(provider)
    chosen_model = model or os.environ.get("CISO_LLM_MODEL") or DEFAULT_MODELS.get(prov, "gpt-4o")

    stack_file = out_dir / "stack.json"
    stack = json.loads(stack_file.read_text(encoding="utf-8")) if stack_file.exists() else {}
    builtin_file = out_dir / "builtin_findings.json"
    builtin_findings = json.loads(builtin_file.read_text(encoding="utf-8")).get("findings", []) if builtin_file.exists() else []

    files_ctx = collect_code_context(target_dir, max_files=max_files, max_chars=max_chars, redact_before_send=True)
    refs_text = load_applicable_references(stack)
    sys_prompt, usr_prompt = build_audit_prompt(target_dir, stack, builtin_findings, files_ctx, refs_text)

    print(f"[+] Calling direct LLM auditor ({prov} / {chosen_model}) on {len(files_ctx)} file(s)...")
    raw_resp = call_llm(prov, chosen_model, sys_prompt, usr_prompt, base_url=base_url)
    payload = extract_json_payload(raw_resp)
    payload["llm_telemetry"] = {"provider": prov, "model": chosen_model, "files_analyzed": len(files_ctx)}

    out_dir.mkdir(parents=True, exist_ok=True)
    manual_path = out_dir / "manual_findings.json"
    manual_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"[+] Direct LLM findings ({len(payload.get('findings', []))}) written to {manual_path}")
    return payload


def main():
    parser = argparse.ArgumentParser(description="Run direct LLM CISO security audit (v3.0.0).")
    parser.add_argument("target", nargs="?", default=".", help="Target repository directory")
    parser.add_argument("--out-dir", required=True, help="Output directory")
    parser.add_argument("--provider", default="auto", choices=["auto", "openai", "anthropic", "gemini", "ollama", "openai-compatible"])
    parser.add_argument("--model", default=None, help="LLM model name override")
    parser.add_argument("--base-url", default=None, help="Custom API base URL (e.g. Ollama/vLLM/LiteLLM)")
    parser.add_argument("--max-files", type=int, default=25)
    parser.add_argument("--max-chars", type=int, default=60000)
    args = parser.parse_args()

    run_llm_audit(
        Path(args.target).resolve(),
        Path(args.out_dir),
        provider=args.provider,
        model=args.model,
        base_url=args.base_url,
        max_files=args.max_files,
        max_chars=args.max_chars,
    )


if __name__ == "__main__":
    main()
