# Agent Instructions: Run CISO Security Audit on a Python Product

> **How to use this file:** Open your Python repository in your coding agent and give it this Markdown file (or paste it into chat). The agent will run the full `ciso-security-audit` v2.1.0 pipeline against your Python product and produce an evidence-verified CISO report and risk register.

---

## Instructions for the AI Agent

Perform a CISO-level security audit on the target Python product using the **`ciso-security-audit`** skill (`SKILL.md`). Follow every operating principle, verification gate, and output hygiene rule strictly.

### Step 0 — Locate Skill, Confirm Scope & Set External Output Directory
1. Locate `<SKILL_DIR>` (where `ciso-security-audit/SKILL.md` is installed, e.g. `~/.gemini/antigravity/skills/ciso-security-audit`, `~/.claude/skills/ciso-security-audit`, or local `./ciso-security-audit`).
2. Read `<SKILL_DIR>/SKILL.md` first.
3. Confirm with the user (or infer safely from the workspace) that **Static** code/config review of `<TARGET_DIR>` is in scope. **Do NOT run active/destructive tests against any live or production URL.**
4. Set `<OUT_DIR>` **outside** `<TARGET_DIR>` so raw outputs never pollute the target repo:
   ```bash
   TARGET_DIR="$(pwd)"
   OUT_DIR="/tmp/ciso-audit-$(basename "$TARGET_DIR")"
   mkdir -p "$OUT_DIR"
   ```
   *(Windows PowerShell: `$TargetDir = (Get-Location).Path; $OutDir = "$env:TEMP\ciso-audit-$(Split-Path $TargetDir -Leaf)"`)*

### Step 1 — Stack Fingerprinting & Automated Scanners
Run stack detection and available static scanners:
```bash
python3 "<SKILL_DIR>/scripts/detect_stack.py" "$TARGET_DIR" --out-dir "$OUT_DIR"
bash "<SKILL_DIR>/scripts/run_scanners.sh" "$TARGET_DIR" --out-dir "$OUT_DIR"
```
- Review `$OUT_DIR/stack.json` to see detected frameworks, manifests (`requirements*.txt`, `pyproject.toml`, `poetry.lock`), Docker/IaC, `.github/workflows`, and whether `ai_llm_detected` is `true` (inspecting all 5 AI layers: `manifest`, `import`, `endpoint`, `mcp_tools`, `env_config`).
- Check `$OUT_DIR/raw/coverage_gaps.json` and `$OUT_DIR/raw/scanner_status.json` for skipped or failed tools (`bandit`, `pip-audit`, `semgrep`, `gitleaks`, `trivy`, `osv-scanner`).

### Step 2 — Python Product Deep-Dive (Manual Phases 1–9)
Load reference files from `<SKILL_DIR>/references/` **on demand** (`04-ai-llm-security.md` only if AI/LLM/MCP/RAG is present; `07-cloud-container-iac.md` only if Docker/k8s/Terraform/CloudFormation is present).

Focus your manual Python code review on:
1. **Web / API AppSec (Django, Flask, FastAPI, Tornado, aiohttp):**
   - **Broken Access Control / IDOR (`A01:2025`):** Missing `@login_required` / `Depends(get_current_user)`, object queries (`Model.objects.get(id=...)`, `session.get(...)`) without `user_id`/`tenant_id` ownership checks, mass assignment into ORM models or Pydantic/DRF serializers.
   - **Injection & XSS (`A05:2025`):** f-strings/format strings in `cursor.execute(...)`, Django `.raw()`/`.extra()`, `subprocess.run(..., shell=True)` / `os.system()`, `render_template_string(...)` (SSTI), Jinja2 `| safe` or `markupsafe.Markup(user_input)`.
   - **Deserialization & XXE (`A08:2025`):** `pickle.loads`, `yaml.load` without `SafeLoader`, `marshal.loads`, `xml.etree`/`lxml` instead of `defusedxml`.
   - **Auth, Crypto & Misconfig (`A02`, `A04`, `A07:2025`):** `DEBUG = True`, hardcoded `SECRET_KEY` or `JWT` secrets, `md5`/`sha1` password hashing, cookies missing `HttpOnly`/`Secure`/`SameSite`, `CORS(allow_origins=["*"], allow_credentials=True)`.
   - **SSRF & Path Traversal:** `requests.get(user_url)` / `httpx` without allowlists & metadata IP blocking (`169.254.169.254`); `open(os.path.join(...))` without `os.path.realpath` prefix checks.
2. **AI / LLM / RAG / MCP Python Features (if detected):**
   - Prompt injection (`LLM01:2025`), LLM output flowing into `execute()`/`eval()`/`subprocess` (`LLM05:2025`), unrestricted LangChain/CrewAI/MCP tool calls (`LLM06:2025`), secrets in system prompts (`LLM07:2025`), pgvector/Chroma/Pinecone queries missing `tenant_id` ACL filters (`LLM08:2025`), `torch.load()` without `weights_only=True` (`LLM03:2025`), missing `max_tokens`/rate limits (`LLM10:2025`).
3. **Supply Chain, Secrets, Blue Team & GRC:**
   - Unpinned `requirements*.txt` or missing lockfile, hardcoded API/cloud keys (always redact as `AKIA****`), structured logging/audit trails (no PII/tokens in `logging`), rate limiting (`slowapi`/`Flask-Limiter`), CI/CD workflows, and security policies.

### Step 3 — Persist `manual_findings.json`
Write all manual findings, `assessment_modes`, `assessed_domains`, `not_applicable_domains`, `key_strengths`, and evidence-backed `attack_paths` (with explicit `edges[]`) to `$OUT_DIR/manual_findings.json` following the schema in `<SKILL_DIR>/SKILL.md`.
- Every finding **must** include an explicit `cvss_v4_vector`, `exploitability` (`reachability`, `exposure`, `preconditions`), `likelihood` (1–5), `business_impact` (1–5), exact `file:line`, and a redacted code snippet.

### Step 4 — Normalize, Independently Verify & Build Report
Run the 3-stage pipeline:
```bash
python3 "<SKILL_DIR>/scripts/normalize_findings.py" --out-dir "$OUT_DIR" --manual "$OUT_DIR/manual_findings.json"
python3 "<SKILL_DIR>/scripts/verify_findings.py" --out-dir "$OUT_DIR" --target "$TARGET_DIR"
python3 "<SKILL_DIR>/scripts/build_report.py" --out-dir "$OUT_DIR"
```

### Step 5 — Review Output & Present Summary to User
1. Inspect `$OUT_DIR/CISO_Security_Audit_Report.md` and `$OUT_DIR/risk_register.csv`.
2. Verify:
   - Zero unredacted secrets appear anywhere in `$OUT_DIR`.
   - Any finding downgraded by `verify_findings.py` is reviewed and either fixed with accurate evidence or kept as `Needs validation`.
   - Assessment modes and coverage gaps accurately reflect what was and was not tested (e.g. `Dynamic: Not Performed`).
3. Present the executive summary, top prioritized risks, coverage gaps, and exact file paths to the generated report and CSV risk register.

---

## Optional: Test the Skill Pipeline Itself on Built-In Python Samples
If you want to verify the skill against its built-in Python test suite and vulnerable sample app (`evals/samples/vuln-webapp`):
```bash
python3 "<SKILL_DIR>/evals/run_evals.py"
```
