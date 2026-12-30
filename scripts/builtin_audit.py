#!/usr/bin/env python3
"""Zero-dependency cross-platform static security analyzer & Windows-safe scanner runner."""

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
SKILL_DIR = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))
from detect_stack import detect_stack  # noqa: E402
from redact import redact_directory, redact_text  # noqa: E402

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__",
    "dist", "build", ".next", ".nuxt", "audit-output", "ciso-audit-report",
}

SECRET_RULES = [
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "Hardcoded AWS Access Key", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N", 5, 5),
    (re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{16,}\b"), "Hardcoded GitHub Token", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N", 5, 5),
    (re.compile(r"\b(?:sk-proj-|sk-ant-|sk_live_|rk_live_|sk-)[A-Za-z0-9\-_]{16,}\b"), "Hardcoded API Secret Key", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N", 5, 4),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"), "Hardcoded Google API Key", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:L/SI:N/SA:N", 4, 3),
    (re.compile(r"\bxox[bpoa]-[0-9A-Za-z\-]{10,}\b"), "Hardcoded Slack Token", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", 4, 4),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "Hardcoded Private Key", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N", 5, 5),
    (re.compile(r"(?i)\b(?:SECRET_KEY|JWT_SECRET|API_SECRET|DB_PASSWORD|AWS_SECRET_ACCESS_KEY)\s*=\s*['\"](?!changeme|example|placeholder|test|dummy|<)[^'\"]{8,}['\"]"), "Hardcoded Application Secret / Password", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", 4, 4),
]


def _finding(
    title: str,
    domain: str,
    vector: str,
    likelihood: int,
    impact: int,
    file_rel: str,
    line: int,
    snippet: str,
    cwe: str,
    owasp: str,
    mitre: str,
    nist: str,
    iso: str,
    remediation: str,
    biz_impact: str,
    preconditions: str,
    reachability: str = "partial",
    exposure: str = "unknown",
    status: str = "Confirmed",
    rule_id: str = "",
) -> dict:
    return {
        "title": title,
        "domain": domain,
        "cvss_v4_vector": vector,
        "exploitability": {
            "reachability": reachability,
            "exposure": exposure,
            "preconditions": preconditions,
            "compensating_controls": [],
        },
        "likelihood": likelihood,
        "business_impact": impact,
        "evidence": [{"file": file_rel.replace("\\", "/"), "line": line, "snippet_redacted": redact_text(snippet.strip())[:200]}],
        "attack_scenario": preconditions,
        "business_impact_statement": biz_impact,
        "remediation": remediation,
        "remediation_status": "Open",
        "effort": "S",
        "owner_suggestion": "Engineering / Security",
        "mappings": {
            "owasp": owasp, "cwe": cwe, "mitre_attack": mitre, "nist_csf": nist, "iso27001": iso,
        },
        "status": status,
        "source": "builtin-static",
        "rule_id": rule_id or title.lower().replace(" ", "-")[:40],
    }


def _is_dynamic_expr(node: ast.AST) -> bool:
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _scan_python_ast(fpath: Path, rel: str, text: str) -> list[dict]:
    out = []
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return out
    lines = text.splitlines()

    def snip(ln: int) -> str:
        return lines[ln - 1] if 1 <= ln <= len(lines) else ""

    has_flask_routes = False
    has_rate_limit = any(k in text for k in ("Limiter(", "slowapi", "ratelimit", "enforce_rate_limit", "THROTTLE"))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            ln = getattr(node, "lineno", 1)

            # Method calls: execute(), raw(), format(), run(), system(), loads(), load(), get()/post()
            if isinstance(fn, ast.Attribute):
                attr = fn.attr
                owner = fn.value.id if isinstance(fn.value, ast.Name) else ""

                if attr in {"execute", "executemany", "raw"} and node.args and _is_dynamic_expr(node.args[0]):
                    out.append(_finding(
                        "Potential SQL Injection via Dynamic Query Construction", "AppSec",
                        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N", 4, 5,
                        rel, ln, snip(ln), "CWE-89", "A05:2025", "T1190", "PR.DS", "A.8.28",
                        "Use parameterized queries / bound placeholders instead of string interpolation.",
                        "Attackers may read, modify, or delete database records or bypass authentication.",
                        "Dynamic string passed to SQL execution sink; verify user-input reachability.",
                        reachability="confirmed", exposure="unknown", status="Confirmed", rule_id="py-sqli",
                    ))

                if owner == "os" and attr in {"system", "popen"}:
                    out.append(_finding(
                        f"OS Command Execution via os.{attr}()", "AppSec",
                        "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 4, 5,
                        rel, ln, snip(ln), "CWE-78", "A05:2025", "T1059", "PR.DS", "A.8.28",
                        "Replace os.system/popen with subprocess.run([...], shell=False) using validated arguments.",
                        "Arbitrary shell command execution leading to server compromise.",
                        "Call to os.system/popen; confirm whether untrusted input reaches arguments.",
                        reachability="partial", status="Confirmed", rule_id="py-cmdi-os",
                    ))

                if owner == "subprocess" and attr in {"run", "Popen", "call", "check_output", "check_call"}:
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            out.append(_finding(
                                f"Subprocess Executed with shell=True (subprocess.{attr})", "AppSec",
                                "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 4, 5,
                                rel, ln, snip(ln), "CWE-78", "A05:2025", "T1059", "PR.DS", "A.8.28",
                                "Pass an argument list and set shell=False.",
                                "Command injection risk if any part of the command is user-influenced.",
                                "subprocess invoked with shell=True.",
                                reachability="partial", status="Confirmed", rule_id="py-subprocess-shell",
                            ))

                if owner == "pickle" and attr in {"loads", "load"}:
                    out.append(_finding(
                        "Insecure Deserialization via pickle", "AppSec",
                        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 3, 5,
                        rel, ln, snip(ln), "CWE-502", "A08:2025", "T1059", "PR.DS", "A.8.28",
                        "Use JSON or another safe data-only serialization format instead of pickle.",
                        "Remote code execution if untrusted bytes reach pickle.loads.",
                        "pickle deserialization call present; verify data source trust.",
                        reachability="partial", status="Confirmed", rule_id="py-pickle",
                    ))

                if owner == "yaml" and attr == "load":
                    has_safe = any(
                        kw.arg == "Loader" and isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr
                        for kw in node.keywords
                    )
                    if not has_safe:
                        out.append(_finding(
                            "Unsafe yaml.load() Without SafeLoader", "AppSec",
                            "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 3, 4,
                            rel, ln, snip(ln), "CWE-502", "A08:2025", "T1059", "PR.DS", "A.8.28",
                            "Use yaml.safe_load() or Loader=yaml.SafeLoader.",
                            "Arbitrary object instantiation and potential RCE on untrusted YAML.",
                            "yaml.load() invoked without SafeLoader.",
                            reachability="partial", status="Confirmed", rule_id="py-yaml-load",
                        ))

                if owner == "torch" and attr == "load":
                    has_wo = any(kw.arg == "weights_only" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
                    if not has_wo:
                        out.append(_finding(
                            "Unsafe torch.load() Without weights_only=True", "AI",
                            "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 3, 5,
                            rel, ln, snip(ln), "CWE-502", "LLM03:2025", "AML.T0010", "ID.SC", "A.8.28",
                            "Use safetensors or pass weights_only=True to torch.load().",
                            "Malicious model checkpoints can execute arbitrary code upon load.",
                            "torch.load called without weights_only=True.",
                            reachability="partial", status="Confirmed", rule_id="ai-torch-load",
                        ))

                if owner in {"requests", "httpx"} and attr in {"get", "post", "put", "delete", "request"}:
                    for kw in node.keywords:
                        if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                            out.append(_finding(
                                "TLS Certificate Verification Disabled (verify=False)", "AppSec",
                                "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", 3, 4,
                                rel, ln, snip(ln), "CWE-295", "A04:2025", "T1557", "PR.DS", "A.8.24",
                                "Remove verify=False and trust a proper CA bundle.",
                                "Exposes outbound API traffic and credentials to MitM interception.",
                                "HTTP client explicitly disables TLS certificate validation.",
                                reachability="confirmed", status="Confirmed", rule_id="py-tls-verify-false",
                            ))

                if owner == "hashlib" and attr in {"md5", "sha1"}:
                    out.append(_finding(
                        f"Weak Cryptographic Hash (hashlib.{attr})", "AppSec",
                        "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", 2, 3,
                        rel, ln, snip(ln), "CWE-328", "A04:2025", "T1552", "PR.DS", "A.8.24",
                        "Use SHA-256/SHA-3 for integrity or Argon2id/bcrypt for passwords.",
                        "Collision or offline cracking weakness if used for passwords/signatures.",
                        f"hashlib.{attr} used; verify it is not used for security-sensitive hashing.",
                        reachability="unverified", status="Needs validation", rule_id=f"py-weak-hash-{attr}",
                    ))

                if attr == "route" and owner in {"app", "bp", "blueprint"}:
                    has_flask_routes = True

                if attr == "run" and owner == "app":
                    for kw in node.keywords:
                        if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            out.append(_finding(
                                "Flask Debug Mode Enabled (debug=True)", "AppSec",
                                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N", 4, 5,
                                rel, ln, snip(ln), "CWE-489", "A02:2025", "T1190", "PR.PS", "A.8.9",
                                "Disable debug=True in production and drive from environment config.",
                                "Exposes interactive Werkzeug debugger and stack traces (potential RCE).",
                                "app.run(..., debug=True) found in source.",
                                reachability="confirmed", status="Confirmed", rule_id="py-flask-debug",
                            ))

            # Direct calls: eval(), exec(), render_template_string(), Markup()
            elif isinstance(fn, ast.Name):
                if fn.id in {"eval", "exec"}:
                    out.append(_finding(
                        f"Dangerous Dynamic Code Execution ({fn.id}())", "AppSec",
                        "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 3, 5,
                        rel, ln, snip(ln), "CWE-94", "A05:2025", "T1059", "PR.DS", "A.8.28",
                        f"Remove {fn.id}() and use safe parsing/dispatching (e.g., ast.literal_eval or allowlists).",
                        "Arbitrary Python code execution if untrusted input reaches this call.",
                        f"Direct call to {fn.id}().",
                        reachability="partial", status="Confirmed", rule_id=f"py-{fn.id}",
                    ))
                elif fn.id == "render_template_string":
                    out.append(_finding(
                        "Potential Server-Side Template Injection (render_template_string)", "AppSec",
                        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 4, 5,
                        rel, ln, snip(ln), "CWE-1336", "A05:2025", "T1190", "PR.DS", "A.8.28",
                        "Use render_template() with static template files instead of render_template_string().",
                        "SSTI allows full remote code execution on the application server.",
                        "render_template_string() invoked.",
                        reachability="partial", status="Confirmed", rule_id="py-ssti",
                    ))
                elif fn.id == "Markup" and node.args and not isinstance(node.args[0], ast.Constant):
                    out.append(_finding(
                        "Unescaped HTML via Markup() with Dynamic Content", "AppSec",
                        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N", 4, 4,
                        rel, ln, snip(ln), "CWE-79", "A05:2025", "T1059.007", "PR.DS", "A.8.28",
                        "Use markupsafe.escape() instead of Markup() for untrusted strings.",
                        "Cross-site scripting (XSS) enabling session hijacking.",
                        "Dynamic expression wrapped in Markup().",
                        reachability="partial", status="Confirmed", rule_id="py-xss-markup",
                    ))

        # Return f-string containing HTML tags in Flask/web view
        if isinstance(node, ast.Return) and isinstance(node.value, ast.JoinedStr):
            ln = getattr(node, "lineno", 1)
            raw_line = snip(ln)
            if any(tag in raw_line.lower() for tag in ("<html", "<div", "<p>", "<span", "<script", "<body")):
                if "escape(" not in raw_line:
                    out.append(_finding(
                        "Unescaped HTML Response (Cross-Site Scripting)", "AppSec",
                        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N", 4, 4,
                        rel, ln, raw_line, "CWE-79", "A05:2025", "T1059.007", "PR.DS", "A.8.28",
                        "Escape all dynamic values with markupsafe.escape() or Jinja2 auto-escaping templates.",
                        "XSS allows attackers to execute arbitrary JavaScript in user browsers.",
                        "Route returns formatted HTML string without escaping.",
                        reachability="confirmed", exposure="internet", status="Confirmed", rule_id="py-xss-fstring",
                    ))

        # AI prompt f-string with context/user variables
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and any(k in tgt.id.lower() for k in ("system_prompt", "sys_prompt", "prompt")):
                    if _is_dynamic_expr(node.value):
                        ln = getattr(node, "lineno", 1)
                        out.append(_finding(
                            "Potential Prompt Injection via Unisolated Prompt Interpolation", "AI",
                            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:L/SI:N/SA:N", 4, 4,
                            rel, ln, snip(ln), "CWE-77", "LLM01:2025", "AML.T0051", "PR.DS", "A.8.28",
                            "Separate system instructions from untrusted user/RAG data and enforce tool-call guards.",
                            "Untrusted input or RAG documents can hijack model instructions or trigger unsafe tools.",
                            f"Dynamic expression assigned to '{tgt.id}'.",
                            reachability="partial", status="Confirmed", rule_id="ai-prompt-interp",
                        ))

    if has_flask_routes and not has_rate_limit:
        out.append(_finding(
            "No Application-Layer Rate Limiting Detected on Web Routes", "Threats",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N", 3, 3,
            rel, 1, snip(1), "CWE-770", "A06:2025", "T1499", "PR.IR", "A.8.6",
            "Configure Flask-Limiter / edge WAF rate limiting (especially on auth & expensive routes).",
            "Exposes authentication and API routes to brute-force, credential stuffing, and DoS.",
            "Web route definitions found without rate-limiting middleware (verify if enforced at API gateway/WAF).",
            reachability="unverified", status="Needs validation", rule_id="web-missing-ratelimit",
        ))

    return out


def _scan_js_ts(rel: str, text: str) -> list[dict]:
    out = []
    lines = text.splitlines()
    patterns = [
        (re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\("), "Potential DOM/React XSS Sink", "AppSec", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N", 4, 4, "CWE-79", "A05:2025", "T1059.007", "Sanitize HTML with DOMPurify before rendering."),
        (re.compile(r"\beval\s*\(|new\s+Function\s*\("), "Dangerous Dynamic Code Execution (eval / new Function)", "AppSec", "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 3, 5, "CWE-94", "A05:2025", "T1059", "Remove eval/new Function and use safe JSON/schema logic."),
        (re.compile(r"child_process.*\b(?:exec|execSync)\s*\(|\bexec\s*\([^)]*\$\{"), "Potential Command Injection via child_process.exec", "AppSec", "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 4, 5, "CWE-78", "A05:2025", "T1059", "Use execFile/spawn with an argument array and shell: false."),
        (re.compile(r"\.(?:query|execute)\s*\(\s*`[^`]*\$\{"), "Potential SQL Injection via Template Literal", "AppSec", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N", 4, 5, "CWE-89", "A05:2025", "T1190", "Use parameterized query placeholders ($1 / ?)."),
        (re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0['\"]"), "TLS Certificate Verification Disabled", "AppSec", "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", 3, 4, "CWE-295", "A04:2025", "T1557", "Remove rejectUnauthorized: false and configure proper CA certificates."),
    ]
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        for pat, title, dom, vec, lik, imp, cwe, owasp, mitre, rem in patterns:
            if pat.search(line):
                out.append(_finding(
                    title, dom, vec, lik, imp, rel, idx, line, cwe, owasp, mitre, "PR.DS", "A.8.28",
                    rem, "Code, data, or session compromise depending on input reachability.",
                    f"Matched pattern in {rel}:{idx}.", reachability="partial", status="Confirmed",
                ))
    if ("mcpServers" in text or "McpServer" in text) and ("exec(" in text or "execSync(" in text):
        for idx, line in enumerate(lines, 1):
            if "exec(" in line or "execSync(" in line:
                out.append(_finding(
                    "Excessive Agency: MCP Tool Exposes Shell Execution", "AI",
                    "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N", 4, 5,
                    rel, idx, line, "CWE-284", "LLM06:2025", "AML.T0051", "PR.AA", "A.8.2",
                    "Remove shell execution tools from MCP servers or enforce strict command allowlists + human-in-the-loop approval.",
                    "Prompt injection against the agent can trigger arbitrary host command execution.",
                    "MCP server defines a shell-execution tool.", reachability="confirmed", status="Confirmed", rule_id="mcp-excessive-agency",
                ))
    return out


def _scan_infra_and_cicd(fpath: Path, rel: str, text: str) -> list[dict]:
    out = []
    fname = fpath.name
    lines = text.splitlines()
    if fname.startswith("Dockerfile") or fpath.suffix.lower() == ".dockerfile":
        if not re.search(r"^\s*USER\s+(?!root\b|0\b)\S+", text, re.MULTILINE | re.IGNORECASE):
            out.append(_finding(
                "Container Runs as Root User (Missing Non-Root USER)", "Cloud",
                "CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:H/VI:H/VA:L/SC:L/SI:L/SA:N", 3, 4,
                rel, 1, lines[0] if lines else "FROM ...", "CWE-250", "A02:2025", "T1068", "PR.AA", "A.8.9",
                "Add a non-root USER instruction in the Dockerfile.",
                "Container breakout or RCE yields root privileges inside the container.",
                "Dockerfile omits a non-root USER directive.", reachability="confirmed", status="Confirmed", rule_id="docker-root",
            ))
        for idx, ln in enumerate(lines, 1):
            if re.match(r"^\s*FROM\s+\S+:latest\b", ln, re.IGNORECASE):
                out.append(_finding(
                    "Unpinned Container Base Image (:latest)", "Cloud",
                    "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N", 3, 3,
                    rel, idx, ln, "CWE-1395", "A03:2025", "T1195", "ID.SC", "A.8.8",
                    "Pin container base image to an immutable version tag and SHA-256 digest.",
                    "Unpredictable builds and supply-chain drift.",
                    "FROM directive uses mutable :latest tag.", reachability="confirmed", status="Confirmed", rule_id="docker-latest",
                ))
    elif fpath.suffix.lower() == ".tf":
        for idx, ln in enumerate(lines, 1):
            if re.search(r'acl\s*=\s*"public-read', ln):
                out.append(_finding(
                    "Terraform Public S3 Bucket ACL", "Cloud",
                    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 5, 5,
                    rel, idx, ln, "CWE-284", "A01:2025", "T1530", "PR.AA", "A.8.3",
                    "Set bucket ACL to private and enable aws_s3_bucket_public_access_block.",
                    "Public exposure of cloud object storage data.",
                    "S3 bucket configured with public-read ACL.", reachability="confirmed", exposure="internet", status="Confirmed", rule_id="tf-public-s3",
                ))
            if "0.0.0.0/0" in ln:
                out.append(_finding(
                    "Terraform Security Group Open to 0.0.0.0/0", "Cloud",
                    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N", 4, 4,
                    rel, idx, ln, "CWE-284", "A02:2025", "T1190", "PR.IR", "A.8.20",
                    "Restrict CIDR blocks to trusted corporate/VPN IP ranges or private subnets.",
                    "Exposes network ports directly to the public internet.",
                    "Ingress rule permits 0.0.0.0/0.", reachability="confirmed", exposure="internet", status="Confirmed", rule_id="tf-open-sg",
                ))
    elif fpath.suffix.lower() in {".yml", ".yaml"} and "apiversion:" in text.lower() and "kind:" in text.lower():
        for idx, ln in enumerate(lines, 1):
            if re.search(r"\bprivileged\s*:\s*true\b|\ballowPrivilegeEscalation\s*:\s*true\b|\brunAsUser\s*:\s*0\b", ln):
                out.append(_finding(
                    "Kubernetes Pod Security Misconfiguration (Privileged / Root)", "Cloud",
                    "CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N", 4, 5,
                    rel, idx, ln, "CWE-250", "A02:2025", "T1611", "PR.AA", "A.8.9",
                    "Set runAsNonRoot: true, privileged: false, allowPrivilegeEscalation: false.",
                    "Pod compromise can escalate to node/cluster takeover.",
                    "Insecure container securityContext in Kubernetes manifest.", reachability="confirmed", status="Confirmed", rule_id="k8s-privileged",
                ))
    elif ".github" in Path(rel).parts and "workflows" in Path(rel).parts:
        for idx, ln in enumerate(lines, 1):
            if "pull_request_target" in ln:
                out.append(_finding(
                    "GitHub Actions Uses pull_request_target Trigger", "SupplyChain",
                    "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N", 3, 5,
                    rel, idx, ln, "CWE-284", "A03:2025", "T1195", "PR.PS", "A.8.25",
                    "Prefer pull_request or avoid checking out untrusted PR head code inside pull_request_target.",
                    "Fork PRs can potentially exfiltrate CI secrets or tamper with releases.",
                    "Workflow triggers on pull_request_target.", reachability="partial", status="Confirmed", rule_id="gha-prt",
                ))
    return out


def _run_native_external_scanners(target: Path, out_dir: Path, stack: dict) -> tuple[list[dict], list[dict]]:
    """Run installed external scanners cross-platform directly via Python subprocess (no bash required)."""
    raw_dir = out_dir / "raw"
    log_dir = out_dir / "logs"
    raw_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    statuses = []
    gaps = []

    def try_tool(tool: str, install_cmd: str, out_name: str, cmd: list[str], cwd: Path, ok_codes: set[int]):
        exe = shutil.which(tool) or (shutil.which(f"{tool}.cmd") if os.name == "nt" else None)
        if not exe:
            statuses.append({"tool": tool, "status": "skipped", "lifecycle_stage": "skipped", "coverage_verified": False, "exit_code": -1, "version": "not installed", "command": " ".join(cmd), "output_file": "", "error": "not installed"})
            gaps.append({"tool": tool, "reason": "not_installed", "install": install_cmd})
            return
        try:
            ver_res = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10)
            ver = (ver_res.stdout or ver_res.stderr).splitlines()[0].strip() if (ver_res.stdout or ver_res.stderr) else "unknown"
        except Exception:
            ver = "unknown"
        try:
            res = subprocess.run([exe, *cmd[1:]], cwd=str(cwd), capture_output=True, text=True, timeout=180)
            out_path = raw_dir / out_name
            err_path = log_dir / f"{out_name}.err"
            out_path.write_text(res.stdout or "", encoding="utf-8")
            err_path.write_text(res.stderr or "", encoding="utf-8")
            if res.returncode in ok_codes and out_path.stat().st_size > 0:
                statuses.append({"tool": tool, "status": "ok", "lifecycle_stage": "executed", "coverage_verified": True, "exit_code": res.returncode, "version": ver, "command": " ".join(cmd), "output_file": out_name, "error": ""})
            else:
                err_txt = (res.stderr or "")[:250]
                statuses.append({"tool": tool, "status": "failed", "lifecycle_stage": "failed", "coverage_verified": False, "exit_code": res.returncode, "version": ver, "command": " ".join(cmd), "output_file": out_name, "error": err_txt})
                gaps.append({"tool": tool, "reason": f"exit_{res.returncode}", "install": install_cmd})
        except Exception as exc:
            statuses.append({"tool": tool, "status": "failed", "lifecycle_stage": "failed", "coverage_verified": False, "exit_code": -1, "version": ver, "command": " ".join(cmd), "output_file": "", "error": str(exc)})
            gaps.append({"tool": tool, "reason": str(exc), "install": install_cmd})

    try_tool("semgrep", "pip install semgrep", "semgrep.json", ["semgrep", "--config", "p/owasp-top-ten", "--config", "p/secrets", "--json", str(target)], target, {0, 1})
    if "Python" in stack.get("languages", []):
        try_tool("bandit", "pip install bandit", "bandit.json", ["bandit", "-r", str(target), "-f", "json"], target, {0, 1})
        for idx, pf in enumerate(stack.get("package_files", [])):
            if Path(pf).name.startswith("requirements"):
                try_tool("pip-audit", "pip install pip-audit", f"pip_audit_{idx}.json", ["pip-audit", "-r", str(target / pf), "-f", "json"], target, {0, 1})
    for idx, pf in enumerate(stack.get("package_files", [])):
        if Path(pf).name == "package-lock.json":
            try_tool("npm", "Install Node.js/npm", f"npm_audit_{idx}.json", ["npm", "audit", "--json"], (target / pf).parent, {0, 1})

    gitleaks_args = ["gitleaks", "detect", "--redact", "--source", str(target), "--report-format", "json", "--report-path", str(raw_dir / "gitleaks.json")]
    if not (target / ".git").exists():
        gitleaks_args.append("--no-git")
    try_tool("gitleaks", "brew install gitleaks", "gitleaks.json", gitleaks_args, target, {0, 1})
    try_tool("trivy", "brew install trivy", "trivy_fs.json", ["trivy", "fs", "--scanners", "vuln,secret,misconfig", "--format", "json", str(target)], target, {0, 1})

    redact_directory(raw_dir)
    (raw_dir / "scanner_status.json").write_text(json.dumps({"scanners": statuses}, indent=2), encoding="utf-8")
    (raw_dir / "coverage_gaps.json").write_text(json.dumps({"missing_or_failed_tools": gaps}, indent=2), encoding="utf-8")
    return statuses, gaps


def run_builtin_audit(target_dir: str, out_dir: Path, run_external: bool = True) -> dict:
    target = Path(target_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / ".gitignore").write_text("*\n", encoding="utf-8")

    stack = detect_stack(str(target))
    (out_dir / "stack.json").write_text(json.dumps(stack, indent=2), encoding="utf-8")

    if run_external:
        _run_native_external_scanners(target, out_dir, stack)

    findings: list[dict] = []
    scanned_files = 0
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(target)).replace("\\", "/")
            try:
                if fpath.stat().st_size > 512_000:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            scanned_files += 1
            ext = fpath.suffix.lower()

            # 1. Secrets across code/config files
            if ext in {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rb", ".java", ".env", ".json", ".yml", ".yaml", ".tf", ".toml", ".ini", ".cfg"} or fname.startswith(".env"):
                is_local_env = fname.startswith(".env") or rel.startswith("Keys/")
                for idx, line in enumerate(text.splitlines(), 1):
                    if "VITE_FIREBASE_API_KEY" in line or "NEXT_PUBLIC_" in line:
                        continue
                    for pat, title, vec, lik, imp in SECRET_RULES:
                        if pat.search(line):
                            adj_lik = 2 if is_local_env else lik
                            findings.append(_finding(
                                f"{title} (Local File)" if is_local_env else title,
                                "SupplyChain", vec, adj_lik, imp, rel, idx, line,
                                "CWE-798", "A07:2025", "T1552.001", "PR.DS", "A.8.12",
                                "Revoke/rotate exposed secret immediately and move to environment variables or a secrets manager.",
                                "Exposed credentials enable unauthorized access to cloud, database, or third-party APIs.",
                                f"Hardcoded credential pattern detected at {rel}:{idx}.",
                                reachability="confirmed", exposure="internal", status="Confirmed",
                            ))

            # 2. Language / Infra checks
            if ext == ".py":
                findings.extend(_scan_python_ast(fpath, rel, text))
            elif ext in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}:
                findings.extend(_scan_js_ts(rel, text))
            findings.extend(_scan_infra_and_cicd(fpath, rel, text))

    # 3. Repository hygiene & GRC posture checks
    gitignore = target / ".gitignore"
    if not gitignore.exists() or ".env" not in gitignore.read_text(encoding="utf-8", errors="ignore"):
        if any((target / f).exists() for f in (".env", ".env.local", ".env.production")):
            findings.append(_finding(
                "Environment File (.env) Present Without .gitignore Protection", "SupplyChain",
                "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 3, 4,
                ".gitignore" if gitignore.exists() else ".env", 1, ".env", "CWE-200", "A02:2025", "T1552.001", "PR.DS", "A.8.12",
                "Add .env* to .gitignore and verify no secrets were committed to git history.",
                "Risk of accidentally committing production secrets to source control.",
                ".env file present and not ignored in .gitignore.", reachability="confirmed", status="Confirmed", rule_id="repo-env-gitignore",
            ))

    assessed = ["Threats", "AppSec", "RedTeam", "SupplyChain", "BlueTeam", "GRC"]
    not_app = []
    if stack.get("ai_llm_detected"):
        assessed.append("AI")
    else:
        not_app.append("AI")
    if stack.get("cloud_iac"):
        assessed.append("Cloud")
    else:
        not_app.append("Cloud")

    payload = {
        "product_name": target.name,
        "assessment_modes": {
            "Static": f"Performed (Builtin AST/Config Engine across {scanned_files} files)",
            "Dynamic": "Not Performed",
            "Infrastructure": "Static IaC Only" if stack.get("cloud_iac") else "Not Applicable",
            "AI Security": "Static AI/MCP Analysis" if stack.get("ai_llm_detected") else "Not Applicable",
            "Governance": "Static Repo Check Only",
        },
        "assessed_domains": assessed,
        "not_applicable_domains": not_app,
        "key_strengths": [],
        "attack_paths": [],
        "findings": findings,
    }
    builtin_file = out_dir / "builtin_findings.json"
    builtin_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def main():
    parser = argparse.ArgumentParser(description="Run zero-dependency built-in static security audit.")
    parser.add_argument("target", nargs="?", default=".", help="Target repository path")
    parser.add_argument("--out-dir", required=True, help="Output directory")
    parser.add_argument("--no-external", action="store_true", help="Skip external scanner checks")
    args = parser.parse_args()
    res = run_builtin_audit(args.target, Path(args.out_dir), run_external=not args.no_external)
    print(f"[+] Built-in static audit complete: {len(res['findings'])} finding(s) written to {Path(args.out_dir) / 'builtin_findings.json'}")


if __name__ == "__main__":
    main()
