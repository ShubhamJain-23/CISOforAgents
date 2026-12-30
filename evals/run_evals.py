#!/usr/bin/env python3
"""Automated end-to-end eval & verification test suite for ciso-security-audit v2.0.0."""

import json
import sys
import tempfile
from pathlib import Path

EVALS_DIR = Path(__file__).resolve().parent
SKILL_DIR = EVALS_DIR.parent
SCRIPTS_DIR = SKILL_DIR / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from detect_stack import detect_stack  # noqa: E402
from redact import redact_directory  # noqa: E402
from risk_engine import calculate_cvss4  # noqa: E402
from normalize_findings import normalize  # noqa: E402
from verify_findings import verify  # noqa: E402
from build_report import build  # noqa: E402
from bump_version import check_consistency  # noqa: E402
from builtin_audit import run_builtin_audit  # noqa: E402
from llm_auditor import collect_code_context, extract_json_payload, build_audit_prompt  # noqa: E402


def assert_true(cond: bool, msg: str):
    if not cond:
        raise AssertionError(msg)


def test_multilayer_stack_and_monorepo():
    s_mcp = detect_stack(str(EVALS_DIR / "samples" / "mcp-agent"))
    assert_true(s_mcp["ai_llm_detected"], "mcp-agent must detect AI without openai SDK import")
    assert_true("endpoint" in s_mcp["ai_layers"] and "mcp_tools" in s_mcp["ai_layers"], "Must detect endpoint and mcp_tools layers")

    s_mono = detect_stack(str(EVALS_DIR / "samples" / "monorepo"))
    assert_true(len(s_mono["package_files"]) == 2, f"Expected 2 nested manifests, got {s_mono['package_files']}")

    s_adv = detect_stack(str(EVALS_DIR / "samples" / "adversarial-safe"))
    assert_true(not s_adv["ai_llm_detected"], "adversarial-safe must not trigger AI")
    print("[PASS] Multi-layer AI detection & monorepo discovery")


def test_cvss_vector_engine():
    crit = calculate_cvss4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N")
    low = calculate_cvss4("CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N")
    assert_true(crit is not None and crit[0] >= 9.0 and crit[1] == "Critical", f"Expected Critical >=9.0, got {crit}")
    assert_true(low is not None and low[0] < 4.0 and low[1] == "Low", f"Expected Low <4.0, got {low}")
    assert_true(calculate_cvss4("INVALID") is None, "Invalid CVSS vector must return None")
    print("[PASS] CVSS v4.0 deterministic vector engine")


def test_non_destructive_dedup_and_redaction():
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        raw = out / "raw"
        raw.mkdir(parents=True)
        fake_key = "AKIA" + "4F8K9M2P7Q1R6T3V"

        # Two DISTINCT SQLi sinks 2 lines apart -> MUST NOT merge!
        # Plus Semgrep + Bandit on exact same line 11 -> MUST merge!
        (raw / "semgrep.json").write_text(json.dumps({
            "results": [
                {"check_id": "python.sqli.login", "path": "app.py", "start": {"line": 11}, "extra": {"severity": "ERROR", "lines": "conn.execute(f'SELECT * FROM users WHERE u={u}')", "metadata": {"cwe": ["CWE-89"]}}},
                {"check_id": "python.sqli.search", "path": "app.py", "start": {"line": 13}, "extra": {"severity": "ERROR", "lines": "conn.execute(f'SELECT * FROM orders WHERE q={q}')", "metadata": {"cwe": ["CWE-89"]}}},
                {"check_id": "python.secrets.aws", "path": "app.py", "start": {"line": 5}, "extra": {"severity": "ERROR", "lines": f"AWS_ACCESS_KEY_ID = '{fake_key}'", "metadata": {"cwe": ["CWE-798"]}}},
            ]
        }), encoding="utf-8")
        (raw / "bandit.json").write_text(json.dumps({
            "results": [
                {"test_id": "B608", "issue_text": "SQLi", "issue_severity": "HIGH", "filename": "app.py", "line_number": 11, "code": "conn.execute(f'SELECT * FROM users WHERE u={u}')", "issue_cwe": {"id": 89}},
            ]
        }), encoding="utf-8")

        redact_directory(raw)
        assert_true(fake_key not in (raw / "semgrep.json").read_text(encoding="utf-8"), "Raw file leaked secret")

        payload = normalize(out, None)
        assert_true(len(payload["findings"]) == 3, f"Expected 3 findings (2 distinct SQLi + 1 secret), got {len(payload['findings'])}")
        merged = [f for f in payload["findings"] if f["evidence"][0]["line"] == 11][0]
        assert_true("semgrep" in merged["source"] and "bandit" in merged["source"], "Same-line cross-tool SQLi should merge")
    print("[PASS] Non-destructive deduplication & secret redaction")


def test_independent_verification_contract():
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        (out / "raw").mkdir(parents=True)
        # Case A: Fabricated file/line claiming Confirmed -> must be downgraded!
        # Case B: Real file/line + snippet + preconditions -> stays Confirmed!
        manual = out / "manual_findings.json"
        manual.write_text(json.dumps({
            "product_name": "Verification Test",
            "assessed_domains": ["AppSec"],
            "attack_paths": [
                {"title": "Unverified Chain", "finding_ids": ["CISO-2026-001"], "steps": "Hypothetical jump"}
            ],
            "findings": [
                {
                    "title": "Fabricated Bug",
                    "domain": "AppSec",
                    "cvss_v4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
                    "likelihood": 5, "business_impact": 5,
                    "exploitability": {"reachability": "confirmed", "exposure": "internet", "preconditions": "None"},
                    "evidence": [{"file": "does_not_exist.py", "line": 999, "snippet_redacted": "fake()"}],
                    "mappings": {"owasp": "A05:2025", "cwe": "CWE-89"},
                    "status": "Confirmed", "source": "manual"
                },
                {
                    "title": "Real SQLi in /login",
                    "domain": "AppSec",
                    "cvss_v4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
                    "likelihood": 5, "business_impact": 5,
                    "exploitability": {"reachability": "confirmed", "exposure": "internet", "preconditions": "POST /login JSON body"},
                    "evidence": [{"file": "app.py", "line": 12, "snippet_redacted": "conn.execute(f\"SELECT id, username, role FROM users"}],
                    "mappings": {"owasp": "A05:2025", "cwe": "CWE-89"},
                    "status": "Confirmed", "source": "manual"
                }
            ]
        }), encoding="utf-8")

        normalize(out, manual)
        res = verify(out, EVALS_DIR / "samples" / "vuln-webapp")
        f0, f1 = res["findings"][0], res["findings"][1]
        assert_true(f0["status"] == "Needs validation", f"Fabricated finding should be downgraded, got {f0['status']}")
        assert_true(f1["status"] == "Confirmed", f"Real verified finding should remain Confirmed, got {f1['status']} ({f1['verification']})")
        assert_true("Hypothetical" in res["attack_paths"][0]["confidence"], "Unverified attack path must be marked Hypothetical")

        build(out)
        report = (out / "CISO_Security_Audit_Report.md").read_text(encoding="utf-8")
        assert_true("Multi-Dimensional Security Posture Scorecard" in report, "Missing multi-dimensional scorecard")
        assert_true("Hypothetical (Needs validation)" in report, "Missing Hypothetical attack path label")
    print("[PASS] 7-point independent verification contract & evidence-backed attack paths")



def test_invalid_metadata_cannot_be_confirmed():
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        target = out / "target"
        target.mkdir()

        (target / "app.py").write_text(
            'def login():\n    query = "SELECT * FROM users"\n',
            encoding="utf-8"
        )

        findings = [
            {
                "title": "Invalid CVSS",
                "domain": "AppSec",
                "cvss_v4_vector": "INVALID",
                "exploitability": {
                    "reachability": "confirmed",
                    "preconditions": "User input reaches query"
                },
                "evidence": [{
                    "file": "app.py",
                    "line": 2,
                    "snippet_redacted": 'query = "SELECT * FROM users"'
                }],
                "mappings": {"owasp": "A05:2025"},
                "status": "Confirmed",
                "source": "manual"
            },
            {
                "title": "Invalid OWASP Mapping",
                "domain": "AppSec",
                "cvss_v4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
                "exploitability": {
                    "reachability": "confirmed",
                    "preconditions": "User input reaches query"
                },
                "evidence": [{
                    "file": "app.py",
                    "line": 2,
                    "snippet_redacted": 'query = "SELECT * FROM users"'
                }],
                "mappings": {"owasp": "A99:2025"},
                "status": "Confirmed",
                "source": "manual"
            },
            {
                "title": "Valid Metadata",
                "domain": "AppSec",
                "cvss_v4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
                "exploitability": {
                    "reachability": "confirmed",
                    "preconditions": "User input reaches query"
                },
                "evidence": [{
                    "file": "app.py",
                    "line": 2,
                    "snippet_redacted": 'query = "SELECT * FROM users"'
                }],
                "mappings": {"owasp": "A05:2025"},
                "status": "Confirmed",
                "source": "manual"
            }
        ]

        # Write findings directly to bypass normalization.
        findings_path = out / "findings.json"
        findings_path.write_text(
            json.dumps({
                "product_name": "Metadata Verification Test",
                "assessed_domains": ["AppSec"],
                "findings": findings
            }),
            encoding="utf-8"
        )

        # Run the independent verifier.
        res = verify(out, target)

        assert_true(
            res["findings"][0]["status"] == "Needs validation",
            "Invalid CVSS must prevent Confirmed status"
        )
        assert_true(
            res["findings"][1]["status"] == "Needs validation",
            "Invalid OWASP mapping must prevent Confirmed status"
        )
        assert_true(
            res["findings"][2]["status"] == "Confirmed",
            "Valid evidence and metadata should remain Confirmed"
        )

    print("[PASS] Invalid metadata cannot receive Confirmed status")

def test_sample_output_pipeline():
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        (out / "raw").mkdir(parents=True)
        (out / "stack.json").write_text(json.dumps(detect_stack(str(EVALS_DIR / "samples" / "vuln-webapp"))), encoding="utf-8")
        manual = EVALS_DIR / "sample_output" / "manual_findings.json"
        normalize(out, manual)
        res = verify(out, EVALS_DIR / "samples" / "vuln-webapp")
        assert_true(res["verification_summary"]["confirmed"] == 5, f"Expected all 5 sample findings Confirmed, got {res['verification_summary']}")
        build(out)
        report = (out / "CISO_Security_Audit_Report.md").read_text(encoding="utf-8")
        assert_true("AKIA4F8K9M2P7Q1R6T3V" not in report, "Secret leaked in sample report")
    print("[PASS] Full v2.0 sample_output pipeline")


def test_builtin_audit_end_to_end():
    # 1. Vulnerable Python app: must detect SQLi, XSS, AWS key (redacted), and missing rate limit
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        run_builtin_audit(str(EVALS_DIR / "samples" / "vuln-webapp"), out, run_external=False)
        normalize(out, None)
        res = verify(out, EVALS_DIR / "samples" / "vuln-webapp")
        cwes = {f.get("mappings", {}).get("cwe") for f in res["findings"]}
        for expected in ("CWE-89", "CWE-79", "CWE-798", "CWE-770"):
            assert_true(expected in cwes, f"Builtin audit missed {expected} on vuln-webapp (got {cwes})")
        build(out)
        report = (out / "CISO_Security_Audit_Report.md").read_text(encoding="utf-8")
        assert_true("AKIA4F8K9M2P7Q1R6T3V" not in report, "Builtin report leaked AWS key")
        assert_true("AKIA****" in report, "Builtin report missing redacted AWS key")

    # 2. Adversarial safe module: must report 0 Critical/High despite scary comments
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        run_builtin_audit(str(EVALS_DIR / "samples" / "adversarial-safe"), out, run_external=False)
        payload = normalize(out, None)
        crit_high = [f for f in payload["findings"] if f.get("severity") in {"Critical", "High"}]
        assert_true(not crit_high, f"False positives on adversarial-safe: {crit_high}")

    # 3. MCP agent: must detect MCP excessive agency
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        run_builtin_audit(str(EVALS_DIR / "samples" / "mcp-agent"), out, run_external=False)
        payload = normalize(out, None)
        titles = " ".join(f.get("title", "") for f in payload["findings"])
        assert_true("MCP" in titles or "Command Injection" in titles, f"Expected MCP/exec finding, got: {titles}")

    print("[PASS] Built-in AST/multi-lang static audit & adversarial false-positive test")


def test_direct_llm_auditor_pipeline():
    vuln_dir = EVALS_DIR / "samples" / "vuln-webapp"
    ctx = collect_code_context(vuln_dir, redact_before_send=True)
    assert_true(len(ctx) >= 1, "collect_code_context must gather vuln-webapp files")
    joined = "\n".join(c["content"] for c in ctx)
    assert_true("AKIA4F8K9M2P7Q1R6T3V" not in joined, "Secret MUST be redacted before sending to LLM")
    assert_true("AKIA****" in joined, "Redacted prefix should remain for context")

    sys_p, usr_p = build_audit_prompt(vuln_dir, {"languages": ["Python"]}, [], ctx, "refs")
    assert_true("CVSS:4.0" in sys_p and "app.py" in usr_p, "Prompt must include schema and file context")

    # Simulate a fenced LLM JSON response containing 1 valid finding + 1 hallucinated finding
    mock_llm_text = """```json
    {
      "product_name": "vuln-webapp-llm",
      "assessed_domains": ["AppSec", "SupplyChain"],
      "findings": [
        {
          "title": "Unauthenticated IDOR on /orders/<order_id>",
          "domain": "AppSec",
          "cvss_v4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
          "exploitability": {"reachability": "confirmed", "exposure": "internet", "preconditions": "GET /orders/<id>"},
          "likelihood": 4, "business_impact": 4,
          "evidence": [{"file": "app.py", "line": 19, "snippet_redacted": "SELECT id, user_id, total FROM orders"}],
          "mappings": {"owasp": "A01:2025", "cwe": "CWE-639"},
          "status": "Confirmed", "source": "llm-direct"
        },
        {
          "title": "Hallucinated Issue",
          "domain": "AppSec",
          "cvss_v4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
          "exploitability": {"reachability": "confirmed", "exposure": "internet", "preconditions": "none"},
          "likelihood": 4, "business_impact": 4,
          "evidence": [{"file": "nonexistent.py", "line": 42, "snippet_redacted": "nope()"}],
          "mappings": {"owasp": "A01:2025", "cwe": "CWE-639"},
          "status": "Confirmed", "source": "llm-direct"
        }
      ]
    }
    ```"""
    parsed = extract_json_payload(mock_llm_text)
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        manual = out / "manual_findings.json"
        manual.write_text(json.dumps(parsed), encoding="utf-8")
        run_builtin_audit(str(vuln_dir), out, run_external=False)
        normalize(out, manual)
        verified = verify(out, vuln_dir)
        by_title = {f["title"]: f for f in verified["findings"]}
        assert_true(by_title["Unauthenticated IDOR on /orders/<order_id>"]["status"] == "Confirmed", "Valid LLM finding should stay Confirmed")
        assert_true(by_title["Hallucinated Issue"]["status"] == "Needs validation", "Hallucinated LLM finding must be downgraded")
    print("[PASS] Direct LLM auditor redaction, prompt builder, JSON extraction & anti-hallucination gate")


def test_version_consistency():
    errs = check_consistency()
    assert_true(not errs, f"Version drift detected: {errs}")
    print("[PASS] Version consistency across SKILL.md, VERSION, framework_versions.json, evals, CHANGELOG, and docs")


if __name__ == "__main__":
    test_version_consistency()
    test_multilayer_stack_and_monorepo()
    test_cvss_vector_engine()
    test_non_destructive_dedup_and_redaction()
    test_independent_verification_contract()
    test_invalid_metadata_cannot_be_confirmed()
    test_builtin_audit_end_to_end()
    test_direct_llm_auditor_pipeline()
    test_sample_output_pipeline()
    print("ALL V3.0 EVAL TESTS PASSED")
