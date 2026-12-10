#!/usr/bin/env python3
"""Automated end-to-end eval & pipeline test suite for ciso-security-audit."""

import json
import shutil
import sys
import tempfile
from pathlib import Path

EVALS_DIR = Path(__file__).resolve().parent
SKILL_DIR = EVALS_DIR.parent
SCRIPTS_DIR = SKILL_DIR / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from detect_stack import detect_stack  # noqa: E402
from redact import redact_text, redact_directory  # noqa: E402
from normalize_findings import normalize  # noqa: E402
from build_report import build  # noqa: E402


def assert_true(cond: bool, msg: str):
    if not cond:
        raise AssertionError(msg)


def test_stack_detection():
    s1 = detect_stack(str(EVALS_DIR / "samples" / "vuln-webapp"))
    assert_true("Python" in s1["languages"], "vuln-webapp should detect Python")
    assert_true(not s1["ai_llm_detected"], "vuln-webapp should not trigger AI detection")

    s2 = detect_stack(str(EVALS_DIR / "samples" / "llm-chatbot"))
    assert_true(s2["ai_llm_detected"], "llm-chatbot must trigger AI detection")

    s3 = detect_stack(str(EVALS_DIR / "samples" / "cloud-iac"))
    for k in ("Terraform", "Docker", "Kubernetes"):
        assert_true(k in s3["cloud_iac"], f"cloud-iac should detect {k}")

    s4 = detect_stack(str(EVALS_DIR / "samples" / "clean-app"))
    assert_true(not s4["ai_llm_detected"], "clean-app must not trigger AI detection")
    print("[PASS] Stack detection")


def test_incomplete_coverage_not_low():
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        (out / "raw").mkdir(parents=True)
        (out / "raw" / "coverage_gaps.json").write_text(
            json.dumps({"missing_or_failed_tools": [{"tool": "semgrep", "reason": "not_installed", "install": "pip install semgrep"}]}),
            encoding="utf-8",
        )
        normalize(out, None)
        build(out)
        report = (out / "CISO_Security_Audit_Report.md").read_text(encoding="utf-8")
        assert_true("Incomplete" in report, "Empty run with missing tools must rate Incomplete, not Low")
        assert_true("Not assessed" in report, "Unassessed domains must say Not assessed, not 4/5")
        assert_true("Overall Risk Rating:** **Low**" not in report, "Must never report Low when coverage is incomplete")
    print("[PASS] Incomplete coverage honest rating")


def test_redaction_and_parsers_and_dedup():
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        raw = out / "raw"
        raw.mkdir(parents=True)
        fake_key = "AKIA" + "4F8K9M2P7Q1R6T3V"

        # Simulate Semgrep (SQLi line 11) + Bandit (SQLi line 12, within +-3 lines -> MUST merge)
        # AND Semgrep secret on line 5 + Semgrep XSS on line 5 (different CWEs -> MUST NOT merge)
        (raw / "semgrep.json").write_text(json.dumps({
            "results": [
                {"check_id": "python.sqli", "path": "app.py", "start": {"line": 11}, "extra": {"severity": "ERROR", "lines": "conn.execute(f'...')", "metadata": {"cwe": ["CWE-89"]}}},
                {"check_id": "python.secrets.aws", "path": "app.py", "start": {"line": 5}, "extra": {"severity": "ERROR", "lines": f"AWS_ACCESS_KEY_ID = '{fake_key}'", "metadata": {"cwe": ["CWE-798"]}}},
                {"check_id": "python.xss", "path": "app.py", "start": {"line": 5}, "extra": {"severity": "WARNING", "lines": "<div>{x}</div>", "metadata": {"cwe": ["CWE-79"]}}},
            ]
        }), encoding="utf-8")
        (raw / "bandit.json").write_text(json.dumps({
            "results": [
                {"test_id": "B608", "issue_text": "SQL injection", "issue_severity": "HIGH", "filename": "app.py", "line_number": 12, "code": "conn.execute(...)", "issue_cwe": {"id": 89}},
            ]
        }), encoding="utf-8")
        (raw / "gitleaks.json").write_text(json.dumps([
            {"RuleID": "aws-access-token", "File": "app.py", "StartLine": 5, "Match": fake_key, "Secret": fake_key},
        ]), encoding="utf-8")
        (raw / "trivy_fs.json").write_text(json.dumps({
            "Results": [{"Target": "main.tf", "Misconfigurations": [{"ID": "AVD-AWS-0086", "Title": "Public S3 Bucket", "Severity": "HIGH", "Message": "Bucket is public", "CauseMetadata": {"StartLine": 3}}]}]
        }), encoding="utf-8")

        redact_directory(raw)
        assert_true(fake_key not in (raw / "semgrep.json").read_text(encoding="utf-8"), "Raw semgrep.json leaked secret")
        assert_true(fake_key not in (raw / "gitleaks.json").read_text(encoding="utf-8"), "Raw gitleaks.json leaked secret")

        payload = normalize(out, None)
        findings = payload["findings"]
        # Expect: SQLi (semgrep+bandit merged), Secret (semgrep+gitleaks merged), XSS (distinct CWE on line 5), Trivy misconfig = 4 findings
        assert_true(len(findings) == 4, f"Expected 4 deduplicated findings, got {len(findings)}: {[f['title'] for f in findings]}")
        sqli = [f for f in findings if "CWE-89" in f.get("mappings", {}).get("cwe", "")][0]
        assert_true("semgrep" in sqli["source"] and "bandit" in sqli["source"], "SQLi within +-3 lines should merge semgrep & bandit")

        build(out)
        report = (out / "CISO_Security_Audit_Report.md").read_text(encoding="utf-8")
        assert_true(fake_key not in report, "Final report leaked unredacted secret")
        assert_true("AKIA****" in report, "Final report missing redacted secret prefix")
    print("[PASS] Redaction, multi-scanner parsing, and +-3-line deduplication")


def test_sample_output_pipeline():
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        (out / "raw").mkdir(parents=True)
        (out / "stack.json").write_text(json.dumps(detect_stack(str(EVALS_DIR / "samples" / "vuln-webapp"))), encoding="utf-8")
        manual = EVALS_DIR / "sample_output" / "manual_findings.json"
        normalize(out, manual)
        build(out)
        report = (out / "CISO_Security_Audit_Report.md").read_text(encoding="utf-8")
        for sec in ("## 1. Executive Summary", "## 3. Risk Heatmap", "## 4. Security Posture Scorecard", "## 6. Attack-Path Narratives", "## 8. MITRE ATT&CK Coverage Summary", "## 10. Appendix"):
            assert_true(sec in report, f"Missing section {sec}")
        assert_true("AKIA4F8K9M2P7Q1R6T3V" not in report, "Sample report leaked secret")
    print("[PASS] Full sample_output pipeline")


if __name__ == "__main__":
    test_stack_detection()
    test_incomplete_coverage_not_low()
    test_redaction_and_parsers_and_dedup()
    test_sample_output_pipeline()
    print("ALL EVAL TESTS PASSED")
