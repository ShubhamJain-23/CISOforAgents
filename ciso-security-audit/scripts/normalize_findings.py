#!/usr/bin/env python3
"""Merge raw scanner outputs and manual findings into audit-output/findings.json."""

import json
import sys
from pathlib import Path

RAW_DIR = Path("audit-output/raw")
OUT_FILE = Path("audit-output/findings.json")


def make_finding(idx: int, title: str, domain: str, severity: str, file_path: str, line: int, snippet: str, source: str) -> dict:
    return {
        "id": f"CISO-2026-{idx:03d}",
        "title": title,
        "domain": domain,
        "severity": severity,
        "cvss_v4": "",
        "likelihood": 3,
        "business_impact": 3,
        "risk_score": 9,
        "evidence": [{"file": file_path, "line": line, "snippet_redacted": snippet}],
        "attack_scenario": "",
        "business_impact_statement": "",
        "remediation": "",
        "effort": "M",
        "owner_suggestion": "Engineering",
        "mappings": {"owasp": "", "cwe": "", "mitre_attack": "", "nist_csf": "", "iso27001": ""},
        "status": "Needs validation",
        "source": source,
    }


def normalize(manual_file: str | None = None) -> list[dict]:
    findings = []
    seen = {}

    def add_or_dedup(f: dict):
        ev = f["evidence"][0] if f["evidence"] else {"file": "", "line": 0}
        key = (ev.get("file", ""), ev.get("line", 0), f["domain"])
        if key in seen:
            existing = seen[key]
            if f["source"] not in existing["source"]:
                existing["source"] = f"{existing['source']}, {f['source']}"
        else:
            seen[key] = f
            findings.append(f)

    # Load manual findings if provided
    if manual_file and Path(manual_file).exists():
        data = json.loads(Path(manual_file).read_text(encoding="utf-8"))
        for item in data if isinstance(data, list) else data.get("findings", []):
            add_or_dedup(item)

    # Parse semgrep if present
    semgrep_path = RAW_DIR / "semgrep.json"
    if semgrep_path.exists() and semgrep_path.stat().st_size > 0:
        try:
            data = json.loads(semgrep_path.read_text(encoding="utf-8"))
            for r in data.get("results", []):
                sev = r.get("extra", {}).get("severity", "MEDIUM").capitalize()
                if sev == "Error":
                    sev = "High"
                elif sev == "Warning":
                    sev = "Medium"
                add_or_dedup(make_finding(
                    len(findings) + 1,
                    r.get("check_id", "Semgrep finding"),
                    "AppSec",
                    sev,
                    r.get("path", ""),
                    r.get("start", {}).get("line", 0),
                    r.get("extra", {}).get("lines", "")[:120],
                    "semgrep",
                ))
        except json.JSONDecodeError:
            pass

    # Re-number IDs cleanly
    for i, f in enumerate(findings, 1):
        f["id"] = f"CISO-2026-{i:03d}"

    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text(json.dumps({"findings": findings}, indent=2), encoding="utf-8")
    return findings


if __name__ == "__main__":
    manual = sys.argv[1] if len(sys.argv) > 1 else None
    res = normalize(manual)
    print(f"Normalized {len(res)} findings to {OUT_FILE}")
