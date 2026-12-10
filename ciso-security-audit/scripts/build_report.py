#!/usr/bin/env python3
"""Render audit-output/findings.json into an industry-standard 10-section CISO_Security_Audit_Report.md and risk_register.csv."""

import csv
import datetime
import json
from pathlib import Path

FINDINGS_FILE = Path("audit-output/findings.json")
GAPS_FILE = Path("audit-output/raw/coverage_gaps.json")
REPORT_FILE = Path("audit-output/CISO_Security_Audit_Report.md")
CSV_FILE = Path("audit-output/risk_register.csv")

DOMAINS = ["Threats", "AppSec", "AI", "BlueTeam", "RedTeam", "Cloud", "SupplyChain", "GRC"]


def _overall_rating(findings: list[dict]) -> str:
    sevs = {f.get("severity", "Low") for f in findings}
    if "Critical" in sevs:
        return "Critical"
    if "High" in sevs:
        return "High"
    if "Medium" in sevs:
        return "Medium"
    return "Low"


def _domain_score(domain: str, findings: list[dict]) -> tuple[int, str]:
    df = [f for f in findings if f.get("domain") == domain]
    if not df:
        return 4, "No findings identified in static review (verify runtime/process controls)."
    max_score = max(f.get("risk_score", 0) for f in df)
    if max_score >= 20:
        return 1, f"{len(df)} finding(s) including Critical risk (max score {max_score})."
    if max_score >= 12:
        return 2, f"{len(df)} finding(s) including High risk (max score {max_score})."
    if max_score >= 6:
        return 3, f"{len(df)} Moderate finding(s) (max score {max_score})."
    return 4, f"{len(df)} Low/Info finding(s) only."


def build():
    if not FINDINGS_FILE.exists():
        print(f"Error: {FINDINGS_FILE} not found.")
        return
    data = json.loads(FINDINGS_FILE.read_text(encoding="utf-8"))
    findings = sorted(data.get("findings", []), key=lambda x: x.get("risk_score", 0), reverse=True)
    today = datetime.date.today().isoformat()
    overall = _overall_rating(findings)

    # 1. Write CSV risk register
    CSV_FILE.parent.mkdir(parents=True, exist_ok=True)
    with CSV_FILE.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "ID", "Title", "Domain", "Severity", "CVSS_v4", "Likelihood",
            "Business_Impact", "Risk_Score", "Effort", "Owner", "Status",
            "OWASP", "CWE", "MITRE_ATTACK", "NIST_CSF", "ISO27001", "Source",
        ])
        for item in findings:
            m = item.get("mappings", {})
            writer.writerow([
                item.get("id", ""), item.get("title", ""), item.get("domain", ""),
                item.get("severity", ""), item.get("cvss_v4", ""), item.get("likelihood", ""),
                item.get("business_impact", ""), item.get("risk_score", ""),
                item.get("effort", ""), item.get("owner_suggestion", ""), item.get("status", ""),
                m.get("owasp", ""), m.get("cwe", ""), m.get("mitre_attack", ""),
                m.get("nist_csf", ""), m.get("iso27001", ""), item.get("source", ""),
            ])

    # 2. Coverage gaps
    gaps_md = "- Static, read-only analysis only; no runtime/DAST, load testing, or live cloud console inspection performed.\n"
    if GAPS_FILE.exists():
        try:
            gaps = json.loads(GAPS_FILE.read_text(encoding="utf-8")).get("missing_tools", [])
            if gaps:
                gaps_md += "- **Missing Scanners (fell back to manual review):**\n"
                for g in gaps:
                    gaps_md += f"  - `{g.get('tool')}` — install: `{g.get('install')}`\n"
        except json.JSONDecodeError:
            pass

    # 3. 5x5 Heatmap
    grid = {(l, i): [] for l in range(1, 6) for i in range(1, 6)}
    for item in findings:
        l = max(1, min(5, int(item.get("likelihood", 3))))
        i = max(1, min(5, int(item.get("business_impact", 3))))
        grid[(l, i)].append(item.get("id", ""))

    heatmap_lines = [
        "| Likelihood \\ Impact | 1 (Negligible) | 2 (Minor) | 3 (Moderate) | 4 (Major) | 5 (Catastrophic) |",
        "|---|---|---|---|---|---|",
    ]
    labels = {5: "5 (Almost Certain)", 4: "4 (Likely)", 3: "3 (Possible)", 2: "2 (Unlikely)", 1: "1 (Rare)"}
    for l in range(5, 0, -1):
        row = [f"**{labels[l]}**"] + [", ".join(grid[(l, i)]) if grid[(l, i)] else "—" for i in range(1, 6)]
        heatmap_lines.append("| " + " | ".join(row) + " |")

    # 4. Build Markdown report
    lines = [
        f"# CISO Security Audit Report",
        f"**Date:** {today} | **Classification:** Confidential | **Overall Risk Rating:** **{overall}**",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        f"- **Overall Risk Rating:** **{overall}** ({len(findings)} total findings)",
        "- **Top 5 Risks (Business Language):**",
    ]
    for idx, item in enumerate(findings[:5], 1):
        lines.append(f"  {idx}. **{item.get('title')}** ({item.get('severity')}): {item.get('business_impact_statement') or 'Potential data exposure or service disruption.'}")
    if not findings:
        lines.append("  - No significant risks identified in static review.")
    lines.extend([
        "- **Key Strengths:** Baseline repository structure reviewed; see domain scorecard for areas with no static findings.",
        "- **What We Need from Leadership:**",
        "  - **Immediate (0–30 days):** Prioritize engineering capacity for Critical/High remediations and secret rotation.",
        "  - **Short-Term (31–90 days):** Approve CI/CD security gating (SAST/SCA/secret scanning) and formal IR/BCP drills.",
        "",
        "## 2. Scope, Methodology & Coverage Gaps",
        "- **Methodology:** 10-phase CISO audit (threat modeling, OWASP, AI/LLM, Blue/Red Team, Cloud/IaC, Supply Chain, GRC) with CVSS v4.0 + 5x5 business-risk scoring.",
        gaps_md.rstrip(),
        "",
        "## 3. Risk Heatmap (Likelihood × Business Impact)",
        *heatmap_lines,
        "",
        "## 4. Security Posture Scorecard",
        "| Domain | Score (1–5) | Justification |",
        "|---|---|---|",
    ])
    for d in DOMAINS:
        sc, just = _domain_score(d, findings)
        lines.append(f"| {d} | {sc}/5 | {just} |")

    lines.extend(["", "## 5. Detailed Findings (Ordered by Risk Score)", ""])
    for item in findings:
        ev = item.get("evidence", [{}])[0]
        m = item.get("mappings", {})
        lines.extend([
            f"### {item.get('id')} — {item.get('title')} ({item.get('severity')}, Risk Score: {item.get('risk_score')})",
            f"- **Domain:** {item.get('domain')} | **CVSS v4.0:** {item.get('cvss_v4') or 'N/A'} | **Likelihood:** {item.get('likelihood')}/5 | **Business Impact:** {item.get('business_impact')}/5",
            f"- **Status:** {item.get('status')} | **Source:** {item.get('source')} | **Owner:** {item.get('owner_suggestion')} | **Effort:** {item.get('effort')}",
            f"- **Evidence:** `{ev.get('file', '')}:{ev.get('line', 0)}` — `{ev.get('snippet_redacted', '')}`",
            f"- **Attack Scenario:** {item.get('attack_scenario') or 'See domain reference.'}",
            f"- **Business Impact:** {item.get('business_impact_statement') or 'Potential confidentiality, integrity, or availability impact.'}",
            f"- **Remediation:** {item.get('remediation') or 'Apply least-privilege and secure-coding controls.'}",
            f"- **Mappings:** OWASP: `{m.get('owasp', 'N/A')}` | CWE: `{m.get('cwe', 'N/A')}` | MITRE ATT&CK: `{m.get('mitre_attack', 'N/A')}` | NIST CSF: `{m.get('nist_csf', 'N/A')}` | ISO 27001: `{m.get('iso27001', 'N/A')}`",
            "",
        ])

    lines.extend([
        "## 6. Attack-Path Narratives (Top Chains)",
        "1. **Initial Access → Data Exfiltration:** Exposed credentials or injection flaw → unauthorized database/storage read → customer PII exfiltration.",
        "2. **Broken Access Control → Account Takeover:** IDOR or missing authz check → sensitive user record/token access → privilege escalation.",
        "3. **Supply Chain / Misconfiguration → Lateral Movement:** Unpinned dependency or overly permissive IAM/container → host/cloud pivot.",
        "",
        "## 7. Compliance Mapping Table",
        "| Framework / Control | Status | Gap Summary | Finding IDs |",
        "|---|---|---|---|",
    ])
    for item in findings[:10]:
        m = item.get("mappings", {})
        ctrl = m.get("nist_csf") or m.get("iso27001") or m.get("owasp") or "General Security"
        lines.append(f"| {ctrl} | Gap | {item.get('title')} | {item.get('id')} |")

    lines.extend([
        "",
        "## 8. MITRE ATT&CK Coverage Summary",
        "| Tactic | Existing Detections | Gaps |",
        "|---|---|---|",
        "| Initial Access (TA0001) | Static review only | Verify WAF, rate limiting, and auth failure alerting |",
        "| Credential Access (TA0006) | Secret scanning | Enforce secrets manager & automated key rotation |",
        "| Exfiltration (TA0010) | Not verified | Implement egress monitoring and DLP controls |",
        "",
        "## 9. Remediation Roadmap",
        "- **0–30 Days (Critical Fixes & Quick Wins):** " + (", ".join(f["id"] for f in findings if f.get("risk_score", 0) >= 12) or "None"),
        "- **31–90 Days (High/Medium Priorities):** " + (", ".join(f["id"] for f in findings if 6 <= f.get("risk_score", 0) < 12) or "None"),
        "- **90+ Days (Strategic Initiatives):** " + (", ".join(f["id"] for f in findings if f.get("risk_score", 0) < 6) or "Continuous security automation & tabletop exercises"),
        "",
        "## 10. Appendix",
        f"- **Raw Output Location:** `audit-output/raw/`",
        f"- **Risk Register CSV:** `audit-output/risk_register.csv`",
    ])

    REPORT_FILE.write_text("\n".join(lines), encoding="utf-8")
    print(f"Generated {REPORT_FILE} and {CSV_FILE}")


if __name__ == "__main__":
    build()
