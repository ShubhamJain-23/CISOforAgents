#!/usr/bin/env python3
"""Render <out-dir>/findings.json into an industry-standard 10-section CISO_Security_Audit_Report.md and risk_register.csv."""

import argparse
import csv
import datetime
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
SKILL_DIR = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))
from redact import redact_text  # noqa: E402

VERSION_FILE = SKILL_DIR / "VERSION"


def _skill_version() -> str:
    return VERSION_FILE.read_text(encoding="utf-8").strip() if VERSION_FILE.exists() else "unknown"

DOMAINS = ["Threats", "AppSec", "AI", "BlueTeam", "RedTeam", "Cloud", "SupplyChain", "GRC"]

MITRE_TACTIC_MAP = {
    "T1190": "Initial Access (TA0001)",
    "T1566": "Initial Access (TA0001)",
    "T1078": "Initial Access / Persistence (TA0001/TA0003)",
    "T1110": "Credential Access (TA0006)",
    "T1552": "Credential Access (TA0006)",
    "T1059": "Execution (TA0002)",
    "T1195": "Initial Access / Supply Chain (TA0001)",
    "T1189": "Initial Access (TA0001)",
    "T1530": "Collection (TA0009)",
    "T1213": "Collection (TA0009)",
    "T1562": "Defense Evasion (TA0005)",
    "T1565": "Impact (TA0040)",
    "T1557": "Credential Access (TA0006)",
    "T1068": "Privilege Escalation (TA0004)",
    "T1611": "Privilege Escalation (TA0004)",
    "T1486": "Impact (TA0040)",
    "T1498": "Impact / DoS (TA0040)",
    "T1499": "Impact / DoS (TA0040)",
    "AML.T0051": "AI Execution (ATLAS)",
    "AML.T0024": "AI Exfiltration (ATLAS)",
}


def _md_cell(val) -> str:
    return str(val if val is not None else "").replace("|", "\\|").replace("`", "\\`").replace("\n", " ").strip()


def _load_json(path: Path, default):
    if not path.exists() or path.stat().st_size == 0:
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return default


def _domain_metrics(
    domain: str,
    findings: list[dict],
    assessed: set[str],
    not_applicable: set[str],
    scanners_ok_domains: set[str],
) -> dict:
    df = [f for f in findings if f.get("domain") == domain]
    counts = {s: sum(1 for f in df if f.get("severity") == s) for s in ("Critical", "High", "Medium", "Low")}
    count_str = f"C:{counts['Critical']} H:{counts['High']} M:{counts['Medium']} L:{counts['Low']}"

    if domain in not_applicable and not df:
        return {
            "findings": count_str, "coverage": "N/A", "effectiveness": "N/A",
            "confidence": "N/A", "status": "Not Applicable",
        }

    manual_ok = domain in assessed
    scanner_ok = domain in scanners_ok_domains
    if not manual_ok and not scanner_ok and not df:
        return {
            "findings": count_str, "coverage": "Not assessed", "effectiveness": "Not assessed",
            "confidence": "None", "status": "Incomplete",
        }

    coverage = "Manual + Scanners" if (manual_ok and scanner_ok) else ("Manual Static Review" if manual_ok else "Automated Scanners Only")
    confirmed_cnt = sum(1 for f in df if f.get("status") == "Confirmed")
    confidence = "High" if (df and confirmed_cnt == len(df)) else ("Medium" if (manual_ok or confirmed_cnt > 0) else "Low (Unverified)")

    if counts["Critical"] > 0 or counts["High"] > 0:
        effectiveness = "Failing Controls (Critical/High Gaps)"
        status = "Action Required"
    elif counts["Medium"] > 0:
        effectiveness = "Partial Controls (Moderate Gaps)"
        status = "Remediation Planned"
    else:
        effectiveness = "No Static Gaps Observed (Runtime Not Verified)"
        status = "Static Clean — Verify Runtime"

    return {
        "findings": count_str, "coverage": coverage, "effectiveness": effectiveness,
        "confidence": confidence, "status": status,
    }


def _compute_headline_rating(findings: list[dict], domain_rows: dict[str, dict], gaps: list[dict]) -> str:
    sevs = {f.get("severity", "Low") for f in findings}
    has_unassessed = any(r["status"] == "Incomplete" for r in domain_rows.values())
    incomplete = has_unassessed or len(gaps) > 0

    if "Critical" in sevs:
        base = "Critical"
    elif "High" in sevs:
        base = "High"
    elif "Medium" in sevs:
        base = "Medium"
    elif findings:
        base = "Low"
    else:
        base = None

    if base is None:
        return "Incomplete (Insufficient Coverage — cannot rate Low)" if incomplete else "Low (Static Clean — Runtime Not Verified)"
    return f"{base} (Incomplete Coverage)" if incomplete else base


def _render_attack_paths(explicit_paths: list[dict]) -> list[str]:
    if not explicit_paths:
        return [
            "No evidence-backed multi-step attack paths were submitted or verified. "
            "(Per CISO audit policy, attack chains are never fabricated from isolated static findings.)"
        ]
    lines = []
    for idx, p in enumerate(explicit_paths[:5], 1):
        conf = p.get("confidence", "Hypothetical (Needs validation)")
        ids = ", ".join(p.get("finding_ids", [])) or "None"
        lines.append(f"### Chain {idx}: {p.get('title', 'Attack Path')} — **[{conf}]**")
        lines.append(f"- **Linked Findings:** {ids}")
        if p.get("steps"):
            lines.append(f"- **Summary:** {p.get('steps')}")
        edges = p.get("edges", [])
        if edges:
            lines.append("| Step | Source Finding | Preconditions | Trust Boundary Crossed | Attacker Privileges | Expected Impact |")
            lines.append("|---|---|---|---|---|---|")
            for step_i, e in enumerate(edges, 1):
                lines.append(
                    f"| {step_i} | {_md_cell(e.get('source_finding_id'))} | {_md_cell(e.get('preconditions'))} | "
                    f"{_md_cell(e.get('trust_boundary_crossed'))} | {_md_cell(e.get('attacker_privileges'))} | "
                    f"{_md_cell(e.get('expected_impact'))} |"
                )
        lines.append("")
    return lines


def build(out_dir: Path):
    findings_file = out_dir / "findings.json"
    if not findings_file.exists():
        print(f"Error: {findings_file} not found.")
        return

    payload = _load_json(findings_file, {})
    findings = sorted(payload.get("findings", []), key=lambda x: x.get("risk_score", 0), reverse=True)
    assessed = set(payload.get("assessed_domains", []))
    not_applicable = set(payload.get("not_applicable_domains", []))
    assessment_modes = payload.get("assessment_modes", {
        "Static": "Performed", "Dynamic": "Not Performed", "Infrastructure": "Not Performed",
        "AI Security": "Not Performed", "Governance": "Not Performed",
    })
    product_name = payload.get("product_name", "Audited Target")
    key_strengths = payload.get("key_strengths", [])
    explicit_paths = payload.get("attack_paths", [])
    ver_summary = payload.get("verification_summary", {})

    raw_dir = out_dir / "raw"
    scanners_data = _load_json(raw_dir / "scanner_status.json", {}).get("scanners", [])
    gaps_data = _load_json(raw_dir / "coverage_gaps.json", {}).get("missing_or_failed_tools", [])
    stack_data = _load_json(out_dir / "stack.json", {})

    if stack_data:
        if not stack_data.get("ai_llm_detected") and "AI" not in assessed:
            not_applicable.add("AI")
        if not stack_data.get("cloud_iac") and "Cloud" not in assessed:
            not_applicable.add("Cloud")

    scanners_ok_domains = set()
    for s in scanners_data:
        if s.get("status") == "ok":
            t = s.get("tool", "")
            if t in {"semgrep", "bandit", "gosec", "brakeman"}:
                scanners_ok_domains.add("AppSec")
            elif t in {"gitleaks", "trufflehog", "osv-scanner", "pip-audit", "npm", "yarn", "pnpm", "zizmor", "actionlint"}:
                scanners_ok_domains.add("SupplyChain")
            elif t in {"trivy", "checkov", "hadolint"}:
                scanners_ok_domains.add("Cloud")

    domain_rows = {d: _domain_metrics(d, findings, assessed, not_applicable, scanners_ok_domains) for d in DOMAINS}
    overall = _compute_headline_rating(findings, domain_rows, gaps_data)
    today = datetime.date.today().isoformat()

    # 1. Write CSV risk register
    csv_file = out_dir / "risk_register.csv"
    out_dir.mkdir(parents=True, exist_ok=True)
    with csv_file.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "ID", "Title", "Domain", "Severity", "CVSS_v4", "CVSS_v4_Vector", "Likelihood",
            "Business_Impact", "Risk_Score", "Adjustment_Rationale", "Effort", "Owner",
            "Status", "Remediation_Status", "OWASP", "CWE", "MITRE_ATTACK", "NIST_CSF", "ISO27001", "Source",
        ])
        for item in findings:
            m = item.get("mappings", {})
            writer.writerow([
                item.get("id", ""), item.get("title", ""), item.get("domain", ""),
                item.get("severity", ""), item.get("cvss_v4", ""), item.get("cvss_v4_vector", ""),
                item.get("likelihood", ""), item.get("business_impact", ""), item.get("risk_score", ""),
                item.get("adjustment_rationale", ""), item.get("effort", ""),
                item.get("owner_suggestion", ""), item.get("status", ""), item.get("remediation_status", "Open"),
                m.get("owasp", ""), m.get("cwe", ""), m.get("mitre_attack", ""),
                m.get("nist_csf", ""), m.get("iso27001", ""), item.get("source", ""),
            ])

    # 2. Assessment modes & coverage gaps
    mode_rows = ["| Mode | Status |", "|---|---|"]
    for mk, mv in assessment_modes.items():
        mode_rows.append(f"| {_md_cell(mk)} | {_md_cell(mv)} |")

    unassessed_list = [d for d, r in domain_rows.items() if r["status"] == "Incomplete"]
    gaps_lines = []
    if unassessed_list:
        gaps_lines.append(f"- **Unassessed Domains:** {', '.join(unassessed_list)}")
    if gaps_data:
        gaps_lines.append("- **Missing or Failed Scanners:**")
        for g in gaps_data:
            gaps_lines.append(f"  - `{g.get('tool')}` ({g.get('reason')}) — install/fix: `{g.get('install')}`")
    if not gaps_lines:
        gaps_lines.append("- All applicable static scanners executed cleanly; runtime/DAST remains unverified unless Dynamic mode is Performed.")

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
        row = [f"**{labels[l]}**"] + [_md_cell(", ".join(grid[(l, i)])) if grid[(l, i)] else "—" for i in range(1, 6)]
        heatmap_lines.append("| " + " | ".join(row) + " |")

    # 4. Dynamic Leadership Asks
    asks = []
    has_secret = any(f.get("mappings", {}).get("cwe") == "CWE-798" or "secret" in f.get("title", "").lower() for f in findings)
    crit_high = [f for f in findings if f.get("severity") in {"Critical", "High"}]
    if has_secret:
        asks.append("Authorize immediate rotation of exposed credentials and deployment of a centralized secrets manager.")
    if crit_high:
        asks.append(f"Allocate immediate engineering sprint capacity to remediate and retest {len(crit_high)} Critical/High finding(s).")
    if gaps_data or unassessed_list:
        asks.append("Approve installation of missing scanners and scoping for unassessed modes (Dynamic/Infrastructure/Governance).")
    if not asks:
        asks.append("Maintain current secure SDLC controls and authorize periodic dynamic/penetration verification.")

    skill_ver = _skill_version()
    lines = [
        f"# CISO Security Audit Report — {product_name}",
        f"**Date:** {today} | **Skill Version:** `ciso-security-audit v{skill_ver}` | **Classification:** Confidential | **Overall Risk Rating:** **{overall}**",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        f"- **Overall Risk Rating:** **{overall}** ({len(findings)} total findings; {ver_summary.get('confirmed', 0)} Confirmed, {ver_summary.get('downgraded', 0)} Downgraded by verification)",
        "- **Top Risks (Business Language):**",
    ]
    if findings:
        seen_titles = set()
        top_items = []
        for item in findings:
            t = item.get("title", "")
            if t not in seen_titles:
                seen_titles.add(t)
                top_items.append(item)
            if len(top_items) == 5:
                break
        for idx, item in enumerate(top_items, 1):
            stmt = item.get("business_impact_statement") or "Potential confidentiality, integrity, or availability exposure."
            lines.append(f"  {idx}. **{item.get('title')}** ({item.get('severity')}, Status: {item.get('status')}): {stmt}")
    else:
        lines.append("  - Zero findings were recorded; review Assessment Modes & Coverage Gaps before assuming low risk.")

    lines.append("- **Key Strengths:** " + ("; ".join(key_strengths) if key_strengths else "None independently verified in this pass."))
    lines.append("- **What We Need from Leadership:**")
    for a in asks:
        lines.append(f"  - {a}")

    lines.extend([
        "",
        "## 2. Scope, Assessment Modes & Coverage Gaps",
        f"- **Target:** `{stack_data.get('target', product_name)}`",
        "- **Detected Stack:** Languages: " + (", ".join(stack_data.get("languages", [])) or "N/A") +
        " | Cloud/IaC: " + (", ".join(stack_data.get("cloud_iac", [])) or "None") +
        " | AI/LLM: " + ("Yes" if stack_data.get("ai_llm_detected") else "No"),
        "",
        *mode_rows,
        "",
        *gaps_lines,
        "",
        "## 3. Risk Heatmap (Likelihood × Business Impact)",
        *heatmap_lines,
        "",
        "## 4. Multi-Dimensional Security Posture Scorecard",
        "| Domain | Findings (C/H/M/L) | Assessment Coverage | Control Effectiveness | Evidence Confidence | Status |",
        "|---|---|---|---|---|---|",
    ])
    for d in DOMAINS:
        r = domain_rows[d]
        lines.append(
            f"| {_md_cell(d)} | {_md_cell(r['findings'])} | {_md_cell(r['coverage'])} | "
            f"{_md_cell(r['effectiveness'])} | {_md_cell(r['confidence'])} | {_md_cell(r['status'])} |"
        )

    lines.extend(["", "## 5. Detailed Findings (Ordered by Risk Score)", ""])
    if not findings:
        lines.append("_No findings recorded._\n")
    for item in findings:
        m = item.get("mappings", {})
        exp = item.get("exploitability", {})
        ver = item.get("verification", {})
        lines.extend([
            f"### {item.get('id')} — {item.get('title')} ({item.get('severity')}, Risk Score: {item.get('risk_score')})",
            f"- **Domain:** {item.get('domain')} | **CVSS v4.0:** {item.get('cvss_v4') or 'N/A'} (`{item.get('cvss_v4_vector') or 'unscored'}`)",
            f"- **Business Risk:** Likelihood {item.get('likelihood')}/5 × Impact {item.get('business_impact')}/5 = {item.get('risk_score')} | **Exploitability:** Reachability `{exp.get('reachability', 'unverified')}`, Exposure `{exp.get('exposure', 'unknown')}`",
            f"- **Status:** {item.get('status')} | **Remediation Lifecycle:** {item.get('remediation_status', 'Open')} | **Source:** {item.get('source')} | **Owner:** {item.get('owner_suggestion')} | **Effort:** {item.get('effort')}",
        ])
        if item.get("adjustment_rationale"):
            lines.append(f"- **Score Rationale:** {item.get('adjustment_rationale')}")
        if ver.get("issues"):
            lines.append(f"- **Verification Notes:** {'; '.join(ver['issues'])}")
        lines.append("- **Evidence:**")
        for ev in item.get("evidence", []):
            lines.append(f"  - `{ev.get('file', '')}:{ev.get('line', 0)}` — `{redact_text(ev.get('snippet_redacted', ''))}`")
        lines.extend([
            f"- **Attack Scenario:** {item.get('attack_scenario') or 'See domain reference.'}",
            f"- **Business Impact:** {item.get('business_impact_statement') or 'Potential confidentiality, integrity, or availability impact.'}",
            f"- **Remediation:** {item.get('remediation') or 'Apply least-privilege and secure-coding controls.'}",
            f"- **Mappings:** OWASP: `{m.get('owasp') or 'N/A'}` | CWE: `{m.get('cwe') or 'N/A'}` | MITRE ATT&CK: `{m.get('mitre_attack') or 'N/A'}` | NIST CSF: `{m.get('nist_csf') or 'N/A'}` | ISO 27001: `{m.get('iso27001') or 'N/A'}` (Confidence: {m.get('mapping_confidence', 'N/A')})",
            "",
        ])

    lines.extend(["## 6. Evidence-Backed Attack-Path Narratives", *_render_attack_paths(explicit_paths), ""])

    lines.extend([
        "## 7. Compliance Mapping Table",
        "| Framework / Control | Status | Gap Summary | Mapping Confidence | Finding IDs |",
        "|---|---|---|---|---|",
    ])
    if findings:
        for item in findings:
            m = item.get("mappings", {})
            ctrl = " / ".join(x for x in (m.get("nist_csf"), m.get("iso27001"), m.get("owasp")) if x) or "General Security"
            lines.append(
                f"| {_md_cell(ctrl)} | Gap | {_md_cell(item.get('title'))} | "
                f"{_md_cell(m.get('mapping_confidence', 'N/A'))} | {_md_cell(item.get('id'))} |"
            )
    else:
        lines.append("| Assessment Coverage | Incomplete | No findings recorded; verify unassessed domains | N/A | — |")

    lines.extend([
        "",
        "## 8. MITRE ATT&CK / ATLAS Coverage Summary",
        "| Tactic | Observed Exposure (Finding IDs) | Detection / Defense Status |",
        "|---|---|---|",
    ])
    tactic_hits: dict[str, list[str]] = {}
    for item in findings:
        raw_t = item.get("mappings", {}).get("mitre_attack", "")
        for tok in [t.strip() for t in raw_t.split(",") if t.strip()]:
            tactic = MITRE_TACTIC_MAP.get(tok) or MITRE_TACTIC_MAP.get(tok.split(".")[0], f"Technique {tok}")
            tactic_hits.setdefault(tactic, []).append(item["id"])
    blue_status = domain_rows["BlueTeam"]["coverage"]
    if tactic_hits:
        for tac, fids in tactic_hits.items():
            lines.append(f"| {_md_cell(tac)} | {_md_cell(', '.join(fids))} | {_md_cell(blue_status)} |")
    else:
        lines.append(f"| General | None mapped | {_md_cell(blue_status)} |")

    lines.extend([
        "",
        "## 9. Remediation & Retest Roadmap",
        "- **Lifecycle:** `Discover -> Verify -> Prioritize -> Remediate -> Retest`",
        "- **0–30 Days (Critical/High — Remediate & Retest):** " + (", ".join(f["id"] for f in findings if int(f.get("risk_score", 0)) >= 12) or "None identified"),
        "- **31–90 Days (Medium Priorities):** " + (", ".join(f["id"] for f in findings if 6 <= int(f.get("risk_score", 0)) < 12) or "None identified"),
        "- **90+ Days (Low / Strategic Initiatives):** " + (", ".join(f["id"] for f in findings if int(f.get("risk_score", 0)) < 6) or "Address coverage gaps & continuous security automation"),
        "",
        "## 10. Appendix — Scanners, Lifecycle, Versions & Commands Run",
        "| Tool | Status | Lifecycle Stage | Version | Exit Code | Command |",
        "|---|---|---|---|---|---|",
    ])
    if scanners_data:
        for s in scanners_data:
            lines.append(
                f"| {_md_cell(s.get('tool'))} | {_md_cell(s.get('status'))} | {_md_cell(s.get('lifecycle_stage', s.get('status')))} | "
                f"{_md_cell(s.get('version'))} | {_md_cell(s.get('exit_code'))} | {_md_cell(s.get('command'))} |"
            )
    else:
        lines.append("| None | Not run | N/A | — | — | Run `run_scanners.sh` to populate tool telemetry |")
    lines.extend(["", f"- **Generated By:** `ciso-security-audit v{skill_ver}`", f"- **Raw Output Location:** `{raw_dir}`", f"- **Risk Register CSV:** `{csv_file}`"])

    report_file = out_dir / "CISO_Security_Audit_Report.md"
    report_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Generated {report_file} and {csv_file}")


def main():
    parser = argparse.ArgumentParser(description="Build 10-section CISO report and CSV risk register.")
    parser.add_argument("--out-dir", default="audit-output", help="Audit output directory")
    args = parser.parse_args()
    build(Path(args.out_dir))


if __name__ == "__main__":
    main()
