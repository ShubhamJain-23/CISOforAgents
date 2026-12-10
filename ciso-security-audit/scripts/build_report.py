#!/usr/bin/env python3
"""Render <out-dir>/findings.json into an industry-standard 10-section CISO_Security_Audit_Report.md and risk_register.csv."""

import argparse
import csv
import datetime
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from redact import redact_text  # noqa: E402

DOMAINS = ["Threats", "AppSec", "AI", "BlueTeam", "RedTeam", "Cloud", "SupplyChain", "GRC"]

MITRE_TACTIC_MAP = {
    "T1190": "Initial Access (TA0001)",
    "T1566": "Initial Access (TA0001)",
    "T1078": "Initial Access / Persistence (TA0001/TA0003)",
    "T1110": "Credential Access (TA0006)",
    "T1552": "Credential Access (TA0006)",
    "T1059": "Execution (TA0002)",
    "T1195": "Initial Access / Supply Chain (TA0001)",
    "T1486": "Impact (TA0040)",
    "T1498": "Impact / DoS (TA0040)",
}


def _md_cell(val: str) -> str:
    return str(val or "").replace("|", "\\|").replace("`", "\\`").replace("\n", " ").strip()


def _load_json(path: Path, default):
    if not path.exists() or path.stat().st_size == 0:
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return default


def _domain_score(
    domain: str,
    findings: list[dict],
    assessed: set[str],
    not_applicable: set[str],
    scanners_ok_domains: set[str],
) -> tuple[str, str]:
    df = [f for f in findings if f.get("domain") == domain]
    if domain in not_applicable and not df:
        return "N/A", "Domain not applicable to target stack."

    was_assessed = (domain in assessed) or (domain in scanners_ok_domains) or bool(df)
    if not was_assessed:
        return "Not assessed", "Neither automated scanners nor manual review covered this domain."

    if not df:
        if domain in assessed:
            return "4/5", "Assessed via manual/static review with 0 findings (verify runtime/process controls)."
        return "3/5", "Covered by automated scanners only with 0 findings; manual review not recorded."

    max_score = max(int(f.get("risk_score", 0)) for f in df)
    if max_score >= 20:
        return "1/5", f"{len(df)} finding(s) including Critical risk (max score {max_score})."
    if max_score >= 12:
        return "2/5", f"{len(df)} finding(s) including High risk (max score {max_score})."
    if max_score >= 6:
        return "3/5", f"{len(df)} Moderate finding(s) (max score {max_score})."
    return "4/5", f"{len(df)} Low/Info finding(s) only."


def _compute_headline_rating(findings: list[dict], domain_scores: dict[str, str], gaps: list[dict]) -> str:
    sevs = {f.get("severity", "Low") for f in findings}
    has_unassessed = any(v == "Not assessed" for v in domain_scores.values())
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
        if incomplete:
            return "Incomplete (Insufficient Coverage — cannot rate Low)"
        return "Low"
    return f"{base} (Incomplete Coverage)" if incomplete else base


def _derive_attack_paths(findings: list[dict], explicit_paths: list[dict]) -> list[str]:
    if explicit_paths:
        lines = []
        for idx, p in enumerate(explicit_paths[:3], 1):
            ids = ", ".join(p.get("finding_ids", []))
            lines.append(f"{idx}. **{p.get('title', 'Attack Chain')}** ({ids}): {p.get('steps', '')}")
        return lines

    # Dynamically chain real findings only; never fabricate
    by_cat = {
        "secret": [f for f in findings if f.get("mappings", {}).get("cwe") == "CWE-798" or "secret" in f.get("title", "").lower()],
        "sqli": [f for f in findings if f.get("mappings", {}).get("cwe") == "CWE-89" or "sql" in f.get("title", "").lower()],
        "auth": [f for f in findings if f.get("mappings", {}).get("cwe") in {"CWE-639", "CWE-287", "CWE-79"} or any(k in f.get("title", "").lower() for k in ("idor", "xss", "auth"))],
        "cloud": [f for f in findings if f.get("domain") == "Cloud"],
        "ai": [f for f in findings if f.get("domain") == "AI"],
    }
    chains = []
    if by_cat["secret"] and (by_cat["cloud"] or any(f.get("severity") == "Critical" for f in by_cat["secret"])):
        ids = ", ".join(f["id"] for f in (by_cat["secret"] + by_cat["cloud"])[:3])
        chains.append(f"**Credential Exposure -> Unauthorized Resource Access ({ids}):** Exposed secret in source/config enables direct access to backing cloud or API resources.")
    if by_cat["sqli"]:
        ids = ", ".join(f["id"] for f in by_cat["sqli"][:2])
        chains.append(f"**Injection -> Database Exfiltration ({ids}):** Unparameterized query execution allows unauthenticated read/modification of sensitive records.")
    if by_cat["auth"]:
        ids = ", ".join(f["id"] for f in by_cat["auth"][:3])
        chains.append(f"**Access Control / Client-Side Weakness -> Account Compromise ({ids}):** Authorization or XSS flaw allows unauthorized access to customer data or user sessions.")
    if len(by_cat["ai"]) >= 2:
        ids = ", ".join(f["id"] for f in by_cat["ai"][:3])
        chains.append(f"**Prompt Injection -> Downstream Impact ({ids}):** Untrusted prompt/RAG input steers LLM output or tool calls into unsafe execution.")

    if not chains:
        return ["No multi-step attack chains confirmed from current findings."]
    return [f"{idx}. {c}" for idx, c in enumerate(chains[:3], 1)]


def build(out_dir: Path):
    findings_file = out_dir / "findings.json"
    if not findings_file.exists():
        print(f"Error: {findings_file} not found.")
        return

    payload = _load_json(findings_file, {})
    findings = sorted(payload.get("findings", []), key=lambda x: x.get("risk_score", 0), reverse=True)
    assessed = set(payload.get("assessed_domains", []))
    not_applicable = set(payload.get("not_applicable_domains", []))
    product_name = payload.get("product_name", "Audited Target")
    key_strengths = payload.get("key_strengths", [])
    explicit_paths = payload.get("attack_paths", [])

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

    domain_scores = {}
    domain_justs = {}
    for d in DOMAINS:
        sc, just = _domain_score(d, findings, assessed, not_applicable, scanners_ok_domains)
        domain_scores[d] = sc
        domain_justs[d] = just

    overall = _compute_headline_rating(findings, domain_scores, gaps_data)
    today = datetime.date.today().isoformat()

    # 1. Write CSV risk register
    csv_file = out_dir / "risk_register.csv"
    out_dir.mkdir(parents=True, exist_ok=True)
    with csv_file.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "ID", "Title", "Domain", "Severity", "CVSS_v4", "Likelihood",
            "Business_Impact", "Risk_Score", "Adjustment_Rationale", "Effort", "Owner", "Status",
            "OWASP", "CWE", "MITRE_ATTACK", "NIST_CSF", "ISO27001", "Source",
        ])
        for item in findings:
            m = item.get("mappings", {})
            writer.writerow([
                item.get("id", ""), item.get("title", ""), item.get("domain", ""),
                item.get("severity", ""), item.get("cvss_v4", ""), item.get("likelihood", ""),
                item.get("business_impact", ""), item.get("risk_score", ""),
                item.get("adjustment_rationale", ""), item.get("effort", ""),
                item.get("owner_suggestion", ""), item.get("status", ""),
                m.get("owasp", ""), m.get("cwe", ""), m.get("mitre_attack", ""),
                m.get("nist_csf", ""), m.get("iso27001", ""), item.get("source", ""),
            ])

    # 2. Coverage gaps markdown
    gaps_lines = ["- Static, read-only code and configuration review only; no runtime/DAST, load testing, or live cloud console access."]
    unassessed_list = [d for d, s in domain_scores.items() if s == "Not assessed"]
    if unassessed_list:
        gaps_lines.append(f"- **Unassessed Domains:** {', '.join(unassessed_list)}")
    if gaps_data:
        gaps_lines.append("- **Missing or Failed Scanners:**")
        for g in gaps_data:
            gaps_lines.append(f"  - `{g.get('tool')}` ({g.get('reason')}) — install/fix: `{g.get('install')}`")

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
        asks.append(f"Allocate immediate engineering sprint capacity to remediate {len(crit_high)} Critical/High finding(s).")
    if gaps_data or unassessed_list:
        asks.append("Approve installation of missing security scanners and scoping for unassessed domains/runtime pentesting.")
    if not asks:
        asks.append("Maintain current secure SDLC controls and schedule periodic regression audits.")

    # 5. Assemble Report
    lines = [
        f"# CISO Security Audit Report — {product_name}",
        f"**Date:** {today} | **Classification:** Confidential | **Overall Risk Rating:** **{overall}**",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        f"- **Overall Risk Rating:** **{overall}** ({len(findings)} total findings)",
        "- **Top Risks (Business Language):**",
    ]
    if findings:
        for idx, item in enumerate(findings[:5], 1):
            stmt = item.get("business_impact_statement") or "Potential confidentiality, integrity, or availability exposure."
            lines.append(f"  {idx}. **{item.get('title')}** ({item.get('severity')}): {stmt}")
    else:
        lines.append("  - Zero findings were recorded; see Coverage Gaps below before interpreting this as low risk.")

    lines.append("- **Key Strengths:** " + ("; ".join(key_strengths) if key_strengths else "None explicitly verified in this pass."))
    lines.append("- **What We Need from Leadership:**")
    for a in asks:
        lines.append(f"  - {a}")

    lines.extend([
        "",
        "## 2. Scope, Methodology & Coverage Gaps",
        "- **Target:** `" + str(stack_data.get("target", product_name)) + "`",
        "- **Detected Stack:** Languages: " + (", ".join(stack_data.get("languages", [])) or "N/A") +
        " | Cloud/IaC: " + (", ".join(stack_data.get("cloud_iac", [])) or "None") +
        " | AI/LLM: " + ("Yes" if stack_data.get("ai_llm_detected") else "No"),
        *gaps_lines,
        "",
        "## 3. Risk Heatmap (Likelihood × Business Impact)",
        *heatmap_lines,
        "",
        "## 4. Security Posture Scorecard",
        "| Domain | Score | Justification |",
        "|---|---|---|",
    ])
    for d in DOMAINS:
        lines.append(f"| {_md_cell(d)} | {_md_cell(domain_scores[d])} | {_md_cell(domain_justs[d])} |")

    lines.extend(["", "## 5. Detailed Findings (Ordered by Risk Score)", ""])
    if not findings:
        lines.append("_No findings recorded._\n")
    for item in findings:
        m = item.get("mappings", {})
        lines.extend([
            f"### {item.get('id')} — {item.get('title')} ({item.get('severity')}, Risk Score: {item.get('risk_score')})",
            f"- **Domain:** {item.get('domain')} | **CVSS v4.0:** {item.get('cvss_v4') or 'N/A'} | **Likelihood:** {item.get('likelihood')}/5 | **Business Impact:** {item.get('business_impact')}/5",
            f"- **Status:** {item.get('status')} | **Source:** {item.get('source')} | **Owner:** {item.get('owner_suggestion')} | **Effort:** {item.get('effort')}",
        ])
        if item.get("adjustment_rationale"):
            lines.append(f"- **Score Rationale:** {item.get('adjustment_rationale')}")
        lines.append("- **Evidence:**")
        for ev in item.get("evidence", []):
            lines.append(f"  - `{ev.get('file', '')}:{ev.get('line', 0)}` — `{redact_text(ev.get('snippet_redacted', ''))}`")
        lines.extend([
            f"- **Attack Scenario:** {item.get('attack_scenario') or 'See domain reference.'}",
            f"- **Business Impact:** {item.get('business_impact_statement') or 'Potential confidentiality, integrity, or availability impact.'}",
            f"- **Remediation:** {item.get('remediation') or 'Apply least-privilege and secure-coding controls.'}",
            f"- **Mappings:** OWASP: `{m.get('owasp') or 'N/A'}` | CWE: `{m.get('cwe') or 'N/A'}` | MITRE ATT&CK: `{m.get('mitre_attack') or 'N/A'}` | NIST CSF: `{m.get('nist_csf') or 'N/A'}` | ISO 27001: `{m.get('iso27001') or 'N/A'}`",
            "",
        ])

    lines.extend(["## 6. Attack-Path Narratives", *_derive_attack_paths(findings, explicit_paths), ""])

    lines.extend([
        "## 7. Compliance Mapping Table",
        "| Framework / Control | Status | Gap Summary | Finding IDs |",
        "|---|---|---|---|",
    ])
    if findings:
        for item in findings:
            m = item.get("mappings", {})
            ctrl = " / ".join(x for x in (m.get("nist_csf"), m.get("iso27001"), m.get("owasp")) if x) or "General Security"
            lines.append(f"| {_md_cell(ctrl)} | Gap | {_md_cell(item.get('title'))} | {_md_cell(item.get('id'))} |")
    else:
        lines.append("| Assessment Coverage | Incomplete | No findings recorded; verify unassessed domains | — |")

    # 8. Dynamic MITRE ATT&CK Coverage
    lines.extend([
        "",
        "## 8. MITRE ATT&CK Coverage Summary",
        "| Tactic | Observed Exposure (Finding IDs) | Detection / Defense Status |",
        "|---|---|---|",
    ])
    tactic_hits: dict[str, list[str]] = {}
    for item in findings:
        raw_t = item.get("mappings", {}).get("mitre_attack", "")
        for tok in [t.strip() for t in raw_t.split(",") if t.strip()]:
            tactic = MITRE_TACTIC_MAP.get(tok.split(".")[0], f"Technique {tok}")
            tactic_hits.setdefault(tactic, []).append(item["id"])
    blue_status = "Assessed (see BlueTeam scorecard)" if "BlueTeam" in assessed else "Not assessed (static code review only)"
    if tactic_hits:
        for tac, fids in tactic_hits.items():
            lines.append(f"| {_md_cell(tac)} | {_md_cell(', '.join(fids))} | {_md_cell(blue_status)} |")
    else:
        lines.append(f"| General | None mapped | {_md_cell(blue_status)} |")

    lines.extend([
        "",
        "## 9. Remediation Roadmap",
        "- **0–30 Days (Critical Fixes & Quick Wins):** " + (", ".join(f["id"] for f in findings if int(f.get("risk_score", 0)) >= 12) or "None identified"),
        "- **31–90 Days (Medium Priorities):** " + (", ".join(f["id"] for f in findings if 6 <= int(f.get("risk_score", 0)) < 12) or "None identified"),
        "- **90+ Days (Low / Strategic Initiatives):** " + (", ".join(f["id"] for f in findings if int(f.get("risk_score", 0)) < 6) or "Address coverage gaps & continuous security automation"),
        "",
        "## 10. Appendix — Scanners, Versions & Commands Run",
        "| Tool | Status | Version | Exit Code | Command |",
        "|---|---|---|---|---|",
    ])
    if scanners_data:
        for s in scanners_data:
            lines.append(
                f"| {_md_cell(s.get('tool'))} | {_md_cell(s.get('status'))} | {_md_cell(s.get('version'))} | "
                f"{_md_cell(s.get('exit_code'))} | {_md_cell(s.get('command'))} |"
            )
    else:
        lines.append("| None | Not run | — | — | Run `run_scanners.sh` to populate tool telemetry |")
    lines.extend(["", f"- **Raw Output Location:** `{raw_dir}`", f"- **Risk Register CSV:** `{csv_file}`"])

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
