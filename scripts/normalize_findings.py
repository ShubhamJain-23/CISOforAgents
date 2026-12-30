#!/usr/bin/env python3
"""Merge raw scanner outputs and manual findings into <out-dir>/findings.json with CVSS v4.0, non-destructive deduplication, and redaction."""

import argparse
import datetime
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
SKILL_DIR = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))
from redact import redact_text  # noqa: E402
from risk_engine import calculate_cvss4, compute_business_risk, default_vector_for_cwe  # noqa: E402

MAPPINGS_FILE = SKILL_DIR / "references" / "framework_mappings.json"


def _load_json(path: Path, default=None):
    if not path.exists() or path.stat().st_size == 0:
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return default


def _norm_sev(raw: str) -> str:
    r = (raw or "Medium").strip().lower()
    if r in {"critical", "crit"}:
        return "Critical"
    if r in {"high", "error", "err"}:
        return "High"
    if r in {"medium", "med", "moderate", "warning", "warn"}:
        return "Medium"
    if r in {"low"}:
        return "Low"
    if r in {"info", "informational", "style", "note"}:
        return "Info"
    return "Medium"


def _apply_registry_mappings(cwe: str, existing_mappings: dict, mappings_db: dict) -> dict:
    cwe_entry = mappings_db.get("cwe_mappings", {}).get(cwe, {})
    m = dict(existing_mappings)
    if cwe_entry:
        if not m.get("owasp"):
            ow = cwe_entry.get("owasp_web") or cwe_entry.get("owasp_llm") or {}
            m["owasp"] = ow.get("id", "")
        if not m.get("mitre_attack"):
            ma = cwe_entry.get("mitre_attack") or cwe_entry.get("mitre_atlas") or {}
            m["mitre_attack"] = ma.get("id", "")
        if not m.get("nist_csf"):
            m["nist_csf"] = cwe_entry.get("nist_csf", {}).get("id", "")
        if not m.get("iso27001"):
            m["iso27001"] = cwe_entry.get("iso27001", {}).get("id", "")
        m["mapping_confidence"] = (cwe_entry.get("owasp_web") or cwe_entry.get("owasp_llm") or {}).get("confidence", "Medium")
        m["mapping_rationale"] = (cwe_entry.get("owasp_web") or cwe_entry.get("owasp_llm") or {}).get("rationale", "")
    else:
        m.setdefault("mapping_confidence", "Low" if any(m.values()) else "Unmapped")
        m.setdefault("mapping_rationale", "No centralized CWE registry match; requires Compliance verification.")
    return m


def _make_finding(
    title: str,
    domain: str,
    raw_severity: str,
    file_path: str,
    line: int,
    snippet: str,
    source: str,
    rule_id: str = "",
    cwe: str = "",
    owasp: str = "",
    mitre: str = "",
    nist: str = "",
    iso: str = "",
    remediation: str = "",
    business_impact_stmt: str = "",
    attack_scenario: str = "",
    mappings_db: dict | None = None,
) -> dict:
    vector = default_vector_for_cwe(cwe, domain)
    calc = calculate_cvss4(vector)
    cvss_score, sev = calc if calc else (5.0, _norm_sev(raw_severity))
    exploitability = {
        "reachability": "unverified",
        "exposure": "unknown",
        "preconditions": "Static pattern detected; verify reachability and auth prerequisites.",
        "compensating_controls": [],
    }
    biz = compute_business_risk(cvss_score, exploitability, {})
    merged_map = _apply_registry_mappings(
        cwe,
        {"owasp": owasp, "cwe": cwe, "mitre_attack": mitre, "nist_csf": nist, "iso27001": iso},
        mappings_db or {},
    )
    return {
        "id": "",
        "title": redact_text(title),
        "domain": domain,
        "severity": sev,
        "cvss_v4_vector": vector,
        "cvss_v4": str(cvss_score),
        "exploitability": exploitability,
        "likelihood": biz["likelihood"],
        "business_impact": biz["business_impact"],
        "risk_score": biz["risk_score"],
        "adjustment_rationale": "Computed from initial CVSS v4.0 vector hypothesis; adjust exposure & asset criticality in verification.",
        "rule_id": rule_id or cwe or title.lower()[:40],
        "sink_signature": redact_text(snippet).strip()[:80],
        "evidence": [{"file": str(file_path).replace("\\", "/"), "line": int(line or 0), "snippet_redacted": redact_text(snippet)[:200]}],
        "attack_scenario": redact_text(attack_scenario),
        "business_impact_statement": redact_text(business_impact_stmt),
        "remediation": redact_text(remediation),
        "remediation_status": "Open",
        "effort": "S" if sev in {"Critical", "High"} else "M",
        "owner_suggestion": "Security / Engineering",
        "mappings": merged_map,
        "status": "Observed",
        "source": source,
    }


def _parse_all_scanners(raw_dir: Path, mappings_db: dict) -> tuple[list[dict], set[str]]:
    out: list[dict] = []
    parsed_files: set[str] = set()

    # Semgrep
    if (d := _load_json(raw_dir / "semgrep.json")):
        parsed_files.add("semgrep.json")
        for r in d.get("results", []):
            meta = r.get("extra", {}).get("metadata", {})
            cwe_raw = meta.get("cwe", [""])[0] if isinstance(meta.get("cwe"), list) else str(meta.get("cwe", ""))
            cwe = cwe_raw.split(":")[0].strip()
            chk = r.get("check_id", "Semgrep finding")
            domain = "SupplyChain" if "secret" in chk.lower() else "AppSec"
            out.append(_make_finding(
                chk, domain, r.get("extra", {}).get("severity", "MEDIUM"),
                r.get("path", ""), r.get("start", {}).get("line", 0),
                r.get("extra", {}).get("lines", ""), "semgrep",
                rule_id=chk, cwe=cwe, mappings_db=mappings_db,
            ))

    # Bandit
    if (d := _load_json(raw_dir / "bandit.json")):
        parsed_files.add("bandit.json")
        for r in d.get("results", []):
            cwe = f"CWE-{r['issue_cwe']['id']}" if isinstance(r.get("issue_cwe"), dict) and r["issue_cwe"].get("id") else ""
            out.append(_make_finding(
                f"{r.get('test_id', '')}: {r.get('issue_text', 'Bandit issue')}", "AppSec",
                r.get("issue_severity", "MEDIUM"), r.get("filename", ""),
                r.get("line_number", 0), r.get("code", ""), "bandit",
                rule_id=r.get("test_id", "bandit"), cwe=cwe, mappings_db=mappings_db,
            ))

    # Gosec (supports monorepo gosec_*.json)
    for gf in sorted(raw_dir.glob("gosec*.json")):
        if (d := _load_json(gf)):
            parsed_files.add(gf.name)
            for r in d.get("Issues", []):
                cwe = f"CWE-{r['cwe']['id']}" if isinstance(r.get("cwe"), dict) and r["cwe"].get("id") else ""
                line_num = int(str(r.get("line", "0")).split("-")[0] or 0)
                out.append(_make_finding(
                    f"{r.get('rule_id', '')}: {r.get('details', 'Gosec issue')}", "AppSec",
                    r.get("severity", "MEDIUM"), r.get("file", ""), line_num,
                    r.get("code", ""), "gosec", rule_id=r.get("rule_id", "gosec"), cwe=cwe, mappings_db=mappings_db,
                ))

    # Brakeman
    if (d := _load_json(raw_dir / "brakeman.json")):
        parsed_files.add("brakeman.json")
        for r in d.get("warnings", []):
            sev = "High" if r.get("confidence") == "High" else "Medium"
            out.append(_make_finding(
                r.get("warning_type", "Brakeman warning"), "AppSec", sev,
                r.get("file", ""), r.get("line", 0), r.get("code", "") or r.get("message", ""),
                "brakeman", rule_id=r.get("warning_type", "brakeman"), mappings_db=mappings_db,
            ))

    # Gitleaks
    if isinstance((d := _load_json(raw_dir / "gitleaks.json")), list):
        parsed_files.add("gitleaks.json")
        for r in d:
            out.append(_make_finding(
                f"Hardcoded Secret ({r.get('RuleID', 'secret')})", "SupplyChain", "Critical",
                r.get("File", ""), r.get("StartLine", 0), r.get("Match", "") or r.get("Secret", ""),
                "gitleaks", rule_id=r.get("RuleID", "gitleaks"), cwe="CWE-798",
                remediation="Revoke and rotate the exposed credential immediately; move to a secrets manager.",
                business_impact_stmt="Unauthorized access to cloud, API, or database resources.",
                mappings_db=mappings_db,
            ))

    # Trufflehog (JSON or NDJSON)
    tp = raw_dir / "trufflehog.json"
    if tp.exists() and tp.stat().st_size > 0:
        parsed_files.add("trufflehog.json")
        text = tp.read_text(encoding="utf-8", errors="ignore").strip()
        items = []
        try:
            p = json.loads(text)
            items = p if isinstance(p, list) else [p]
        except json.JSONDecodeError:
            for ln in text.splitlines():
                if ln.strip():
                    try:
                        items.append(json.loads(ln))
                    except json.JSONDecodeError:
                        pass
        for r in items:
            fs = r.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
            out.append(_make_finding(
                f"Exposed Secret ({r.get('DetectorName', 'trufflehog')})", "SupplyChain",
                "Critical" if r.get("Verified") else "High",
                fs.get("file", ""), fs.get("line", 0), r.get("Raw", ""), "trufflehog",
                rule_id=r.get("DetectorName", "trufflehog"), cwe="CWE-798", mappings_db=mappings_db,
            ))

    # OSV-Scanner
    if (d := _load_json(raw_dir / "osv.json")):
        parsed_files.add("osv.json")
        for res in d.get("results", []):
            src = res.get("source", {}).get("path", "")
            for pkg in res.get("packages", []):
                pname = pkg.get("package", {}).get("name", "pkg")
                pver = pkg.get("package", {}).get("version", "")
                for v in pkg.get("vulnerabilities", []):
                    vid = v.get("id", "OSV")
                    out.append(_make_finding(
                        f"Vulnerable dependency {pname}@{pver} ({vid})", "SupplyChain", "High",
                        src, 0, v.get("summary", vid), "osv-scanner",
                        rule_id=f"{pname}:{vid}", cwe="CWE-1395",
                        remediation=f"Upgrade {pname} to a patched release.", mappings_db=mappings_db,
                    ))

    # pip-audit (supports single or aggregated multi-manifest list)
    for pf in sorted(raw_dir.glob("pip_audit*.json")):
        if (d := _load_json(pf)):
            parsed_files.add(pf.name)
            blocks = d if isinstance(d, list) else [d]
            for blk in blocks:
                manifest = blk.get("manifest", "requirements.txt") if isinstance(blk, dict) else "requirements.txt"
                deps = blk.get("dependencies", []) if isinstance(blk, dict) else []
                for dep in deps:
                    for v in dep.get("vulns", []):
                        vid = v.get("id", "PYSEC")
                        fix = ", ".join(v.get("fix_versions", []))
                        out.append(_make_finding(
                            f"Python dependency vulnerability: {dep.get('name')}=={dep.get('version')} ({vid})",
                            "SupplyChain", "High", manifest, 0, v.get("description", vid), "pip-audit",
                            rule_id=f"{dep.get('name')}:{vid}", cwe="CWE-1395",
                            remediation=f"Upgrade {dep.get('name')} to {fix or 'a patched version'}.",
                            mappings_db=mappings_db,
                        ))

    # npm / yarn / pnpm audit (supports multi-manifest)
    for jf in sorted(raw_dir.glob("*_audit*.json")):
        if jf.name.startswith("pip_audit"):
            continue
        parsed_files.add(jf.name)
        if (d := _load_json(jf)) and isinstance(d, dict):
            manifest = d.get("_manifest", "package-lock.json")
            for pkg, info in d.get("vulnerabilities", {}).items():
                out.append(_make_finding(
                    f"JS dependency vulnerability in {pkg}", "SupplyChain", info.get("severity", "moderate"),
                    manifest, 0, str(info.get("range", "")), "npm-audit",
                    rule_id=f"npm:{pkg}", cwe="CWE-1395",
                    remediation=f"Upgrade {pkg} to a patched release via npm update / npm audit fix.",
                    business_impact_stmt=f"Known vulnerability in transitive/direct npm dependency '{pkg}'.",
                    attack_scenario=f"Exploitable if vulnerable code path in {pkg} is reachable at runtime.",
                    mappings_db=mappings_db,
                ))
            for adv in d.get("advisories", {}).values():
                out.append(_make_finding(
                    f"pnpm dependency vulnerability in {adv.get('module_name')}: {adv.get('title')}",
                    "SupplyChain", adv.get("severity", "moderate"), manifest, 0,
                    adv.get("patched_versions", ""), "pnpm-audit",
                    rule_id=f"pnpm:{adv.get('module_name')}", cwe="CWE-1395", mappings_db=mappings_db,
                ))

    # Trivy
    if (d := _load_json(raw_dir / "trivy_fs.json")):
        parsed_files.add("trivy_fs.json")
        for res in d.get("Results", []):
            target = res.get("Target", "")
            for v in res.get("Vulnerabilities", []) or []:
                out.append(_make_finding(
                    f"{v.get('PkgName')} {v.get('VulnerabilityID')}: {v.get('Title', '')}",
                    "SupplyChain", v.get("Severity", "MEDIUM"), target, 0,
                    v.get("FixedVersion", ""), "trivy",
                    rule_id=f"{v.get('PkgName')}:{v.get('VulnerabilityID')}", cwe="CWE-1395", mappings_db=mappings_db,
                ))
            for m in res.get("Misconfigurations", []) or []:
                out.append(_make_finding(
                    f"{m.get('ID')}: {m.get('Title', 'IaC Misconfiguration')}",
                    "Cloud", m.get("Severity", "MEDIUM"), target,
                    m.get("CauseMetadata", {}).get("StartLine", 0), m.get("Message", ""),
                    "trivy", rule_id=m.get("ID", "trivy-misconfig"), cwe="CWE-284",
                    remediation=m.get("Resolution", ""), mappings_db=mappings_db,
                ))
            for s in res.get("Secrets", []) or []:
                out.append(_make_finding(
                    f"Exposed Secret ({s.get('RuleID', 'secret')})", "SupplyChain",
                    s.get("Severity", "HIGH"), target, s.get("StartLine", 0),
                    s.get("Match", ""), "trivy", rule_id=s.get("RuleID", "trivy-secret"),
                    cwe="CWE-798", mappings_db=mappings_db,
                ))

    # Checkov
    if (d := _load_json(raw_dir / "checkov.json")):
        parsed_files.add("checkov.json")
        for b in (d if isinstance(d, list) else [d]):
            for r in b.get("results", {}).get("failed_checks", []):
                lines = r.get("file_line_range", [0])
                out.append(_make_finding(
                    f"{r.get('check_id')}: {r.get('check_name')}", "Cloud",
                    r.get("severity") or "High", r.get("file_path", "").lstrip("/"),
                    lines[0] if lines else 0, r.get("resource", ""), "checkov",
                    rule_id=r.get("check_id", "checkov"), cwe="CWE-284",
                    remediation=r.get("guideline", ""), mappings_db=mappings_db,
                ))

    # Hadolint
    if isinstance((d := _load_json(raw_dir / "hadolint.json")), list):
        parsed_files.add("hadolint.json")
        for r in d:
            out.append(_make_finding(
                f"{r.get('code')}: {r.get('message')}", "Cloud", r.get("level", "warning"),
                r.get("file", "Dockerfile"), r.get("line", 0), r.get("message", ""),
                "hadolint", rule_id=r.get("code", "hadolint"), mappings_db=mappings_db,
            ))

    # Zizmor / Actionlint
    if isinstance((d := _load_json(raw_dir / "zizmor.json")), list):
        parsed_files.add("zizmor.json")
        for r in d:
            loc = r.get("locations", [{}])[0] if r.get("locations") else {}
            sym = loc.get("symbolic", {})
            out.append(_make_finding(
                f"CI/CD: {r.get('ident')} — {r.get('desc', '')}", "SupplyChain",
                r.get("determinations", {}).get("severity", "Medium"),
                sym.get("key", {}).get("Local", {}).get("given_path", ".github/workflows"),
                sym.get("location", {}).get("start_point", {}).get("row", 0),
                r.get("desc", ""), "zizmor", rule_id=r.get("ident", "zizmor"),
                cwe="CWE-1395", mappings_db=mappings_db,
            ))
    if isinstance((d := _load_json(raw_dir / "actionlint.json")), list):
        parsed_files.add("actionlint.json")
        for r in d:
            out.append(_make_finding(
                f"GitHub Actions: {r.get('kind')} — {r.get('message')}", "SupplyChain", "Medium",
                r.get("filepath", ".github/workflows"), r.get("line", 0), r.get("message", ""),
                "actionlint", rule_id=r.get("kind", "actionlint"), mappings_db=mappings_db,
            ))

    return out, parsed_files


def normalize(out_dir: Path, manual_file: Path | None = None) -> dict:
    raw_dir = out_dir / "raw"
    mappings_db = _load_json(MAPPINGS_FILE, {}) or {}
    findings: list[dict] = []
    metadata = {
        "product_name": "Audited Target",
        "assessment_modes": {"Static": "Performed", "Dynamic": "Not Performed", "Infrastructure": "Not Performed", "AI Security": "Not Performed", "Governance": "Not Performed"},
        "assessed_domains": [],
        "not_applicable_domains": [],
        "key_strengths": [],
        "attack_paths": [],
    }

    def add_or_dedup(f: dict):
        for ev in f.get("evidence", []):
            ev["file"] = str(ev.get("file", "")).replace("\\", "/")
            ev["snippet_redacted"] = redact_text(ev.get("snippet_redacted", ""))
        f["title"] = redact_text(f.get("title", ""))

        ev0 = f["evidence"][0] if f.get("evidence") else {"file": "", "line": 0}
        f_file = ev0.get("file", "")
        f_line = int(ev0.get("line", 0) or 0)
        f_cwe = f.get("mappings", {}).get("cwe", "")
        f_sink = f.get("sink_signature") or ev0.get("snippet_redacted", "")[:60]

        for existing in findings:
            ex_ev = existing["evidence"][0] if existing.get("evidence") else {"file": "", "line": 0}
            ex_cwe = existing.get("mappings", {}).get("cwe", "")
            ex_line = int(ex_ev.get("line", 0) or 0)
            ex_sink = existing.get("sink_signature") or ex_ev.get("snippet_redacted", "")[:60]

            # Non-destructive deduplication:
            # - For line 0 (package/manifest-level SCA findings), require exact rule_id match so distinct packages never merge.
            # - For line > 0, merge if same file, same CWE/rule, AND (same exact line OR identical sink within +-3 lines).
            if f_line == 0 or ex_line == 0:
                same_location = (ex_line == f_line) and (f.get("rule_id") == existing.get("rule_id"))
            else:
                same_location = (ex_line == f_line) or (abs(ex_line - f_line) <= 3 and ex_sink == f_sink)
            same_weakness = (f_cwe and ex_cwe and f_cwe == ex_cwe) or (f.get("rule_id") == existing.get("rule_id"))
            if ex_ev.get("file") == f_file and same_location and same_weakness:
                if f.get("source") and f["source"] not in existing.get("source", ""):
                    existing["source"] = f"{existing['source']}, {f['source']}"
                # Preserve highest CVSS score rather than keeping whichever ran first
                if float(f.get("cvss_v4") or 0) > float(existing.get("cvss_v4") or 0):
                    for k in ("severity", "cvss_v4", "cvss_v4_vector", "likelihood", "business_impact", "risk_score"):
                        if f.get(k) is not None:
                            existing[k] = f[k]
                for extra_ev in f.get("evidence", []):
                    if extra_ev not in existing["evidence"]:
                        existing["evidence"].append(extra_ev)
                return
        findings.append(f)

    def _ingest_payload(mdata):
        if isinstance(mdata, dict):
            for k in metadata:
                if k in mdata and mdata[k]:
                    metadata[k] = mdata[k]
            items = mdata.get("findings", [])
        elif isinstance(mdata, list):
            items = mdata
        else:
            items = []
        for item in items:
            if item.get("cvss_v4_vector"):
                calc = calculate_cvss4(item["cvss_v4_vector"])
                if calc:
                    item["cvss_v4"], item["severity"] = str(calc[0]), calc[1]
            lik = int(item.get("likelihood", 3))
            imp = int(item.get("business_impact", 3))
            item.setdefault("risk_score", lik * imp)
            item.setdefault("remediation_status", "Open")
            item.setdefault("exploitability", {
                "reachability": "unverified",
                "exposure": "unknown",
                "preconditions": item.get("attack_scenario", ""),
            })
            cwe = item.get("mappings", {}).get("cwe", "")
            item["mappings"] = _apply_registry_mappings(cwe, item.get("mappings", {}), mappings_db)
            add_or_dedup(item)

    builtin_file = out_dir / "builtin_findings.json"
    if builtin_file.exists():
        _ingest_payload(_load_json(builtin_file))

    if manual_file and manual_file.exists():
        _ingest_payload(_load_json(manual_file))

    parsed_files: set[str] = set()
    if raw_dir.exists():
        scanner_findings, parsed_files = _parse_all_scanners(raw_dir, mappings_db)
        for f in scanner_findings:
            add_or_dedup(f)

        # Update 4-stage scanner lifecycle in scanner_status.json
        status_file = raw_dir / "scanner_status.json"
        if status_file.exists() and (sdata := _load_json(status_file)):
            for s in sdata.get("scanners", []):
                if s.get("status") == "ok" and s.get("output_file") in parsed_files:
                    s["lifecycle_stage"] = "coverage_verified" if s.get("coverage_verified") else "parsed"
            status_file.write_text(json.dumps(sdata, indent=2), encoding="utf-8")

    year = datetime.date.today().year
    for idx, f in enumerate(findings, 1):
        f["id"] = f"CISO-{year}-{idx:03d}"

    payload = {**metadata, "findings": findings}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / ".gitignore").write_text("*\n", encoding="utf-8")
    (out_dir / "findings.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def main():
    parser = argparse.ArgumentParser(description="Normalize scanner + manual findings into findings.json.")
    parser.add_argument("--out-dir", default="audit-output", help="Audit output directory")
    parser.add_argument("--manual", default=None, help="Path to manual_findings.json")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    manual = Path(args.manual) if args.manual else (out_dir / "manual_findings.json" if (out_dir / "manual_findings.json").exists() else None)
    res = normalize(out_dir, manual)
    print(f"Normalized {len(res['findings'])} findings to {out_dir / 'findings.json'}")


if __name__ == "__main__":
    main()
