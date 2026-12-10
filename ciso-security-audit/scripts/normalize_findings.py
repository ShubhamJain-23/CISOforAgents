#!/usr/bin/env python3
"""Merge raw scanner outputs and manual findings into <out-dir>/findings.json with redaction and ±3-line deduplication."""

import argparse
import datetime
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from redact import redact_text  # noqa: E402

SEV_DEFAULTS = {
    "Critical": (5, 5, "9.3", "S"),
    "High": (4, 4, "7.5", "M"),
    "Medium": (3, 3, "5.3", "M"),
    "Low": (2, 2, "3.1", "L"),
    "Info": (1, 1, "0.0", "L"),
}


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


def _make_finding(
    title: str,
    domain: str,
    severity: str,
    file_path: str,
    line: int,
    snippet: str,
    source: str,
    cwe: str = "",
    owasp: str = "",
    mitre: str = "",
    nist: str = "",
    iso: str = "",
    remediation: str = "",
    business_impact_stmt: str = "",
    attack_scenario: str = "",
    category: str = "",
) -> dict:
    sev = _norm_sev(severity)
    lik, imp, cvss, effort = SEV_DEFAULTS[sev]
    return {
        "id": "",
        "title": redact_text(title),
        "domain": domain,
        "severity": sev,
        "cvss_v4": cvss,
        "likelihood": lik,
        "business_impact": imp,
        "risk_score": lik * imp,
        "adjustment_rationale": "Baseline automated scanner score; review business context in Phase 10." if sev in {"Critical", "High"} else "",
        "category": category or cwe or title.lower()[:40],
        "evidence": [{"file": str(file_path).replace("\\", "/"), "line": int(line or 0), "snippet_redacted": redact_text(snippet)[:200]}],
        "attack_scenario": redact_text(attack_scenario),
        "business_impact_statement": redact_text(business_impact_stmt),
        "remediation": redact_text(remediation),
        "effort": effort,
        "owner_suggestion": "Security / Engineering",
        "mappings": {"owasp": owasp, "cwe": cwe, "mitre_attack": mitre, "nist_csf": nist, "iso27001": iso},
        "status": "Needs validation",
        "source": source,
    }


def _load_json(path: Path):
    if not path.exists() or path.stat().st_size == 0:
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return None


def _parse_semgrep(raw_dir: Path) -> list[dict]:
    data = _load_json(raw_dir / "semgrep.json")
    if not data:
        return []
    out = []
    for r in data.get("results", []):
        meta = r.get("extra", {}).get("metadata", {})
        cwe = meta.get("cwe", [""])[0] if isinstance(meta.get("cwe"), list) else str(meta.get("cwe", ""))
        owasp = meta.get("owasp", [""])[0] if isinstance(meta.get("owasp"), list) else str(meta.get("owasp", ""))
        chk = r.get("check_id", "Semgrep finding")
        domain = "SupplyChain" if "secret" in chk.lower() else "AppSec"
        out.append(_make_finding(
            chk, domain, r.get("extra", {}).get("severity", "MEDIUM"),
            r.get("path", ""), r.get("start", {}).get("line", 0),
            r.get("extra", {}).get("lines", ""), "semgrep",
            cwe=cwe, owasp=owasp, category=cwe or chk,
        ))
    return out


def _parse_bandit(raw_dir: Path) -> list[dict]:
    data = _load_json(raw_dir / "bandit.json")
    if not data:
        return []
    out = []
    for r in data.get("results", []):
        cwe_id = f"CWE-{r['issue_cwe']['id']}" if isinstance(r.get("issue_cwe"), dict) and r["issue_cwe"].get("id") else ""
        out.append(_make_finding(
            f"{r.get('test_id', '')}: {r.get('issue_text', 'Bandit issue')}", "AppSec",
            r.get("issue_severity", "MEDIUM"), r.get("filename", ""),
            r.get("line_number", 0), r.get("code", ""), "bandit",
            cwe=cwe_id, category=cwe_id or r.get("test_id", "bandit"),
        ))
    return out


def _parse_gosec(raw_dir: Path) -> list[dict]:
    data = _load_json(raw_dir / "gosec.json")
    if not data:
        return []
    out = []
    for r in data.get("Issues", []):
        cwe_id = f"CWE-{r['cwe']['id']}" if isinstance(r.get("cwe"), dict) and r["cwe"].get("id") else ""
        line_num = int(str(r.get("line", "0")).split("-")[0] or 0)
        out.append(_make_finding(
            f"{r.get('rule_id', '')}: {r.get('details', 'Gosec issue')}", "AppSec",
            r.get("severity", "MEDIUM"), r.get("file", ""), line_num,
            r.get("code", ""), "gosec", cwe=cwe_id, category=cwe_id or r.get("rule_id", "gosec"),
        ))
    return out


def _parse_brakeman(raw_dir: Path) -> list[dict]:
    data = _load_json(raw_dir / "brakeman.json")
    if not data:
        return []
    out = []
    for r in data.get("warnings", []):
        sev = "High" if r.get("confidence") == "High" else "Medium"
        out.append(_make_finding(
            r.get("warning_type", "Brakeman warning"), "AppSec", sev,
            r.get("file", ""), r.get("line", 0), r.get("code", "") or r.get("message", ""),
            "brakeman", category=r.get("warning_type", "brakeman"),
        ))
    return out


def _parse_gitleaks(raw_dir: Path) -> list[dict]:
    data = _load_json(raw_dir / "gitleaks.json")
    if not isinstance(data, list):
        return []
    out = []
    for r in data:
        out.append(_make_finding(
            f"Hardcoded Secret ({r.get('RuleID', 'secret')})", "SupplyChain", "Critical",
            r.get("File", ""), r.get("StartLine", 0), r.get("Match", "") or r.get("Secret", ""),
            "gitleaks", cwe="CWE-798", owasp="A07:2025", mitre="T1552", nist="PR.DS", iso="A.8.12",
            remediation="Revoke and rotate the exposed credential immediately; move to a secrets manager.",
            business_impact_stmt="Unauthorized access to cloud, API, or database resources using leaked credentials.",
            category="CWE-798",
        ))
    return out


def _parse_trufflehog(raw_dir: Path) -> list[dict]:
    p = raw_dir / "trufflehog.json"
    if not p.exists() or p.stat().st_size == 0:
        return []
    text = p.read_text(encoding="utf-8", errors="ignore").strip()
    items = []
    try:
        parsed = json.loads(text)
        items = parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    out = []
    for r in items:
        fs = r.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
        sev = "Critical" if r.get("Verified") else "High"
        out.append(_make_finding(
            f"Exposed Secret ({r.get('DetectorName', 'trufflehog')})", "SupplyChain", sev,
            fs.get("file", ""), fs.get("line", 0), r.get("Raw", ""),
            "trufflehog", cwe="CWE-798", owasp="A07:2025", mitre="T1552",
            remediation="Revoke and rotate the exposed secret; remove from git history and code.",
            category="CWE-798",
        ))
    return out


def _parse_osv(raw_dir: Path) -> list[dict]:
    data = _load_json(raw_dir / "osv.json")
    if not data:
        return []
    out = []
    for res in data.get("results", []):
        src = res.get("source", {}).get("path", "")
        for pkg in res.get("packages", []):
            pname = pkg.get("package", {}).get("name", "pkg")
            pver = pkg.get("package", {}).get("version", "")
            for v in pkg.get("vulnerabilities", []):
                vid = v.get("id", "OSV")
                out.append(_make_finding(
                    f"Vulnerable dependency {pname}@{pver} ({vid})", "SupplyChain", "High",
                    src, 0, v.get("summary", vid), "osv-scanner",
                    owasp="A03:2025", cwe="CWE-1395", nist="ID.SC", iso="A.8.8",
                    remediation=f"Upgrade {pname} to a patched release.", category=f"dep:{pname}:{vid}",
                ))
    return out


def _parse_pip_audit(raw_dir: Path) -> list[dict]:
    data = _load_json(raw_dir / "pip_audit.json")
    if not data:
        return []
    deps = data.get("dependencies", []) if isinstance(data, dict) else data
    out = []
    for dep in deps:
        for v in dep.get("vulns", []):
            vid = v.get("id", "PYSEC")
            fix = ", ".join(v.get("fix_versions", []))
            out.append(_make_finding(
                f"Python dependency vulnerability: {dep.get('name')}=={dep.get('version')} ({vid})",
                "SupplyChain", "High", "requirements.txt", 0, v.get("description", vid),
                "pip-audit", owasp="A03:2025", cwe="CWE-1395",
                remediation=f"Upgrade {dep.get('name')} to {fix or 'a patched version'}.",
                category=f"dep:{dep.get('name')}:{vid}",
            ))
    return out


def _parse_js_audit(raw_dir: Path) -> list[dict]:
    out = []
    npm_data = _load_json(raw_dir / "npm_audit.json")
    if isinstance(npm_data, dict):
        for pkg, info in npm_data.get("vulnerabilities", {}).items():
            out.append(_make_finding(
                f"npm vulnerability in {pkg}", "SupplyChain", info.get("severity", "moderate"),
                "package-lock.json", 0, str(info.get("range", "")), "npm-audit",
                owasp="A03:2025", cwe="CWE-1395", category=f"dep:{pkg}",
            ))
    pnpm_data = _load_json(raw_dir / "pnpm_audit.json")
    if isinstance(pnpm_data, dict):
        for adv in pnpm_data.get("advisories", {}).values():
            out.append(_make_finding(
                f"pnpm vulnerability in {adv.get('module_name')}: {adv.get('title')}", "SupplyChain",
                adv.get("severity", "moderate"), "pnpm-lock.yaml", 0, adv.get("patched_versions", ""),
                "pnpm-audit", owasp="A03:2025", cwe="CWE-1395", category=f"dep:{adv.get('module_name')}",
            ))
    yarn_p = raw_dir / "yarn_audit.json"
    if yarn_p.exists() and yarn_p.stat().st_size > 0:
        for line in yarn_p.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                obj = json.loads(line)
                if obj.get("type") == "auditAdvisory":
                    adv = obj.get("data", {}).get("advisory", {})
                    out.append(_make_finding(
                        f"yarn vulnerability in {adv.get('module_name')}: {adv.get('title')}", "SupplyChain",
                        adv.get("severity", "moderate"), "yarn.lock", 0, adv.get("patched_versions", ""),
                        "yarn-audit", owasp="A03:2025", cwe="CWE-1395", category=f"dep:{adv.get('module_name')}",
                    ))
            except json.JSONDecodeError:
                pass
    return out


def _parse_trivy(raw_dir: Path) -> list[dict]:
    data = _load_json(raw_dir / "trivy_fs.json")
    if not data:
        return []
    out = []
    for res in data.get("Results", []):
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities", []) or []:
            out.append(_make_finding(
                f"{v.get('PkgName')} {v.get('VulnerabilityID')}: {v.get('Title', '')}",
                "SupplyChain", v.get("Severity", "MEDIUM"), target, 0,
                v.get("FixedVersion", ""), "trivy", owasp="A03:2025",
                category=f"dep:{v.get('PkgName')}:{v.get('VulnerabilityID')}",
            ))
        for m in res.get("Misconfigurations", []) or []:
            out.append(_make_finding(
                f"{m.get('ID')}: {m.get('Title', 'IaC Misconfiguration')}",
                "Cloud", m.get("Severity", "MEDIUM"), target,
                m.get("CauseMetadata", {}).get("StartLine", 0), m.get("Message", ""),
                "trivy", remediation=m.get("Resolution", ""), category=m.get("ID", "trivy-misconfig"),
            ))
        for s in res.get("Secrets", []) or []:
            out.append(_make_finding(
                f"Exposed Secret ({s.get('RuleID', 'secret')})", "SupplyChain",
                s.get("Severity", "HIGH"), target, s.get("StartLine", 0),
                s.get("Match", ""), "trivy", cwe="CWE-798", category="CWE-798",
            ))
    return out


def _parse_checkov(raw_dir: Path) -> list[dict]:
    data = _load_json(raw_dir / "checkov.json")
    if not data:
        return []
    blocks = data if isinstance(data, list) else [data]
    out = []
    for b in blocks:
        for r in b.get("results", {}).get("failed_checks", []):
            lines = r.get("file_line_range", [0])
            out.append(_make_finding(
                f"{r.get('check_id')}: {r.get('check_name')}", "Cloud",
                r.get("severity") or "High", r.get("file_path", "").lstrip("/"),
                lines[0] if lines else 0, r.get("resource", ""), "checkov",
                remediation=r.get("guideline", ""), category=r.get("check_id", "checkov"),
            ))
    return out


def _parse_hadolint(raw_dir: Path) -> list[dict]:
    data = _load_json(raw_dir / "hadolint.json")
    if not isinstance(data, list):
        return []
    out = []
    for r in data:
        out.append(_make_finding(
            f"{r.get('code')}: {r.get('message')}", "Cloud", r.get("level", "warning"),
            r.get("file", "Dockerfile"), r.get("line", 0), r.get("message", ""),
            "hadolint", category=r.get("code", "hadolint"),
        ))
    return out


def _parse_cicd(raw_dir: Path) -> list[dict]:
    out = []
    ziz = _load_json(raw_dir / "zizmor.json")
    if isinstance(ziz, list):
        for r in ziz:
            loc = r.get("locations", [{}])[0] if r.get("locations") else {}
            sym = loc.get("symbolic", {})
            out.append(_make_finding(
                f"CI/CD: {r.get('ident')} — {r.get('desc', '')}", "SupplyChain",
                r.get("determinations", {}).get("severity", "Medium"),
                sym.get("key", {}).get("Local", {}).get("given_path", ".github/workflows"),
                sym.get("location", {}).get("start_point", {}).get("row", 0),
                r.get("desc", ""), "zizmor", owasp="A03:2025", mitre="T1195", category=r.get("ident", "zizmor"),
            ))
    act = _load_json(raw_dir / "actionlint.json")
    if isinstance(act, list):
        for r in act:
            out.append(_make_finding(
                f"GitHub Actions: {r.get('kind')} — {r.get('message')}", "SupplyChain", "Medium",
                r.get("filepath", ".github/workflows"), r.get("line", 0), r.get("message", ""),
                "actionlint", owasp="A03:2025", category=r.get("kind", "actionlint"),
            ))
    return out


def normalize(out_dir: Path, manual_file: Path | None = None) -> dict:
    raw_dir = out_dir / "raw"
    findings: list[dict] = []
    metadata = {
        "product_name": "Audited Target",
        "assessed_domains": [],
        "not_applicable_domains": [],
        "key_strengths": [],
        "attack_paths": [],
    }

    def add_or_dedup(f: dict):
        # Ensure all fields are redacted
        for ev in f.get("evidence", []):
            ev["file"] = str(ev.get("file", "")).replace("\\", "/")
            ev["snippet_redacted"] = redact_text(ev.get("snippet_redacted", ""))
        f["title"] = redact_text(f.get("title", ""))

        ev0 = f["evidence"][0] if f.get("evidence") else {"file": "", "line": 0}
        f_file = ev0.get("file", "")
        f_line = int(ev0.get("line", 0) or 0)
        f_cat = f.get("category") or f.get("mappings", {}).get("cwe") or f.get("title", "").lower()

        for existing in findings:
            ex_ev = existing["evidence"][0] if existing.get("evidence") else {"file": "", "line": 0}
            ex_cat = existing.get("category") or existing.get("mappings", {}).get("cwe") or existing.get("title", "").lower()
            if ex_ev.get("file") == f_file and ex_cat == f_cat and abs(int(ex_ev.get("line", 0) or 0) - f_line) <= 3:
                if f.get("source") and f["source"] not in existing.get("source", ""):
                    existing["source"] = f"{existing['source']}, {f['source']}"
                for extra_ev in f.get("evidence", []):
                    if extra_ev not in existing["evidence"]:
                        existing["evidence"].append(extra_ev)
                return
        findings.append(f)

    if manual_file and manual_file.exists():
        mdata = _load_json(manual_file)
        if isinstance(mdata, dict):
            for k in metadata:
                if k in mdata:
                    metadata[k] = mdata[k]
            items = mdata.get("findings", [])
        elif isinstance(mdata, list):
            items = mdata
        else:
            items = []
        for item in items:
            lik = int(item.get("likelihood", 3))
            imp = int(item.get("business_impact", 3))
            item.setdefault("risk_score", lik * imp)
            item.setdefault("category", item.get("mappings", {}).get("cwe") or item.get("title", "").lower())
            add_or_dedup(item)

    if raw_dir.exists():
        for parser in (
            _parse_semgrep, _parse_bandit, _parse_gosec, _parse_brakeman,
            _parse_gitleaks, _parse_trufflehog, _parse_osv, _parse_pip_audit,
            _parse_js_audit, _parse_trivy, _parse_checkov, _parse_hadolint, _parse_cicd,
        ):
            for f in parser(raw_dir):
                add_or_dedup(f)

    year = datetime.date.today().year
    for idx, f in enumerate(findings, 1):
        f["id"] = f"CISO-{year}-{idx:03d}"

    payload = {**metadata, "findings": findings}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / ".gitignore").write_text("*\n", encoding="utf-8")
    out_file = out_dir / "findings.json"
    out_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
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
