#!/usr/bin/env python3
"""Independent Verification Engine: enforces the 7-point evidence contract on findings and attack paths."""

import argparse
import json
import re
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
SKILL_DIR = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))
from risk_engine import calculate_cvss4  # noqa: E402

MAPPINGS_FILE = SKILL_DIR / "references" / "framework_mappings.json"
VALID_STATUSES = {"Observed", "Confirmed", "Likely", "Needs validation", "False positive", "Accepted risk"}


def _load_json(path: Path, default):
    if not path.exists() or path.stat().st_size == 0:
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return default


def _snippet_matches_file(lines: list[str], line_num: int, snippet: str) -> bool:
    if not snippet or not lines:
        return False
    # Strip redaction masks like "AKIA**** (AWS Access Key)" down to the unmasked token prefix
    cleaned = re.sub(r"\*{4}\s*\([^)]+\)", "", snippet).strip()
    tokens = [t for t in re.split(r"\s+", cleaned) if len(t) >= 4]
    if not tokens:
        return True
    start = max(0, line_num - 6)
    end = min(len(lines), line_num + 5)
    window = "\n".join(lines[start:end])
    return any(tok in window for tok in tokens[:4])


def verify(out_dir: Path, target_dir: Path) -> dict:
    findings_file = out_dir / "findings.json"
    if not findings_file.exists():
        raise FileNotFoundError(f"{findings_file} not found")

    payload = _load_json(findings_file, {})
    mappings_db = _load_json(MAPPINGS_FILE, {})
    valid_prefixes = mappings_db.get("valid_prefixes", {})
    findings = payload.get("findings", [])

    confirmed_ids = set()
    summary = {"total": len(findings), "confirmed": 0, "downgraded": 0, "valid_mappings": 0, "invalid_mappings": 0}

    for f in findings:
        issues = []
        status = f.get("status", "Needs validation")
        if status not in VALID_STATUSES:
            issues.append(f"Invalid status '{status}' reset to 'Needs validation'")
            status = "Needs validation"

        # 1-3: File, line, and snippet verification
        ev_list = f.get("evidence", [])
        file_ok = False
        line_ok = False
        snippet_ok = False

        if not ev_list:
            issues.append("No evidence items provided")
        else:
            for ev in ev_list:
                rel = str(ev.get("file", "")).lstrip("/")
                line_num = int(ev.get("line", 0) or 0)
                if not rel or rel.lower() in {"n/a", "policy", "process"}:
                    continue
                candidate = target_dir / rel
                if candidate.is_file():
                    file_ok = True
                    content_lines = candidate.read_text(encoding="utf-8", errors="ignore").splitlines()
                    if line_num == 0 or (1 <= line_num <= len(content_lines)):
                        line_ok = True
                        if line_num == 0 or _snippet_matches_file(content_lines, line_num, ev.get("snippet_redacted", "")):
                            snippet_ok = True
                        else:
                            issues.append(f"Snippet does not match {rel}:{line_num}")
                    else:
                        issues.append(f"Line {line_num} out of bounds for {rel} (max {len(content_lines)})")
                else:
                    issues.append(f"Referenced file not found: {rel}")

        # 4: CVSS vector check
        vec = f.get("cvss_v4_vector", "")
        cvss_valid = False

        if vec:
            calc = calculate_cvss4(vec)
            if calc:
                f["cvss_v4"], f["severity"] = str(calc[0]), calc[1]
                cvss_valid = True
            else:
                issues.append(f"Invalid CVSS v4.0 vector: {vec}")
        else:
            issues.append("Missing cvss_v4_vector (technical severity unverified)")

        # 5: Preconditions & reachability check
        exp = f.get("exploitability", {})
        preconds = bool(exp.get("preconditions"))
        reachability = exp.get("reachability", "unverified")
        if not preconds:
            issues.append("Missing exploitability.preconditions")

        # 6: Framework mapping validation against centralized registry
        m = f.get("mappings", {})
        mapping_ok = True
        for fw_key in ("owasp", "nist_csf", "iso27001"):
            val = str(m.get(fw_key, "")).strip()
            if val and fw_key in valid_prefixes:
                if not any(val.startswith(p) for p in valid_prefixes[fw_key]):
                    issues.append(f"Outdated or invalid {fw_key} mapping '{val}'")
                    mapping_ok = False
        if mapping_ok:
            summary["valid_mappings"] += 1
        else:
            summary["invalid_mappings"] += 1

        # 7: Enforce strict status contract
        can_confirm = (
                        file_ok
                        and line_ok
                        and snippet_ok
                        and cvss_valid
                        and mapping_ok
                        and preconds
                        and reachability in {"confirmed", "partial"}
                      )
        if status == "Confirmed" and not can_confirm:
            status = "Needs validation"
            summary["downgraded"] += 1
            issues.append("Downgraded from Confirmed: evidence contract not satisfied")
        elif status == "Confirmed":
            summary["confirmed"] += 1
            confirmed_ids.add(f.get("id", ""))

        f["status"] = status
        f["verification"] = {
            "file_exists": file_ok,
            "line_valid": line_ok,
            "snippet_matched": snippet_ok,
            "preconditions_documented": preconds,
            "mapping_valid": mapping_ok,
            "issues": issues,
        }

    # Verify Attack Paths: never present unverified chains as confirmed
    verified_paths = []
    for path in payload.get("attack_paths", []):
        edges = path.get("edges", [])
        fids = path.get("finding_ids", [])
        all_ids_confirmed = bool(fids) and all(fid in confirmed_ids for fid in fids)
        edges_valid = bool(edges) and all(
            all(e.get(k) for k in ("source_finding_id", "preconditions", "trust_boundary_crossed", "attacker_privileges", "expected_impact"))
            for e in edges
        )
        if all_ids_confirmed and edges_valid:
            path["confidence"] = path.get("confidence", "Confirmed")
        else:
            path["confidence"] = "Hypothetical (Needs validation)"
        verified_paths.append(path)
    payload["attack_paths"] = verified_paths
    payload["verification_summary"] = summary

    findings_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # Advance scanner_status lifecycle
    status_file = out_dir / "raw" / "scanner_status.json"
    if status_file.exists():
        sdata = _load_json(status_file, {})
        for s in sdata.get("scanners", []):
            if s.get("lifecycle_stage") in {"parsed", "coverage_verified"}:
                s["lifecycle_stage"] = "findings_validated"
        status_file.write_text(json.dumps(sdata, indent=2), encoding="utf-8")

    return payload


def main():
    parser = argparse.ArgumentParser(description="Verify findings and attack paths against target source and framework registry.")
    parser.add_argument("--out-dir", default="audit-output", help="Audit output directory")
    parser.add_argument("--target", required=True, help="Target repository directory")
    args = parser.parse_args()

    res = verify(Path(args.out_dir), Path(args.target))
    print(json.dumps(res["verification_summary"], indent=2))


if __name__ == "__main__":
    main()
