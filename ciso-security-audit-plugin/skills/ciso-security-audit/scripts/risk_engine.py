#!/usr/bin/env python3
"""Separate Technical Severity (CVSS v4.0 vector calculation), Exploitability, and Business Risk."""

import re

# Simplified deterministic CVSS v4.0 base metric calculator (MacroVector-aligned approximation
# that requires an explicit CVSS:4.0 vector and never derives CVSS from a 5x5 business matrix).
CVSS_WEIGHTS = {
    "AV": {"N": 0.0, "A": 0.6, "L": 1.1, "P": 1.8},
    "AC": {"L": 0.0, "H": 1.0},
    "AT": {"N": 0.0, "P": 0.7},
    "PR": {"N": 0.0, "L": 0.6, "H": 1.2},
    "UI": {"N": 0.0, "P": 0.5, "A": 0.8},
    "VC": {"H": 0.0, "L": 1.1, "N": 2.2},
    "VI": {"H": 0.0, "L": 1.1, "N": 2.2},
    "VA": {"H": 0.0, "L": 1.0, "N": 2.0},
    "SC": {"H": 0.0, "L": 0.4, "N": 0.8},
    "SI": {"H": 0.0, "L": 0.4, "N": 0.8},
    "SA": {"H": 0.0, "L": 0.4, "N": 0.8},
}

CVSS4_RE = re.compile(
    r"^CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN]$"
)


def parse_cvss4_vector(vector: str) -> dict[str, str] | None:
    if not vector or not CVSS4_RE.match(vector.strip()):
        return None
    parts = {}
    for seg in vector.strip().split("/")[1:]:
        k, v = seg.split(":")
        parts[k] = v
    return parts


def calculate_cvss4(vector: str) -> tuple[float, str] | None:
    """Compute a deterministic CVSS v4.0 score (0.0-10.0) and severity from a valid CVSS:4.0 vector."""
    m = parse_cvss4_vector(vector)
    if not m:
        return None

    # No impact at all -> 0.0
    if all(m[k] == "N" for k in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0, "Info"

    exploit_penalty = (
        CVSS_WEIGHTS["AV"][m["AV"]]
        + CVSS_WEIGHTS["AC"][m["AC"]]
        + CVSS_WEIGHTS["AT"][m["AT"]]
        + CVSS_WEIGHTS["PR"][m["PR"]]
        + CVSS_WEIGHTS["UI"][m["UI"]]
    )
    vuln_impact_penalty = min(
        CVSS_WEIGHTS["VC"][m["VC"]],
        CVSS_WEIGHTS["VI"][m["VI"]],
        CVSS_WEIGHTS["VA"][m["VA"]],
    ) * 0.85 + (
        CVSS_WEIGHTS["VC"][m["VC"]] + CVSS_WEIGHTS["VI"][m["VI"]] + CVSS_WEIGHTS["VA"][m["VA"]]
    ) * 0.32
    sub_penalty = min(
        CVSS_WEIGHTS["SC"][m["SC"]],
        CVSS_WEIGHTS["SI"][m["SI"]],
        CVSS_WEIGHTS["SA"][m["SA"]],
    ) * 0.45 + (
        CVSS_WEIGHTS["SC"][m["SC"]] + CVSS_WEIGHTS["SI"][m["SI"]] + CVSS_WEIGHTS["SA"][m["SA"]]
    ) * 0.12

    raw = 10.0 - (exploit_penalty * 0.85 + vuln_impact_penalty * 0.95 + sub_penalty)
    score = round(max(0.1, min(10.0, raw)), 1)

    if score >= 9.0:
        sev = "Critical"
    elif score >= 7.0:
        sev = "High"
    elif score >= 4.0:
        sev = "Medium"
    elif score >= 0.1:
        sev = "Low"
    else:
        sev = "Info"
    return score, sev


def default_vector_for_cwe(cwe: str, domain: str, exposure: str = "unknown") -> str:
    """Provide a transparent initial CVSS v4.0 vector hypothesis (marked unvalidated until verified)."""
    av = "N" if exposure in {"internet", "api", "unknown"} else "L"
    if cwe in {"CWE-89", "CWE-78"}:
        return f"CVSS:4.0/AV:{av}/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N"
    if cwe == "CWE-798":
        return "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N"
    if cwe in {"CWE-639", "CWE-287", "CWE-284"}:
        return f"CVSS:4.0/AV:{av}/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"
    if cwe == "CWE-79":
        return f"CVSS:4.0/AV:{av}/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N"
    if cwe == "CWE-1395":
        return f"CVSS:4.0/AV:{av}/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N"
    if domain == "Cloud":
        return "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"
    return f"CVSS:4.0/AV:{av}/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"


def compute_business_risk(
    cvss_score: float,
    exploitability: dict | None = None,
    business_context: dict | None = None,
) -> dict:
    """Compute contextual business risk separately from technical CVSS severity."""
    exp = exploitability or {}
    ctx = business_context or {}

    reachability = exp.get("reachability", "unverified")  # confirmed | partial | isolated | unverified
    exposure = exp.get("exposure", "internal")  # internet | internal | dev_only
    compensating = bool(exp.get("compensating_controls"))

    # Likelihood (1-5) driven by exploitability & exposure
    if cvss_score >= 9.0 and exposure == "internet" and reachability == "confirmed":
        lik = 5
    elif cvss_score >= 7.0 and exposure in {"internet", "api"}:
        lik = 4
    elif exposure == "dev_only" or reachability == "isolated":
        lik = 2
    elif cvss_score >= 4.0:
        lik = 3
    else:
        lik = 2
    if compensating:
        lik = max(1, lik - 1)

    # Business impact (1-5) driven by asset criticality & data sensitivity
    data_sens = ctx.get("data_sensitivity", "moderate")  # restricted | confidential | internal | public | moderate
    criticality = ctx.get("asset_criticality", "medium")  # high | medium | low
    if data_sens == "restricted" or criticality == "high":
        imp = 5 if cvss_score >= 8.5 else 4
    elif data_sens == "public" or criticality == "low":
        imp = 2
    else:
        imp = 4 if cvss_score >= 8.5 else (3 if cvss_score >= 4.0 else 2)

    return {
        "likelihood": lik,
        "business_impact": imp,
        "risk_score": lik * imp,
        "exposure": exposure,
        "reachability": reachability,
    }
