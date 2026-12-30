#!/usr/bin/env python3
"""Secret redaction utilities for CISO Security Audit outputs and raw scanner files."""

import json
import re
import sys
from pathlib import Path

SECRET_PATTERNS = [
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS Access Key"),
    (re.compile(r"\b(ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{16,}\b"), "GitHub Token"),
    (re.compile(r"\b(sk-proj-|sk-ant-|sk_live_|rk_live_|pk_live_|sk-)[A-Za-z0-9\-_]{16,}\b"), "API Secret Key"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"), "Google API Key"),
    (re.compile(r"\bxox[bpoa]-[0-9A-Za-z\-]{10,}\b"), "Slack Token"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "Private Key"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "Private Key Header"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "JWT Token"),
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/]+:)([^@\s]+)(@)"), "Connection String Password"),
    (re.compile(r"(?i)((?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|aws_secret_access_key)\s*[:=]\s*['\"]?)([^\s'\"]{8,})(['\"]?)"), "Credential Assignment"),
    (re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)"), "Bearer Token"),
]


def _mask(value: str, label: str) -> str:
    if "****" in value:
        return value
    prefix = value[:4] if len(value) >= 4 else "****"
    return f"{prefix}**** ({label})"


def redact_text(text: str) -> str:
    if not text or "**** (" in text:
        return text or ""
    result = text
    for pattern, label in SECRET_PATTERNS:
        if label == "Connection String Password":
            result = pattern.sub(lambda m: f"{m.group(1)}{_mask(m.group(2), label)}{m.group(3)}", result)
        elif label in {"Credential Assignment", "Bearer Token"}:
            result = pattern.sub(lambda m: f"{m.group(1)}{_mask(m.group(2), label)}" + (m.group(3) if m.lastindex and m.lastindex >= 3 else ""), result)
        else:
            result = pattern.sub(lambda m: _mask(m.group(0), label), result)
    return result


def redact_obj(obj):
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k.lower() in {"secret", "raw", "rawv2", "match"} and isinstance(v, str) and v:
                out[k] = _mask(v, "Redacted Secret")
            else:
                out[k] = redact_obj(v)
        return out
    return obj


def redact_directory(raw_dir: Path) -> int:
    count = 0
    if not raw_dir.exists():
        return 0
    for fpath in raw_dir.glob("*.json"):
        raw = fpath.read_text(encoding="utf-8", errors="ignore").strip()
        if not raw:
            continue
        try:
            parsed = json.loads(raw)
            redacted = redact_obj(parsed)
            fpath.write_text(json.dumps(redacted, indent=2), encoding="utf-8")
            count += 1
        except json.JSONDecodeError:
            # Handle NDJSON (e.g. trufflehog)
            lines = []
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    lines.append(json.dumps(redact_obj(json.loads(line))))
                except json.JSONDecodeError:
                    lines.append(redact_text(line))
            fpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
            count += 1
    return count


if __name__ == "__main__":
    if len(sys.argv) > 1:
        p = Path(sys.argv[1])
        if p.is_dir():
            n = redact_directory(p)
            print(f"Redacted {n} raw file(s) in {p}")
        elif p.is_file():
            p.write_text(redact_text(p.read_text(encoding="utf-8", errors="ignore")), encoding="utf-8")
