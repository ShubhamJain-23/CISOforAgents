#!/usr/bin/env python3
"""Check framework version freshness and log audit feedback/false positives."""

import argparse
import datetime
import json
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
VERSIONS_FILE = SKILL_DIR / "references" / "framework_versions.json"
FEEDBACK_FILE = SKILL_DIR / "references" / "feedback_log.jsonl"


def check_versions(max_age_days: int = 180) -> dict:
    if not VERSIONS_FILE.exists():
        return {"status": "missing", "message": f"{VERSIONS_FILE} not found."}
    data = json.loads(VERSIONS_FILE.read_text(encoding="utf-8"))
    last_verified = datetime.date.fromisoformat(data["last_verified"])
    age = (datetime.date.today() - last_verified).days
    stale = age > max_age_days
    return {
        "skill_version": data.get("skill_version"),
        "last_verified": data.get("last_verified"),
        "age_days": age,
        "stale": stale,
        "recommendation": "Review OWASP/NIST/ISO editions for updates." if stale else "Frameworks are current.",
        "frameworks": data.get("frameworks", {}),
    }


def log_feedback(category: str, message: str):
    entry = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "category": category,
        "message": message,
    }
    with FEEDBACK_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    print(f"Logged feedback to {FEEDBACK_FILE}")


def main():
    parser = argparse.ArgumentParser(description="Check framework currency and log audit feedback.")
    parser.add_argument("--max-age-days", type=int, default=180)
    parser.add_argument("--log-feedback", nargs=2, metavar=("CATEGORY", "MESSAGE"), help="Log feedback (e.g., false_positive 'reason')")
    args = parser.parse_args()

    if args.log_feedback:
        log_feedback(args.log_feedback[0], args.log_feedback[1])
    else:
        print(json.dumps(check_versions(args.max_age_days), indent=2))


if __name__ == "__main__":
    main()
