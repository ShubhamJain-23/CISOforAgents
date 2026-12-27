#!/usr/bin/env python3
"""Single-source-of-truth SemVer manager, drift checker, and POSIX .skill packager for ciso-security-audit."""

import argparse
import datetime
import json
import re
import sys
import zipfile
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
REPO_DIR = SKILL_DIR.parent
VERSION_FILE = SKILL_DIR / "VERSION"
SKILL_MD = SKILL_DIR / "SKILL.md"
FRAMEWORK_VERSIONS = SKILL_DIR / "references" / "framework_versions.json"
EVALS_JSON = SKILL_DIR / "evals" / "evals.json"
PACKAGE_JSON = SKILL_DIR / "package.json"
CHANGELOG_MD = SKILL_DIR / "CHANGELOG.md"
README_MD = REPO_DIR / "README.md"
PYTHON_GUIDE_MD = REPO_DIR / "RUN_AUDIT_ON_PYTHON.md"

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


def read_version() -> str:
    return VERSION_FILE.read_text(encoding="utf-8").strip()


def check_consistency() -> list[str]:
    v = read_version()
    errors: list[str] = []
    if not SEMVER_RE.match(v):
        errors.append(f"VERSION '{v}' is not valid SemVer X.Y.Z")

    skill_txt = SKILL_MD.read_text(encoding="utf-8")
    if f"version: {v}" not in skill_txt:
        errors.append(f"SKILL.md frontmatter missing 'version: {v}'")

    fw = json.loads(FRAMEWORK_VERSIONS.read_text(encoding="utf-8"))
    if fw.get("skill_version") != v:
        errors.append(f"framework_versions.json skill_version={fw.get('skill_version')} != {v}")

    ev = json.loads(EVALS_JSON.read_text(encoding="utf-8"))
    if ev.get("version") != v:
        errors.append(f"evals.json version={ev.get('version')} != {v}")

    if PACKAGE_JSON.exists():
        pj = json.loads(PACKAGE_JSON.read_text(encoding="utf-8"))
        if pj.get("version") != v:
            errors.append(f"package.json version={pj.get('version')} != {v}")

    chg = CHANGELOG_MD.read_text(encoding="utf-8")
    if f"## [{v}]" not in chg:
        errors.append(f"CHANGELOG.md missing heading '## [{v}]'")

    if README_MD.exists() and f"v{v}" not in README_MD.read_text(encoding="utf-8"):
        errors.append(f"README.md missing 'v{v}'")

    if PYTHON_GUIDE_MD.exists() and f"v{v}" not in PYTHON_GUIDE_MD.read_text(encoding="utf-8"):
        errors.append(f"RUN_AUDIT_ON_PYTHON.md missing 'v{v}'")

    return errors


def _bump_semver(current: str, target: str) -> str:
    if SEMVER_RE.match(target):
        return target
    major, minor, patch = (int(x) for x in current.split("."))
    if target == "major":
        return f"{major + 1}.0.0"
    if target == "minor":
        return f"{major}.{minor + 1}.0"
    if target == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise ValueError(f"Unsupported bump target: {target}")


def package_skill() -> Path:
    out_zip = REPO_DIR / "ciso-security-audit.skill"
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(SKILL_DIR.rglob("*")):
            if fpath.is_file() and "__pycache__" not in fpath.parts:
                rel = fpath.relative_to(REPO_DIR).as_posix()
                zf.write(fpath, rel)
    return out_zip


def apply_bump(target: str, note: str, do_package: bool):
    old = read_version()
    new = _bump_semver(old, target)
    today = datetime.date.today().isoformat()

    VERSION_FILE.write_text(new + "\n", encoding="utf-8")

    # SKILL.md
    stxt = SKILL_MD.read_text(encoding="utf-8")
    stxt = re.sub(r"^version:\s*\S+", f"version: {new}", stxt, count=1, flags=re.MULTILINE)
    stxt = re.sub(r"\(v\d+\.\d+\.\d+\)", f"(v{new})", stxt, count=1)
    SKILL_MD.write_text(stxt, encoding="utf-8")

    # framework_versions.json
    fw = json.loads(FRAMEWORK_VERSIONS.read_text(encoding="utf-8"))
    fw["skill_version"] = new
    FRAMEWORK_VERSIONS.write_text(json.dumps(fw, indent=2) + "\n", encoding="utf-8")

    # evals.json
    ev = json.loads(EVALS_JSON.read_text(encoding="utf-8"))
    ev["version"] = new
    EVALS_JSON.write_text(json.dumps(ev, indent=2) + "\n", encoding="utf-8")

    # package.json
    if PACKAGE_JSON.exists():
        pj = json.loads(PACKAGE_JSON.read_text(encoding="utf-8"))
        pj["version"] = new
        PACKAGE_JSON.write_text(json.dumps(pj, indent=2) + "\n", encoding="utf-8")

    # CHANGELOG.md
    chg = CHANGELOG_MD.read_text(encoding="utf-8")
    if f"## [{new}]" not in chg:
        entry = f"## [{new}] - {today}\n### Changed\n- {note or 'Version bump.'}\n\n"
        chg = chg.replace("# Changelog\n\n", f"# Changelog\n\n{entry}", 1)
        CHANGELOG_MD.write_text(chg, encoding="utf-8")

    # Root docs
    for doc in (README_MD, PYTHON_GUIDE_MD):
        if doc.exists():
            txt = doc.read_text(encoding="utf-8")
            txt = txt.replace(f"v{old}", f"v{new}")
            doc.write_text(txt, encoding="utf-8")

    print(f"Bumped ciso-security-audit: {old} -> {new}")
    if do_package:
        pkg = package_skill()
        print(f"Packaged {pkg}")


def main():
    parser = argparse.ArgumentParser(description="Manage SemVer versioning for ciso-security-audit.")
    parser.add_argument("target", nargs="?", help="major | minor | patch | X.Y.Z")
    parser.add_argument("--check", action="store_true", help="Verify all version references match VERSION")
    parser.add_argument("--note", default="", help="Changelog bullet for new version")
    parser.add_argument("--package", action="store_true", help="Rebuild ciso-security-audit.skill with POSIX paths")
    args = parser.parse_args()

    if args.check:
        errs = check_consistency()
        if errs:
            print("VERSION DRIFT DETECTED:")
            for e in errs:
                print(" -", e)
            sys.exit(1)
        print(f"OK: All files match version {read_version()}")
        return

    if args.package and not args.target:
        pkg = package_skill()
        print(f"Packaged {pkg} (v{read_version()})")
        return

    if not args.target:
        print(f"Current version: {read_version()}")
        return

    apply_bump(args.target, args.note, args.package)


if __name__ == "__main__":
    main()
