#!/usr/bin/env python3
"""Unified CLI for ciso-security-audit v3.0.0 (Direct LLM, Agent Skill, & Static Pipeline)."""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import get_skill_dir, get_version

AGENT_PATHS = {
    "antigravity": (Path.home() / ".gemini" / "antigravity" / "skills" / "ciso-security-audit", Path(".gemini/skills/ciso-security-audit")),
    "claude": (Path.home() / ".claude" / "skills" / "ciso-security-audit", Path(".claude/skills/ciso-security-audit")),
    "cursor": (Path.home() / ".cursor" / "skills" / "ciso-security-audit", Path(".cursor/skills/ciso-security-audit")),
    "windsurf": (Path.home() / ".codeium" / "windsurf" / "skills" / "ciso-security-audit", Path(".windsurf/skills/ciso-security-audit")),
    "codex": (Path.home() / ".codex" / "skills" / "ciso-security-audit", Path(".codex/skills/ciso-security-audit")),
    "plugin": (Path.home() / ".gemini" / "config" / "plugins" / "ciso-security-audit", Path(".agents/plugins/ciso-security-audit")),
}

SKILL_ITEMS = ("SKILL.md", "VERSION", "CHANGELOG.md", "README.md", "LICENSE", "references", "scripts", "assets", "evals")


def _install_to(skill_dir: Path, dest: Path):
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    for item in SKILL_ITEMS:
        src = skill_dir / item
        if not src.exists():
            continue
        dst = dest / item
        if src.is_dir():
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "audit-output", "ciso-audit-report"))
        else:
            shutil.copy2(src, dst)
    run_sh = dest / "scripts" / "run_scanners.sh"
    if run_sh.exists() and os.name != "nt":
        run_sh.chmod(0o755)
    print(f"[+] Installed ciso-security-audit v{get_version()} -> {dest}")


def _install_plugin_to(skill_dir: Path, dest: Path):
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    plugin_src = skill_dir / "plugin"
    if plugin_src.exists():
        shutil.copytree(plugin_src, dest, dirs_exist_ok=True)
    _install_to(skill_dir, dest / "skills" / "ciso-security-audit")
    print(f"[+] Installed ciso-security-audit plugin v{get_version()} -> {dest}")


def _run_py(script: Path, extra_args: list[str]) -> int:
    return subprocess.call([sys.executable, str(script), *extra_args])


def _default_out_dir(target: str) -> str:
    return str(Path(target).resolve() / "ciso-audit-report")


def _print_audit_summary(out_dir: Path, used_llm: bool):
    fjson = out_dir / "findings.json"
    if not fjson.exists():
        return
    data = json.loads(fjson.read_text(encoding="utf-8"))
    findings = data.get("findings", [])
    counts = {s: sum(1 for f in findings if f.get("severity") == s) for s in ("Critical", "High", "Medium", "Low")}
    print("\n=== CISO Security Audit Summary ===")
    print(f"Mode     : {'Direct LLM + Static AST/Scanners' if used_llm else 'Static AST/Scanners (add --llm for Direct LLM deep review)'}")
    print(f"Findings : {len(findings)} total (Critical: {counts['Critical']}, High: {counts['High']}, Medium: {counts['Medium']}, Low: {counts['Low']})")
    print(f"Report   : {out_dir / 'CISO_Security_Audit_Report.md'}")
    print(f"Register : {out_dir / 'risk_register.csv'}")
    print(f"JSON     : {fjson}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ciso-security-audit",
        description="CISO Security Audit v3.0.0 — Direct LLM + Static Security Engine + AI Agent Skill.",
    )
    parser.add_argument("--version", action="store_true", help="Print skill version and exit")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("version", help="Print skill version")
    sub.add_parser("path", help="Print installed skill directory path")
    sub.add_parser("eval", help="Run built-in eval & verification test suite")

    p_inst = sub.add_parser("install", help="Install skill into AI coding agent directory")
    p_inst.add_argument("--agent", default="antigravity", choices=[*AGENT_PATHS.keys(), "all"], help="Target AI agent")
    p_inst.add_argument("--project", action="store_true", help="Install into current project instead of user home")

    for name, need_target in (("detect", True), ("scan", True), ("normalize", False), ("verify", True), ("report", False), ("audit", True), ("llm-audit", True)):
        sp = sub.add_parser(name, help=f"Run {name} stage")
        if need_target:
            sp.add_argument("target", nargs="?", default=".", help="Target repository path")
        sp.add_argument("--out-dir", default=None, help="Output directory (defaults to <target>/ciso-audit-report)")
        if name in {"normalize", "audit", "llm-audit"}:
            sp.add_argument("--manual", default=None, help="Path to manual_findings.json")
        if name in {"audit", "llm-audit"}:
            sp.add_argument("--llm", action="store_true", help="Enable Direct LLM deep audit (OpenAI, Anthropic, Gemini, Ollama)")
            sp.add_argument("--provider", default="auto", choices=["auto", "openai", "anthropic", "gemini", "ollama", "openai-compatible"])
            sp.add_argument("--model", default=None, help="LLM model override")
            sp.add_argument("--base-url", default=None, help="Custom LLM API base URL")
            sp.add_argument("--max-files", type=int, default=25)

    args = parser.parse_args(argv)
    skill_dir = get_skill_dir()

    if args.version or args.command == "version":
        print(f"ciso-security-audit v{get_version()}")
        return 0
    if args.command == "path":
        print(skill_dir)
        return 0
    if args.command == "eval":
        return _run_py(skill_dir / "evals" / "run_evals.py", [])
    if args.command == "install":
        targets = [k for k in AGENT_PATHS.keys() if k != "plugin"] if args.agent == "all" else [args.agent]
        for ag in targets:
            glob_p, proj_p = AGENT_PATHS[ag]
            dest = (Path.cwd() / proj_p) if args.project else glob_p
            if ag == "plugin":
                _install_plugin_to(skill_dir, dest)
            else:
                _install_to(skill_dir, dest)
        return 0

    if not args.command:
        parser.print_help()
        return 0

    target = getattr(args, "target", ".")
    out_dir = args.out_dir or _default_out_dir(target)
    scripts = skill_dir / "scripts"

    if args.command == "detect":
        return _run_py(scripts / "detect_stack.py", [target, "--out-dir", out_dir])
    if args.command == "scan":
        return _run_py(scripts / "builtin_audit.py", [target, "--out-dir", out_dir])
    if args.command == "normalize":
        extra = ["--out-dir", out_dir] + (["--manual", args.manual] if args.manual else [])
        return _run_py(scripts / "normalize_findings.py", extra)
    if args.command == "verify":
        return _run_py(scripts / "verify_findings.py", ["--out-dir", out_dir, "--target", target])
    if args.command == "report":
        return _run_py(scripts / "build_report.py", ["--out-dir", out_dir])
    if args.command in {"audit", "llm-audit"}:
        use_llm = args.command == "llm-audit" or bool(getattr(args, "llm", False))
        rc = _run_py(scripts / "builtin_audit.py", [target, "--out-dir", out_dir])
        if rc != 0:
            return rc
        manual_path = getattr(args, "manual", None)
        if use_llm:
            llm_args = [
                target, "--out-dir", out_dir,
                "--provider", args.provider,
                "--max-files", str(args.max_files),
            ]
            if args.model:
                llm_args.extend(["--model", args.model])
            if args.base_url:
                llm_args.extend(["--base-url", args.base_url])
            rc = _run_py(scripts / "llm_auditor.py", llm_args)
            if rc != 0:
                return rc
            manual_path = manual_path or str(Path(out_dir) / "manual_findings.json")

        extra = ["--out-dir", out_dir] + (["--manual", manual_path] if manual_path else [])
        rc = _run_py(scripts / "normalize_findings.py", extra)
        if rc != 0:
            return rc
        rc = _run_py(scripts / "verify_findings.py", ["--out-dir", out_dir, "--target", target])
        if rc != 0:
            return rc
        rc = _run_py(scripts / "build_report.py", ["--out-dir", out_dir])
        if rc == 0:
            _print_audit_summary(Path(out_dir), use_llm)
        return rc

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
