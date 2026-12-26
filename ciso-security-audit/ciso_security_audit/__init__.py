"""CISO Security Audit skill package and CLI."""

from pathlib import Path


def get_skill_dir() -> Path:
    """Return the root directory containing SKILL.md, references/, scripts/, assets/, and evals/."""
    pkg_dir = Path(__file__).resolve().parent
    bundled = pkg_dir / "data"
    if (bundled / "SKILL.md").exists():
        return bundled
    return pkg_dir.parent


def get_version() -> str:
    vfile = get_skill_dir() / "VERSION"
    return vfile.read_text(encoding="utf-8").strip() if vfile.exists() else "0.0.0"
