#!/usr/bin/env python3
"""Fingerprint languages, frameworks, cloud/IaC, CI/CD, and AI/LLM usage in a target directory."""

import argparse
import json
import os
import re
import sys
from pathlib import Path

EXT_LANGS = {
    ".py": "Python",
    ".js": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript/React",
    ".jsx": "JavaScript/React",
    ".go": "Go",
    ".rb": "Ruby",
    ".java": "Java",
    ".cs": "C#",
    ".php": "PHP",
    ".rs": "Rust",
    ".tf": "Terraform",
}

CLOUD_FILES = {
    "Dockerfile": "Docker",
    "docker-compose.yml": "Docker Compose",
    "docker-compose.yaml": "Docker Compose",
    "Chart.yaml": "Helm",
    "serverless.yml": "Serverless Framework",
    "serverless.yaml": "Serverless Framework",
}

AI_PACKAGE_RE = re.compile(
    r"""(?ix)
    (?:^|[\s"'/,:=])
    (openai|anthropic|langchain|langchain-[a-z0-9_-]+|llama-index|llama_index|
     chromadb|pinecone-client|pinecone|pgvector|weaviate-client|
     @google/generative-ai|google-generativeai|google-genai|
     @anthropic-ai/sdk|vercel/ai|\bai\b|spring-ai|langchain4j|
     sashabaranov/go-openai|bedrock-runtime|@aws-sdk/client-bedrock-runtime)
    (?:$|[\s"'/,:=><~^])
    """
)

AI_IMPORT_RE = re.compile(
    r"""(?im)
    (?:^\s*(?:import|from)\s+(?:openai|anthropic|langchain|llama_index|chromadb|pinecone|pgvector|weaviate|google\.generativeai|google\.genai|transformers|torch)\b)
    | (?:require\s*\(\s*['"](?:openai|@anthropic-ai/sdk|langchain|@google/generative-ai|ai)['"]\s*\))
    | (?:import\s+.*?\s+from\s+['"](?:openai|@anthropic-ai/sdk|langchain|@google/generative-ai|ai)['"])
    | (?:"github\.com/sashabaranov/go-openai")
    | (?:import\s+(?:dev\.langchain4j|org\.springframework\.ai))
    """
)


def detect_stack(target_dir: str) -> dict:
    root = Path(target_dir)
    languages = set()
    cloud_iac = set()
    ai_signals = set()
    package_files = []
    dockerfiles = []
    workflows = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames
            if d not in {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "audit-output"}
        ]
        rel_dir = Path(dirpath).relative_to(root)
        in_workflows = ".github" in rel_dir.parts and "workflows" in rel_dir.parts

        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel_path = str(fpath.relative_to(root)).replace("\\", "/")
            ext = fpath.suffix.lower()

            if ext in EXT_LANGS:
                languages.add(EXT_LANGS[ext])
            if fname in CLOUD_FILES:
                cloud_iac.add(CLOUD_FILES[fname])
            if fname.startswith("Dockerfile") or ext == ".dockerfile":
                cloud_iac.add("Docker")
                dockerfiles.append(rel_path)
            if ext in {".tf", ".tfvars"}:
                cloud_iac.add("Terraform")
            if in_workflows and ext in {".yml", ".yaml"}:
                cloud_iac.add("GitHub Actions")
                workflows.append(rel_path)
            if fname in {
                "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                "requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile",
                "go.mod", "Gemfile", "pom.xml", "build.gradle",
            } or fname.startswith("requirements"):
                package_files.append(rel_path)

            if fpath.stat().st_size > 512_000:
                continue

            if ext in {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rb", ".cs", ".php", ".json", ".toml", ".yaml", ".yml", ".txt", ".xml", ".gradle"}:
                try:
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue

                # AI import / dependency detection
                is_manifest = fname in {"package.json", "pyproject.toml", "go.mod", "Gemfile", "pom.xml", "build.gradle"} or fname.startswith("requirements")
                for m in AI_IMPORT_RE.finditer(text):
                    ai_signals.add(m.group(0).strip()[:60])
                if is_manifest:
                    for m in AI_PACKAGE_RE.finditer(text):
                        ai_signals.add(m.group(1).lower())

                # Kubernetes & CloudFormation detection (YAML and JSON)
                if ext in {".yaml", ".yml"}:
                    low = text.lower()
                    if "apiversion:" in low and "kind:" in low:
                        cloud_iac.add("Kubernetes")
                    if "awstemplateformatversion" in low:
                        cloud_iac.add("CloudFormation")
                elif ext == ".json":
                    if '"apiVersion"' in text and '"kind"' in text:
                        cloud_iac.add("Kubernetes")
                    if '"AWSTemplateFormatVersion"' in text:
                        cloud_iac.add("CloudFormation")

    return {
        "target": str(root.resolve()),
        "languages": sorted(languages),
        "cloud_iac": sorted(cloud_iac),
        "ai_llm_detected": len(ai_signals) > 0,
        "ai_signals": sorted(ai_signals),
        "package_files": sorted(set(package_files)),
        "dockerfiles": sorted(dockerfiles),
        "github_workflows": sorted(workflows),
    }


def main():
    parser = argparse.ArgumentParser(description="Fingerprint target stack for CISO Security Audit.")
    parser.add_argument("target", nargs="?", default=".", help="Target repository or directory")
    parser.add_argument("--out-dir", default=None, help="Directory to write stack.json")
    args = parser.parse_args()

    result = detect_stack(args.target)
    if args.out_dir:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / ".gitignore").write_text("*\n", encoding="utf-8")
        (out_dir / "stack.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
