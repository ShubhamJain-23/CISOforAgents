#!/usr/bin/env python3
"""Fingerprint languages, frameworks, cloud/IaC, and AI/LLM usage in a target directory."""

import json
import os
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

AI_MARKERS = [
    "openai", "anthropic", "langchain", "llama_index", "llamaindex",
    "chromadb", "pinecone", "pgvector", "weaviate", "transformers",
    "torch", "huggingface", "bedrock", "vertexai", "gemini",
]

CLOUD_FILES = {
    "Dockerfile": "Docker",
    "docker-compose.yml": "Docker Compose",
    "docker-compose.yaml": "Docker Compose",
    "Chart.yaml": "Helm",
    "serverless.yml": "Serverless Framework",
}


def detect_stack(target_dir: str) -> dict:
    root = Path(target_dir)
    languages = set()
    cloud_iac = set()
    ai_signals = set()
    package_files = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            ext = fpath.suffix.lower()
            if ext in EXT_LANGS:
                languages.add(EXT_LANGS[ext])
            if fname in CLOUD_FILES:
                cloud_iac.add(CLOUD_FILES[fname])
            if ext in {".tf", ".tfvars"}:
                cloud_iac.add("Terraform")
            if fname in {"package.json", "requirements.txt", "pyproject.toml", "go.mod", "Gemfile", "pom.xml"}:
                package_files.append(str(fpath.relative_to(root)))

            # Lightweight content scan for AI/LLM and k8s
            if ext in {".py", ".js", ".ts", ".json", ".txt", ".toml", ".yaml", ".yml"} and fpath.stat().st_size < 512_000:
                try:
                    text = fpath.read_text(encoding="utf-8", errors="ignore").lower()
                    for marker in AI_MARKERS:
                        if marker in text:
                            ai_signals.add(marker)
                    if ext in {".yaml", ".yml"} and "apiversion:" in text and "kind:" in text:
                        cloud_iac.add("Kubernetes")
                except OSError:
                    pass

    return {
        "target": str(root.resolve()),
        "languages": sorted(languages),
        "cloud_iac": sorted(cloud_iac),
        "ai_llm_detected": len(ai_signals) > 0,
        "ai_signals": sorted(ai_signals),
        "package_files": sorted(package_files),
    }


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    print(json.dumps(detect_stack(target), indent=2))
