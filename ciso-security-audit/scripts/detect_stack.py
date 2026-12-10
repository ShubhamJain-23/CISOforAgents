#!/usr/bin/env python3
"""Multi-layer stack, monorepo, cloud/IaC, CI/CD, MCP, and AI/LLM detector."""

import argparse
import json
import os
import re
from pathlib import Path

EXT_LANGS = {
    ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript",
    ".tsx": "TypeScript/React", ".jsx": "JavaScript/React",
    ".go": "Go", ".rb": "Ruby", ".java": "Java", ".cs": "C#",
    ".php": "PHP", ".rs": "Rust", ".tf": "Terraform",
}

CLOUD_FILES = {
    "Dockerfile": "Docker",
    "docker-compose.yml": "Docker Compose",
    "docker-compose.yaml": "Docker Compose",
    "Chart.yaml": "Helm",
    "serverless.yml": "Serverless Framework",
    "serverless.yaml": "Serverless Framework",
}

MANIFEST_NAMES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile",
    "go.mod", "Gemfile", "pom.xml", "build.gradle",
}

AI_LAYERS_RE = {
    "manifest": re.compile(
        r"""(?ix)(?:^|[\s"'/,:=])(openai|anthropic|langchain|langchain-[a-z0-9_-]+|langgraph|
        llama-index|llama_index|chromadb|pinecone-client|pinecone|pgvector|weaviate-client|
        @google/generative-ai|google-generativeai|google-genai|@anthropic-ai/sdk|
        @modelcontextprotocol/sdk|mcp|litellm|ollama|vllm|autogen|crewai|pydantic-ai|
        mastra|spring-ai|langchain4j|sashabaranov/go-openai|@aws-sdk/client-bedrock-runtime)(?:$|[\s"'/,:=><~^])"""
    ),
    "import": re.compile(
        r"""(?im)(?:^\s*(?:import|from)\s+(?:openai|anthropic|langchain|langgraph|llama_index|chromadb|
        pinecone|pgvector|weaviate|google\.generativeai|google\.genai|mcp|litellm|ollama|pydantic_ai|crewai|autogen)\b)
        |(?:require\s*\(\s*['"](?:openai|@anthropic-ai/sdk|langchain|@google/generative-ai|@modelcontextprotocol/sdk|ai)['"]\s*\))
        |(?:import\s+.*?\s+from\s+['"](?:openai|@anthropic-ai/sdk|langchain|@google/generative-ai|@modelcontextprotocol/sdk|ai)['"])
        |(?:"github\.com/sashabaranov/go-openai")
        |(?:import\s+(?:dev\.langchain4j|org\.springframework\.ai))"""
    ),
    "endpoint": re.compile(
        r"""(?i)(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|
        bedrock-runtime\.|openai\.azure\.com|/v1/chat/completions|/v1/responses|
        localhost:11434|/api/generate|litellm_proxy)"""
    ),
    "mcp_tools": re.compile(
        r"""(?i)(?:\bmcpServers\b|@modelcontextprotocol|\bMcpServer\b|\bfunction_declarations\b|
        \btool_choice\b|\bcreate_react_agent\b|\bToolNode\b|\bregisterTool\b)"""
    ),
    "env_config": re.compile(
        r"""\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|AZURE_OPENAI_API_KEY|
        AZURE_OPENAI_ENDPOINT|OLLAMA_HOST|OLLAMA_BASE_URL|LITELLM_API_KEY|BEDROCK_MODEL_ID)\b"""
    ),
}


def detect_stack(target_dir: str) -> dict:
    root = Path(target_dir)
    languages = set()
    cloud_iac = set()
    ai_layers: dict[str, set[str]] = {k: set() for k in AI_LAYERS_RE}
    package_files = []
    subprojects = set()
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

            is_manifest = fname in MANIFEST_NAMES or fname.startswith("requirements")
            if is_manifest:
                package_files.append(rel_path)
                subprojects.add(str(rel_dir).replace("\\", "/") if str(rel_dir) != "." else ".")

            try:
                if fpath.stat().st_size > 512_000:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            scan_ext = ext in {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rb", ".cs", ".php", ".json", ".toml", ".yaml", ".yml", ".txt", ".xml", ".gradle", ".env", ".example"} or fname.startswith(".env")
            if scan_ext:
                if is_manifest:
                    for m in AI_LAYERS_RE["manifest"].finditer(text):
                        ai_layers["manifest"].add(m.group(1).lower())
                for layer in ("import", "endpoint", "mcp_tools", "env_config"):
                    for m in AI_LAYERS_RE[layer].finditer(text):
                        ai_layers[layer].add(m.group(0).strip()[:60])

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

    ai_layers_clean = {k: sorted(v) for k, v in ai_layers.items() if v}
    all_signals = sorted({s for vals in ai_layers_clean.values() for s in vals})
    return {
        "target": str(root.resolve()),
        "languages": sorted(languages),
        "cloud_iac": sorted(cloud_iac),
        "ai_llm_detected": bool(all_signals),
        "ai_layers": ai_layers_clean,
        "ai_signals": all_signals,
        "subprojects": sorted(subprojects),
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
