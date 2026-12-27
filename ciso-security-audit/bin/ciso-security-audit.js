#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const SKILL_DIR = path.resolve(__dirname, "..");
const VERSION_FILE = path.join(SKILL_DIR, "VERSION");
const VERSION = fs.existsSync(VERSION_FILE)
  ? fs.readFileSync(VERSION_FILE, "utf8").trim()
  : "0.0.0";

const HOME = os.homedir();
const AGENT_PATHS = {
  antigravity: [
    path.join(HOME, ".gemini", "antigravity", "skills", "ciso-security-audit"),
    path.join(".gemini", "skills", "ciso-security-audit"),
  ],
  claude: [
    path.join(HOME, ".claude", "skills", "ciso-security-audit"),
    path.join(".claude", "skills", "ciso-security-audit"),
  ],
  cursor: [
    path.join(HOME, ".cursor", "skills", "ciso-security-audit"),
    path.join(".cursor", "skills", "ciso-security-audit"),
  ],
  windsurf: [
    path.join(HOME, ".codeium", "windsurf", "skills", "ciso-security-audit"),
    path.join(".windsurf", "skills", "ciso-security-audit"),
  ],
  codex: [
    path.join(HOME, ".codex", "skills", "ciso-security-audit"),
    path.join(".codex", "skills", "ciso-security-audit"),
  ],
  plugin: [
    path.join(HOME, ".gemini", "config", "plugins", "ciso-security-audit"),
    path.join(".agents", "plugins", "ciso-security-audit"),
  ],
};

const SKILL_ITEMS = [
  "SKILL.md",
  "VERSION",
  "CHANGELOG.md",
  "README.md",
  "LICENSE",
  "references",
  "scripts",
  "assets",
  "evals",
];

function copyFiltered(src, dst) {
  const stat = fs.statSync(src);
  if (stat.isDirectory()) {
    const base = path.basename(src);
    if (base === "__pycache__" || base === "audit-output" || base === "ciso-audit-report") return;
    fs.mkdirSync(dst, { recursive: true });
    for (const entry of fs.readdirSync(src)) {
      if (entry.endsWith(".pyc")) continue;
      copyFiltered(path.join(src, entry), path.join(dst, entry));
    }
  } else {
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
  }
}

function installTo(dest) {
  if (fs.existsSync(dest)) fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(dest, { recursive: true });
  for (const item of SKILL_ITEMS) {
    const src = path.join(SKILL_DIR, item);
    if (fs.existsSync(src)) copyFiltered(src, path.join(dest, item));
  }
  const runSh = path.join(dest, "scripts", "run_scanners.sh");
  if (fs.existsSync(runSh) && process.platform !== "win32") {
    fs.chmodSync(runSh, 0o755);
  }
  console.log(`[+] Installed ciso-security-audit v${VERSION} -> ${dest}`);
}

function installPluginTo(dest) {
  if (fs.existsSync(dest)) fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(dest, { recursive: true });
  const pluginSrc = path.join(SKILL_DIR, "plugin");
  if (fs.existsSync(pluginSrc)) copyFiltered(pluginSrc, dest);
  installTo(path.join(dest, "skills", "ciso-security-audit"));
  console.log(`[+] Installed ciso-security-audit plugin v${VERSION} -> ${dest}`);
}

function findPython() {
  for (const cmd of process.platform === "win32" ? ["python", "python3", "py"] : ["python3", "python"]) {
    const res = spawnSync(cmd, ["--version"], { stdio: "ignore" });
    if (res.status === 0) return cmd;
  }
  return null;
}

function runPy(scriptName, args) {
  const py = findPython();
  if (!py) {
    console.error("Error: Python 3 is required for audit pipeline scripts.");
    process.exit(1);
  }
  const res = spawnSync(py, [path.join(SKILL_DIR, scriptName), ...args], { stdio: "inherit" });
  return res.status ?? 1;
}

function printSummary(outDir, usedLlm) {
  const fjson = path.join(outDir, "findings.json");
  if (!fs.existsSync(fjson)) return;
  try {
    const data = JSON.parse(fs.readFileSync(fjson, "utf8"));
    const findings = data.findings || [];
    const cnt = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const f of findings) {
      if (cnt[f.severity] !== undefined) cnt[f.severity]++;
    }
    console.log("\n=== CISO Security Audit Summary ===");
    console.log(`Mode     : ${usedLlm ? "Direct LLM + Static AST/Scanners" : "Static AST/Scanners (add --llm for Direct LLM deep review)"}`);
    console.log(`Findings : ${findings.length} total (Critical: ${cnt.Critical}, High: ${cnt.High}, Medium: ${cnt.Medium}, Low: ${cnt.Low})`);
    console.log(`Report   : ${path.join(outDir, "CISO_Security_Audit_Report.md")}`);
    console.log(`Register : ${path.join(outDir, "risk_register.csv")}`);
    console.log(`JSON     : ${fjson}`);
  } catch (_) {}
}

function printHelp() {
  console.log(`ciso-security-audit v${VERSION}

Usage:
  ciso-security-audit install [--agent antigravity|claude|cursor|windsurf|codex|plugin|all] [--project]
  ciso-security-audit path
  ciso-security-audit version | --version
  ciso-security-audit audit [target] [--llm] [--provider auto|openai|anthropic|gemini|ollama] [--model name] [--base-url url] [--out-dir dir]
  ciso-security-audit llm-audit [target] [--provider auto|openai|anthropic|gemini|ollama] [--model name] [--base-url url] [--out-dir dir]
  ciso-security-audit detect [target] [--out-dir dir]
  ciso-security-audit scan [target] [--out-dir dir]
  ciso-security-audit normalize [--out-dir dir] [--manual file]
  ciso-security-audit verify [target] [--out-dir dir]
  ciso-security-audit report [--out-dir dir]
  ciso-security-audit eval

Results are saved in <target>/ciso-audit-report/ by default (protected by .gitignore).`);
}

function parseFlags(args) {
  let target = ".";
  let outDir = null;
  let manual = null;
  let agent = "antigravity";
  let project = false;
  let llm = false;
  let provider = "auto";
  let model = null;
  let baseUrl = null;
  let maxFiles = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--out-dir" && args[i + 1]) outDir = args[++i];
    else if (a === "--manual" && args[i + 1]) manual = args[++i];
    else if (a === "--agent" && args[i + 1]) agent = args[++i];
    else if (a === "--project") project = true;
    else if (a === "--llm") llm = true;
    else if (a === "--provider" && args[i + 1]) provider = args[++i];
    else if (a === "--model" && args[i + 1]) model = args[++i];
    else if (a === "--base-url" && args[i + 1]) baseUrl = args[++i];
    else if (a === "--max-files" && args[i + 1]) maxFiles = args[++i];
    else if (!a.startsWith("-")) target = a;
  }
  return { target, outDir, manual, agent, project, llm, provider, model, baseUrl, maxFiles };
}

function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    printHelp();
    process.exit(0);
  }
  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    console.log(`ciso-security-audit v${VERSION}`);
    process.exit(0);
  }
  if (cmd === "path") {
    console.log(SKILL_DIR);
    process.exit(0);
  }
  if (cmd === "eval") {
    process.exit(runPy(path.join("evals", "run_evals.py"), []));
  }

  const opts = parseFlags(argv.slice(1));

  if (cmd === "install") {
    const agents = opts.agent === "all" ? Object.keys(AGENT_PATHS).filter((k) => k !== "plugin") : [opts.agent];
    for (const ag of agents) {
      if (!AGENT_PATHS[ag]) {
        console.error(`Unknown agent '${ag}'. Choose: ${Object.keys(AGENT_PATHS).join(", ")}, all`);
        process.exit(1);
      }
      const [globP, projP] = AGENT_PATHS[ag];
      const dest = opts.project ? path.resolve(process.cwd(), projP) : globP;
      if (ag === "plugin") installPluginTo(dest);
      else installTo(dest);
    }
    process.exit(0);
  }

  const outDir = opts.outDir || path.join(path.resolve(opts.target), "ciso-audit-report");

  if (cmd === "detect") process.exit(runPy(path.join("scripts", "detect_stack.py"), [opts.target, "--out-dir", outDir]));
  if (cmd === "scan") process.exit(runPy(path.join("scripts", "builtin_audit.py"), [opts.target, "--out-dir", outDir]));
  if (cmd === "normalize") {
    const extra = ["--out-dir", outDir, ...(opts.manual ? ["--manual", opts.manual] : [])];
    process.exit(runPy(path.join("scripts", "normalize_findings.py"), extra));
  }
  if (cmd === "verify") process.exit(runPy(path.join("scripts", "verify_findings.py"), ["--out-dir", outDir, "--target", opts.target]));
  if (cmd === "report") process.exit(runPy(path.join("scripts", "build_report.py"), ["--out-dir", outDir]));
  if (cmd === "audit" || cmd === "llm-audit") {
    const useLlm = cmd === "llm-audit" || opts.llm;
    let rc = runPy(path.join("scripts", "builtin_audit.py"), [opts.target, "--out-dir", outDir]);
    if (rc !== 0) process.exit(rc);

    let manualPath = opts.manual;
    if (useLlm) {
      const llmArgs = [opts.target, "--out-dir", outDir, "--provider", opts.provider];
      if (opts.model) llmArgs.push("--model", opts.model);
      if (opts.baseUrl) llmArgs.push("--base-url", opts.baseUrl);
      if (opts.maxFiles) llmArgs.push("--max-files", opts.maxFiles);
      rc = runPy(path.join("scripts", "llm_auditor.py"), llmArgs);
      if (rc !== 0) process.exit(rc);
      manualPath = manualPath || path.join(outDir, "manual_findings.json");
    }

    const extra = ["--out-dir", outDir, ...(manualPath ? ["--manual", manualPath] : [])];
    rc = runPy(path.join("scripts", "normalize_findings.py"), extra);
    if (rc !== 0) process.exit(rc);
    rc = runPy(path.join("scripts", "verify_findings.py"), ["--out-dir", outDir, "--target", opts.target]);
    if (rc !== 0) process.exit(rc);
    rc = runPy(path.join("scripts", "build_report.py"), ["--out-dir", outDir]);
    if (rc === 0) printSummary(outDir, useLlm);
    process.exit(rc);
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main();
