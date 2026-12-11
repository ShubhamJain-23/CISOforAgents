# Agent Instructions: Install `ciso-security-audit` Skill

> **How to use this file:** Give this Markdown file (or paste its URL/contents) to any AI coding agent (Antigravity, Claude Code, Cursor, Windsurf, OpenAI Codex CLI). The agent will follow these steps to install and verify the `ciso-security-audit` skill automatically.

---

## Instructions for the AI Agent

Your task is to install the **`ciso-security-audit`** skill from `https://github.com/ShubhamJain-23/CISOforAgents.git` into the user's coding-agent skills directory and verify that its Python pipeline and self-tests work.

### Step 1 — Clone the Repository to a Temporary Directory
Run:
```bash
git clone --depth 1 https://github.com/ShubhamJain-23/CISOforAgents.git /tmp/CISOforAgents
```
*(On Windows PowerShell: `git clone --depth 1 https://github.com/ShubhamJain-23/CISOforAgents.git "$env:TEMP\CISOforAgents"`)*

### Step 2 — Detect Your Agent Environment & Copy the Skill
Identify which coding agent you are running inside and copy `ciso-security-audit/` to the matching skill path (prefer the **global** skills folder unless the user asks for project-local only):

| Agent | Global Skill Path | Project-Local Path |
|---|---|---|
| **Antigravity** | `~/.gemini/antigravity/skills/ciso-security-audit` | `.gemini/skills/ciso-security-audit` |
| **Claude Code** | `~/.claude/skills/ciso-security-audit` | `.claude/skills/ciso-security-audit` |
| **Cursor** | `~/.cursor/skills/ciso-security-audit` | `.cursor/skills/ciso-security-audit` |
| **Windsurf** | `~/.codeium/windsurf/skills/ciso-security-audit` | `.windsurf/skills/ciso-security-audit` |
| **OpenAI Codex CLI** | `~/.codex/skills/ciso-security-audit` | `.codex/skills/ciso-security-audit` |

**Linux / macOS:**
```bash
# Example for Claude Code (adjust SKILL_DEST from the table above)
SKILL_DEST="$HOME/.claude/skills/ciso-security-audit"
mkdir -p "$(dirname "$SKILL_DEST")"
rm -rf "$SKILL_DEST"
cp -R /tmp/CISOforAgents/ciso-security-audit "$SKILL_DEST"
chmod +x "$SKILL_DEST/scripts/run_scanners.sh"
```

**Windows PowerShell:**
```powershell
# Example for Antigravity (adjust $SkillDest from the table above)
$SkillDest = "$env:USERPROFILE\.gemini\antigravity\skills\ciso-security-audit"
New-Item -ItemType Directory -Force -Path (Split-Path $SkillDest) | Out-Null
if (Test-Path $SkillDest) { Remove-Item -Recurse -Force $SkillDest }
Copy-Item -Recurse "$env:TEMP\CISOforAgents\ciso-security-audit" $SkillDest
```

*(If running in Cursor or Windsurf without native skill directory discovery, also add a rule pointing to `$SKILL_DEST/SKILL.md`.)*

### Step 3 — Verify Installation & Run the Built-In Eval Suite
Check Python 3 availability and execute the skill's built-in end-to-end test suite:

```bash
python3 --version
python3 "$SKILL_DEST/evals/run_evals.py"
```

Expected output ends with:
```text
ALL V2.0 EVAL TESTS PASSED
```

### Step 4 — Optional: Install Recommended Local Scanners
The skill works without external scanners (falling back to manual code review and marking coverage gaps honestly), but installing these tools maximizes automated coverage:

```bash
pip install semgrep bandit pip-audit checkov zizmor
# Optional OS-level binaries (macOS/Linux):
# brew install gitleaks trivy osv-scanner hadolint syft actionlint
```

### Step 5 — Clean Up & Confirm to the User
Remove `/tmp/CISOforAgents` (or `$env:TEMP\CISOforAgents`) and tell the user:
1. Exact path where `ciso-security-audit` was installed.
2. Result of `evals/run_evals.py`.
3. Which optional scanners (`semgrep`, `bandit`, `gitleaks`, `trivy`, `pip-audit`, etc.) are available vs missing on this machine.
