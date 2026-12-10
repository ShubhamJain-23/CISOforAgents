#!/usr/bin/env bash
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="."
OUT_DIR=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    *)
      TARGET="$1"
      shift
      ;;
  esac
done

TARGET="$(cd "$TARGET" && pwd)"
if [ -z "$OUT_DIR" ]; then
  TARGET_NAME="$(basename "$TARGET")"
  OUT_DIR="${TMPDIR:-/tmp}/ciso-audit-${TARGET_NAME}"
fi

RAW_DIR="$OUT_DIR/raw"
LOG_DIR="$OUT_DIR/logs"
mkdir -p "$RAW_DIR" "$LOG_DIR"
printf "*\n" > "$OUT_DIR/.gitignore"

STATUS_FILE="$RAW_DIR/scanner_status.json"
GAPS_FILE="$RAW_DIR/coverage_gaps.json"

echo '{"scanners": [' > "$STATUS_FILE"
echo '{"missing_or_failed_tools": [' > "$GAPS_FILE"
FIRST_STATUS=1
FIRST_GAP=1

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' '
}

record_status() {
  local tool="$1" status="$2" stage="$3" verified="$4" exit_code="$5" version="$6" cmd="$7" out_file="$8" err_msg="$9"
  if [ "$FIRST_STATUS" -eq 0 ]; then echo "," >> "$STATUS_FILE"; fi
  FIRST_STATUS=0
  printf '  {"tool": "%s", "status": "%s", "lifecycle_stage": "%s", "coverage_verified": %s, "exit_code": %s, "version": "%s", "command": "%s", "output_file": "%s", "error": "%s"}' \
    "$tool" "$status" "$stage" "$verified" "$exit_code" "$(json_escape "$version")" "$(json_escape "$cmd")" "$(json_escape "$out_file")" "$(json_escape "$err_msg")" >> "$STATUS_FILE"
}

record_gap() {
  local tool="$1" reason="$2" install_cmd="$3"
  if [ "$FIRST_GAP" -eq 0 ]; then echo "," >> "$GAPS_FILE"; fi
  FIRST_GAP=0
  printf '  {"tool": "%s", "reason": "%s", "install": "%s"}' \
    "$tool" "$(json_escape "$reason")" "$(json_escape "$install_cmd")" >> "$GAPS_FILE"
}

run_tool_in_dir() {
  local workdir="$1" tool="$2" install_cmd="$3" out_file="$4" ok_codes="$5"
  shift 5
  local cmd_str="$*"
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "[-] Skipping $tool (not installed)"
    record_status "$tool" "skipped" "skipped" "false" "-1" "not installed" "$cmd_str" "" "not installed"
    record_gap "$tool" "not_installed" "$install_cmd"
    return
  fi

  local ver err_file full_out rc ok=0 err_txt
  ver="$("$tool" --version 2>/dev/null | head -n 1 || echo "unknown")"
  err_file="$LOG_DIR/${out_file%.json}.err"
  full_out="$RAW_DIR/$out_file"

  echo "[+] Running $tool in $workdir..."
  (cd "$workdir" && "$@") > "$full_out" 2> "$err_file"
  rc=$?

  for code in $ok_codes; do
    if [ "$rc" -eq "$code" ]; then ok=1; break; fi
  done

  if [ "$ok" -eq 1 ] && [ -s "$full_out" ]; then
    record_status "$tool" "ok" "executed" "true" "$rc" "$ver" "$cmd_str" "$out_file" ""
  elif [ "$ok" -eq 1 ] && [ ! -s "$full_out" ]; then
    err_txt="$(head -c 300 "$err_file" 2>/dev/null || true)"
    record_status "$tool" "failed" "failed" "false" "$rc" "$ver" "$cmd_str" "$out_file" "empty output: $err_txt"
    record_gap "$tool" "empty_output_exit_${rc}" "$install_cmd"
  else
    err_txt="$(head -c 300 "$err_file" 2>/dev/null || true)"
    echo "[!] $tool failed (exit $rc): $err_txt"
    record_status "$tool" "failed" "failed" "false" "$rc" "$ver" "$cmd_str" "$out_file" "$err_txt"
    record_gap "$tool" "failed_exit_${rc}: ${err_txt}" "$install_cmd"
  fi
}

# 1. SAST
run_tool_in_dir "$TARGET" semgrep "pip install semgrep" "semgrep.json" "0 1" semgrep --config p/owasp-top-ten --config p/secrets --json "$TARGET"

if find "$TARGET" -maxdepth 6 -name '*.py' -not -path '*/.*' -print -quit | grep -q .; then
  run_tool_in_dir "$TARGET" bandit "pip install bandit" "bandit.json" "0 1" bandit -r "$TARGET" -f json
fi

# Monorepo-aware Go scanning (no bash -c string interpolation)
go_idx=0
while IFS= read -r -d '' gomod; do
  go_dir="$(dirname "$gomod")"
  run_tool_in_dir "$go_dir" gosec "go install github.com/securego/gosec/v2/cmd/gosec@latest" "gosec_${go_idx}.json" "0 1" gosec -fmt=json ./...
  go_idx=$((go_idx + 1))
done < <(find "$TARGET" -maxdepth 5 -name 'go.mod' -not -path '*/.*' -print0)

if [ -f "$TARGET/Gemfile" ]; then
  run_tool_in_dir "$TARGET" brakeman "gem install brakeman" "brakeman.json" "0 3" brakeman -f json "$TARGET"
fi

# 2. Secrets (scan git history when .git exists; always --redact)
if command -v gitleaks >/dev/null 2>&1; then
  ver="$(gitleaks version 2>/dev/null | head -n 1 || echo "unknown")"
  err_file="$LOG_DIR/gitleaks.err"
  echo "[+] Running gitleaks (--redact)..."
  if [ -d "$TARGET/.git" ]; then
    gitleaks detect --redact --source "$TARGET" --report-format json --report-path "$RAW_DIR/gitleaks.json" > "$LOG_DIR/gitleaks.out" 2> "$err_file"
  else
    gitleaks detect --no-git --redact --source "$TARGET" --report-format json --report-path "$RAW_DIR/gitleaks.json" > "$LOG_DIR/gitleaks.out" 2> "$err_file"
  fi
  rc=$?
  if [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ]; then
    record_status "gitleaks" "ok" "executed" "true" "$rc" "$ver" "gitleaks detect --redact" "gitleaks.json" ""
  else
    err_txt="$(head -c 300 "$err_file" 2>/dev/null || true)"
    record_status "gitleaks" "failed" "failed" "false" "$rc" "$ver" "gitleaks detect --redact" "" "$err_txt"
    record_gap "gitleaks" "failed_exit_${rc}" "brew install gitleaks"
  fi
elif command -v trufflehog >/dev/null 2>&1; then
  run_tool_in_dir "$TARGET" trufflehog "brew install trufflehog" "trufflehog.json" "0 183" trufflehog filesystem "$TARGET" --json
else
  echo "[-] Skipping gitleaks/trufflehog (not installed)"
  record_status "gitleaks" "skipped" "skipped" "false" "-1" "not installed" "gitleaks detect --redact" "" "not installed"
  record_gap "gitleaks" "not_installed" "brew install gitleaks (or trufflehog)"
fi

# 3. Dependencies / SCA (monorepo-aware across ALL manifests)
run_tool_in_dir "$TARGET" osv-scanner "go install github.com/google/osv-scanner/cmd/osv-scanner@latest" "osv.json" "0 1" osv-scanner --format json -r "$TARGET"

req_idx=0
while IFS= read -r -d '' req_file; do
  run_tool_in_dir "$(dirname "$req_file")" pip-audit "pip install pip-audit" "pip_audit_${req_idx}.json" "0 1" pip-audit -r "$req_file" -f json
  req_idx=$((req_idx + 1))
done < <(find "$TARGET" -maxdepth 6 -name 'requirements*.txt' -not -path '*/.*' -not -path '*/node_modules/*' -print0)

npm_idx=0
while IFS= read -r -d '' lockf; do
  run_tool_in_dir "$(dirname "$lockf")" npm "Install Node.js / npm" "npm_audit_${npm_idx}.json" "0 1" npm audit --json
  npm_idx=$((npm_idx + 1))
done < <(find "$TARGET" -maxdepth 6 -name 'package-lock.json' -not -path '*/node_modules/*' -print0)

yarn_idx=0
while IFS= read -r -d '' lockf; do
  run_tool_in_dir "$(dirname "$lockf")" yarn "npm install -g yarn" "yarn_audit_${yarn_idx}.json" "0 1 2 4 8 16" yarn audit --json
  yarn_idx=$((yarn_idx + 1))
done < <(find "$TARGET" -maxdepth 6 -name 'yarn.lock' -not -path '*/node_modules/*' -print0)

pnpm_idx=0
while IFS= read -r -d '' lockf; do
  run_tool_in_dir "$(dirname "$lockf")" pnpm "npm install -g pnpm" "pnpm_audit_${pnpm_idx}.json" "0 1" pnpm audit --json
  pnpm_idx=$((pnpm_idx + 1))
done < <(find "$TARGET" -maxdepth 6 -name 'pnpm-lock.yaml' -not -path '*/node_modules/*' -print0)

# 4. IaC, Containers & CI/CD
run_tool_in_dir "$TARGET" trivy "brew install trivy" "trivy_fs.json" "0 1" trivy fs --scanners vuln,secret,misconfig --format json "$TARGET"

if find "$TARGET" -maxdepth 5 \( -name '*.tf' -o -name 'Dockerfile*' -o -name '*.yaml' -o -name '*.yml' \) -not -path '*/node_modules/*' -print -quit | grep -q .; then
  run_tool_in_dir "$TARGET" checkov "pip install checkov" "checkov.json" "0 1" checkov -d "$TARGET" -o json
fi

mapfile -d '' DOCKERFILES < <(find "$TARGET" -maxdepth 6 \( -name 'Dockerfile*' -o -name '*.dockerfile' \) -not -path '*/.*' -not -path '*/node_modules/*' -print0 2>/dev/null)
if [ "${#DOCKERFILES[@]}" -gt 0 ]; then
  run_tool_in_dir "$TARGET" hadolint "brew install hadolint" "hadolint.json" "0 1" hadolint -f json "${DOCKERFILES[@]}"
fi

if [ -d "$TARGET/.github/workflows" ]; then
  run_tool_in_dir "$TARGET" zizmor "pip install zizmor" "zizmor.json" "0 1" zizmor --format json "$TARGET/.github/workflows"
  mapfile -d '' WF_FILES < <(find "$TARGET/.github/workflows" -maxdepth 2 \( -name '*.yml' -o -name '*.yaml' \) -print0 2>/dev/null)
  if [ "${#WF_FILES[@]}" -gt 0 ]; then
    run_tool_in_dir "$TARGET" actionlint "brew install actionlint" "actionlint.json" "0 1" actionlint -format '{{json .}}' "${WF_FILES[@]}"
  fi
fi

# 5. SBOM
run_tool_in_dir "$TARGET" syft "brew install syft" "sbom.cdx.json" "0" syft "$TARGET" -o cyclonedx-json

echo "" >> "$STATUS_FILE"
echo ']}' >> "$STATUS_FILE"
echo "" >> "$GAPS_FILE"
echo ']}' >> "$GAPS_FILE"

if command -v python3 >/dev/null 2>&1; then
  python3 "$SCRIPT_DIR/redact.py" "$RAW_DIR" >/dev/null 2>&1 || true
fi

echo "[*] Scan complete. Outputs in $OUT_DIR"
