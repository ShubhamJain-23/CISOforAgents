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
  local tool="$1" status="$2" exit_code="$3" version="$4" cmd="$5" out_file="$6" err_msg="$7"
  if [ "$FIRST_STATUS" -eq 0 ]; then echo "," >> "$STATUS_FILE"; fi
  FIRST_STATUS=0
  printf '  {"tool": "%s", "status": "%s", "exit_code": %s, "version": "%s", "command": "%s", "output_file": "%s", "error": "%s"}' \
    "$tool" "$status" "$exit_code" "$(json_escape "$version")" "$(json_escape "$cmd")" "$(json_escape "$out_file")" "$(json_escape "$err_msg")" >> "$STATUS_FILE"
}

record_gap() {
  local tool="$1" reason="$2" install_cmd="$3"
  if [ "$FIRST_GAP" -eq 0 ]; then echo "," >> "$GAPS_FILE"; fi
  FIRST_GAP=0
  printf '  {"tool": "%s", "reason": "%s", "install": "%s"}' \
    "$tool" "$(json_escape "$reason")" "$(json_escape "$install_cmd")" >> "$GAPS_FILE"
}

run_tool() {
  local tool="$1" install_cmd="$2" out_file="$3" ok_codes="$4"
  shift 4
  local cmd_str="$*"
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "[-] Skipping $tool (not installed)"
    record_status "$tool" "skipped" "-1" "not installed" "$cmd_str" "" "not installed"
    record_gap "$tool" "not_installed" "$install_cmd"
    return
  fi

  local ver
  ver="$("$tool" --version 2>/dev/null | head -n 1 || echo "unknown")"
  local err_file="$LOG_DIR/${tool}.err"
  local full_out="$RAW_DIR/$out_file"

  echo "[+] Running $tool..."
  "$@" > "$full_out" 2> "$err_file"
  local rc=$?

  local ok=0
  for code in $ok_codes; do
    if [ "$rc" -eq "$code" ]; then ok=1; break; fi
  done

  if [ "$ok" -eq 1 ] && [ -s "$full_out" ]; then
    record_status "$tool" "ok" "$rc" "$ver" "$cmd_str" "$out_file" ""
  elif [ "$ok" -eq 1 ] && [ ! -s "$full_out" ]; then
    local err_txt
    err_txt="$(head -c 300 "$err_file" 2>/dev/null || true)"
    record_status "$tool" "failed" "$rc" "$ver" "$cmd_str" "$out_file" "empty output: $err_txt"
    record_gap "$tool" "empty_output_exit_${rc}" "$install_cmd"
  else
    local err_txt
    err_txt="$(head -c 300 "$err_file" 2>/dev/null || true)"
    echo "[!] $tool failed (exit $rc): $err_txt"
    record_status "$tool" "failed" "$rc" "$ver" "$cmd_str" "$out_file" "$err_txt"
    record_gap "$tool" "failed_exit_${rc}: ${err_txt}" "$install_cmd"
  fi
}

# 1. SAST
run_tool semgrep "pip install semgrep" "semgrep.json" "0 1" semgrep --config p/owasp-top-ten --config p/secrets --json "$TARGET"

if find "$TARGET" -maxdepth 4 -name '*.py' -not -path '*/.*' | grep -q .; then
  run_tool bandit "pip install bandit" "bandit.json" "0 1" bandit -r "$TARGET" -f json
fi
if find "$TARGET" -maxdepth 4 -name '*.go' -not -path '*/.*' | grep -q .; then
  run_tool gosec "go install github.com/securego/gosec/v2/cmd/gosec@latest" "gosec.json" "0 1" bash -c "cd '$TARGET' && gosec -fmt=json ./..."
fi
if [ -f "$TARGET/Gemfile" ]; then
  run_tool brakeman "gem install brakeman" "brakeman.json" "0 3" brakeman -f json "$TARGET"
fi

# 2. Secrets (always redact)
if command -v gitleaks >/dev/null 2>&1; then
  ver="$(gitleaks version 2>/dev/null | head -n 1 || echo "unknown")"
  err_file="$LOG_DIR/gitleaks.err"
  echo "[+] Running gitleaks (--redact)..."
  gitleaks detect --redact --source "$TARGET" --report-format json --report-path "$RAW_DIR/gitleaks.json" > "$LOG_DIR/gitleaks.out" 2> "$err_file"
  rc=$?
  if [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ]; then
    record_status "gitleaks" "ok" "$rc" "$ver" "gitleaks detect --redact --source $TARGET" "gitleaks.json" ""
  else
    err_txt="$(head -c 300 "$err_file" 2>/dev/null || true)"
    record_status "gitleaks" "failed" "$rc" "$ver" "gitleaks detect --redact --source $TARGET" "" "$err_txt"
    record_gap "gitleaks" "failed_exit_${rc}" "brew install gitleaks"
  fi
elif command -v trufflehog >/dev/null 2>&1; then
  run_tool trufflehog "brew install trufflehog" "trufflehog.json" "0 183" trufflehog filesystem "$TARGET" --json
else
  echo "[-] Skipping gitleaks/trufflehog (not installed)"
  record_status "gitleaks" "skipped" "-1" "not installed" "gitleaks detect --redact" "" "not installed"
  record_gap "gitleaks" "not_installed" "brew install gitleaks (or trufflehog)"
fi

# 3. Dependencies / SCA
run_tool osv-scanner "go install github.com/google/osv-scanner/cmd/osv-scanner@latest" "osv.json" "0 1" osv-scanner --format json -r "$TARGET"

REQ_FILES="$(find "$TARGET" -maxdepth 4 -name 'requirements*.txt' -not -path '*/.*')"
if [ -n "$REQ_FILES" ]; then
  if command -v pip-audit >/dev/null 2>&1; then
    ver="$(pip-audit --version 2>/dev/null | head -n 1 || echo "unknown")"
    first_req="$(printf '%s\n' "$REQ_FILES" | head -n 1)"
    run_tool pip-audit "pip install pip-audit" "pip_audit.json" "0 1" pip-audit -r "$first_req" -f json
  else
    record_status "pip-audit" "skipped" "-1" "not installed" "pip-audit -r <req>" "" "not installed"
    record_gap "pip-audit" "not_installed" "pip install pip-audit"
  fi
fi

if [ -f "$TARGET/package-lock.json" ]; then
  run_tool npm "Install Node.js / npm" "npm_audit.json" "0 1" bash -c "cd '$TARGET' && npm audit --json"
fi
if [ -f "$TARGET/yarn.lock" ]; then
  run_tool yarn "npm install -g yarn" "yarn_audit.json" "0 1 2 4 8 16" bash -c "cd '$TARGET' && yarn audit --json"
fi
if [ -f "$TARGET/pnpm-lock.yaml" ]; then
  run_tool pnpm "npm install -g pnpm" "pnpm_audit.json" "0 1" bash -c "cd '$TARGET' && pnpm audit --json"
fi

# 4. IaC, Containers & CI/CD
run_tool trivy "brew install trivy" "trivy_fs.json" "0 1" trivy fs --scanners vuln,secret,misconfig --format json "$TARGET"

if find "$TARGET" -maxdepth 4 \( -name '*.tf' -o -name 'Dockerfile*' -o -name '*.yaml' -o -name '*.yml' \) | grep -q .; then
  run_tool checkov "pip install checkov" "checkov.json" "0 1" checkov -d "$TARGET" -o json
fi

DOCKERFILES="$(find "$TARGET" -maxdepth 5 \( -name 'Dockerfile*' -o -name '*.dockerfile' \) -not -path '*/.*')"
if [ -n "$DOCKERFILES" ]; then
  if command -v hadolint >/dev/null 2>&1; then
    ver="$(hadolint --version 2>/dev/null | head -n 1 || echo "unknown")"
    echo "[+] Running hadolint on Dockerfiles..."
    echo "$DOCKERFILES" | xargs hadolint -f json > "$RAW_DIR/hadolint.json" 2> "$LOG_DIR/hadolint.err"
    rc=$?
    if [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ]; then
      record_status "hadolint" "ok" "$rc" "$ver" "hadolint -f json <Dockerfiles>" "hadolint.json" ""
    else
      err_txt="$(head -c 300 "$LOG_DIR/hadolint.err" 2>/dev/null || true)"
      record_status "hadolint" "failed" "$rc" "$ver" "hadolint -f json <Dockerfiles>" "hadolint.json" "$err_txt"
      record_gap "hadolint" "failed_exit_${rc}" "brew install hadolint"
    fi
  else
    record_status "hadolint" "skipped" "-1" "not installed" "hadolint -f json" "" "not installed"
    record_gap "hadolint" "not_installed" "brew install hadolint"
  fi
fi

if [ -d "$TARGET/.github/workflows" ]; then
  run_tool zizmor "pip install zizmor" "zizmor.json" "0 1" zizmor --format json "$TARGET/.github/workflows"
  run_tool actionlint "brew install actionlint" "actionlint.json" "0 1" actionlint -format '{{json .}}' "$TARGET/.github/workflows"/*.y*ml
fi

# 5. SBOM
run_tool syft "brew install syft" "sbom.cdx.json" "0" syft "$TARGET" -o cyclonedx-json

echo "" >> "$STATUS_FILE"
echo ']}' >> "$STATUS_FILE"
echo "" >> "$GAPS_FILE"
echo ']}' >> "$GAPS_FILE"

# Scrub any unredacted secrets from raw outputs on disk
if command -v python3 >/dev/null 2>&1; then
  python3 "$SCRIPT_DIR/redact.py" "$RAW_DIR" >/dev/null 2>&1 || true
fi

echo "[*] Scan complete. Outputs in $OUT_DIR"
