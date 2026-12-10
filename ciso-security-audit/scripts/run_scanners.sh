#!/usr/bin/env bash
set -u

TARGET="${1:-.}"
OUT_DIR="audit-output/raw"
mkdir -p "$OUT_DIR"

GAPS_FILE="$OUT_DIR/coverage_gaps.json"
echo '{"missing_tools": [' > "$GAPS_FILE"
FIRST_GAP=1

record_gap() {
  local tool="$1"
  local install_cmd="$2"
  if [ "$FIRST_GAP" -eq 0 ]; then
    echo "," >> "$GAPS_FILE"
  fi
  FIRST_GAP=0
  printf '  {"tool": "%s", "install": "%s"}' "$tool" "$install_cmd" >> "$GAPS_FILE"
}

run_if_present() {
  local tool="$1"
  local install_cmd="$2"
  local out_file="$3"
  shift 3
  if command -v "$tool" >/dev/null 2>&1; then
    echo "[+] Running $tool..."
    "$@" > "$OUT_DIR/$out_file" 2>/dev/null || true
  else
    echo "[-] Skipping $tool (not installed)"
    record_gap "$tool" "$install_cmd"
  fi
}

# SAST
run_if_present semgrep "pip install semgrep" "semgrep.json" semgrep --config p/owasp-top-ten --config p/secrets --json "$TARGET"
run_if_present bandit "pip install bandit" "bandit.json" bandit -r "$TARGET" -f json
run_if_present gosec "go install github.com/securego/gosec/v2/cmd/gosec@latest" "gosec.json" gosec -fmt=json "$TARGET/..."
run_if_present brakeman "gem install brakeman" "brakeman.json" brakeman -f json "$TARGET"

# Secrets
if command -v gitleaks >/dev/null 2>&1; then
  echo "[+] Running gitleaks..."
  gitleaks detect --source "$TARGET" --report-format json --report-path "$OUT_DIR/gitleaks.json" >/dev/null 2>&1 || true
elif command -v trufflehog >/dev/null 2>&1; then
  echo "[+] Running trufflehog..."
  trufflehog filesystem "$TARGET" --json > "$OUT_DIR/trufflehog.json" 2>/dev/null || true
else
  echo "[-] Skipping gitleaks/trufflehog (not installed)"
  record_gap "gitleaks" "brew install gitleaks (or download from github.com/gitleaks/gitleaks)"
fi

# Dependencies / SCA
run_if_present osv-scanner "go install github.com/google/osv-scanner/cmd/osv-scanner@latest" "osv.json" osv-scanner --format json -r "$TARGET"
run_if_present pip-audit "pip install pip-audit" "pip_audit.json" pip-audit -f json
if [ -f "$TARGET/package-lock.json" ] && command -v npm >/dev/null 2>&1; then
  echo "[+] Running npm audit..."
  (cd "$TARGET" && npm audit --json) > "$OUT_DIR/npm_audit.json" 2>/dev/null || true
fi

# IaC & Containers
run_if_present trivy "brew install trivy" "trivy_fs.json" trivy fs --format json "$TARGET"
run_if_present checkov "pip install checkov" "checkov.json" checkov -d "$TARGET" -o json
run_if_present hadolint "brew install hadolint" "hadolint.json" hadolint -f json "$TARGET/Dockerfile"

# SBOM
run_if_present syft "brew install syft" "sbom.cdx.json" syft "$TARGET" -o cyclonedx-json

echo "" >> "$GAPS_FILE"
echo ']}' >> "$GAPS_FILE"
echo "[*] Scan complete. Raw outputs in $OUT_DIR"
