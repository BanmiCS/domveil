#!/usr/bin/env bash
# Secrets, known vulnerabilities and static analysis. Reads only, and fails on any finding or missing tool.
set -uo pipefail
cd "$(dirname "$0")/.."

for tool in gitleaks trivy semgrep jq; do
  command -v "$tool" >/dev/null || { echo "sec-audit: $tool is not installed" >&2; exit 2; }
done

failed=0
verdict() { # name, exit code, what it said
  if [ "$2" -eq 0 ]; then printf '  %-10s CLEAN\n' "$1"; else printf '  %-10s FAILED\n%s\n' "$1" "$3"; failed=1; fi
}

out=$(gitleaks detect --source . --redact --no-banner 2>&1); verdict gitleaks $? "$out"
out=$(trivy fs --scanners vuln,misconfig,secret --quiet --exit-code 1 . 2>&1); verdict trivy $? "$out"

# Findings do not change semgrep's exit code, so they are counted.
json=$(semgrep scan --config p/default --metrics=off --json --quiet . 2>/dev/null); code=$?
if [ "$code" -ne 0 ] || ! count=$(jq -e '.results | length' <<<"$json"); then
  verdict semgrep 1 "semgrep itself failed (exit $code)"
else
  verdict semgrep "$((count > 0))" "$(jq -r '.results[] | "    \(.path):\(.start.line) \(.check_id)"' <<<"$json")"
fi
exit "$failed"
