#!/usr/bin/env bash
set -euo pipefail
unset CLAUDE_CODE_EFFORT_LEVEL

AGY_MODEL="${AGY_MODEL:-gemini-4-carbon-high}"
MAX_TURNS="${MAX_TURNS:-25}"
MAX_RETRIES="${MAX_RETRIES:-2}"
COOLDOWN_SEC="${COOLDOWN_SEC:-12}"
REDTEAM_EVERY="${REDTEAM_EVERY:-3}"
DISALLOWED="Bash(rm *),Bash(npm publish*),Bash(git push*)"

mkdir -p .autopilot-logs artifacts dist

update_status() {
  local PHASE="$1" DONE TOTAL
  DONE="$(grep -c '^- \[x\]' TASKS.md || true)"
  TOTAL="$(grep -c '^- \[' TASKS.md || true)"
  printf "# veil-mcp Autopilot\n- Updated: %s\n- Progress: %s/%s\n- State: %s\n\n## Recent Commits\n%s\n" \
    "$(date '+%Y-%m-%d %H:%M:%S')" "$DONE" "$TOTAL" "$PHASE" \
    "$(git log -n 5 --oneline 2>/dev/null || echo '(none)')" > .autopilot-logs/STATUS.md
}

next_ticket() {
  node -e 'const fs=require("fs");const l=fs.readFileSync("TASKS.md","utf8").split("\n").find(x=>/^- \[ \] T\d+/.test(x));if(l)console.log(l);'
}

run_static_sec() {
  gitleaks detect --no-git --source . --redact || return 1
  [ -d packages ] && semgrep --config auto --severity ERROR --quiet packages || true
}

run_redteam() {
  update_status "Red-team audit via agy ($AGY_MODEL)"
  local RT_PROMPT="Adversarial security audit of veil-mcp. Read packages/core, packages/mcp-proxy, and packages/honeypot WITHOUT editing core or mcp-proxy. Add up to 2 realistic bypass traps (Shadow DOM, CSS clip-path/transform, SVG text, HTTP 307 redirect leak, or poisoned WebMCP schema) to packages/honeypot/traps/ and run pnpm test:attacks. If any bypasses veil-mcp, append '- [ ] T1X [opus]: Fix red-team bypass ...' to TASKS.md and commit ONLY the new trap + TASKS.md. Otherwise append one line to .autopilot-logs/redteam.log."
  set +e
  agy -p "$RT_PROMPT" --model "$AGY_MODEL" --mode auto 2>&1 | tee -a .autopilot-logs/redteam.log
  local RC=$?
  set -e
  [ "$RC" -eq 3 ] && echo "!!! agy quota hit (exit 3); continuing builder loop."
}

COMPLETED=0
while true; do
  TICKET="$(next_ticket)"
  if [ -z "$TICKET" ]; then
    run_static_sec || true
    update_status "COMPLETE — Review artifacts/ and RELEASE_CHECKLIST.md"
    osascript -e 'display notification "All veil-mcp tickets done. Review artifacts/." with title "veil-mcp Autopilot"' 2>/dev/null || true
    echo ">>> ALL TICKETS COMPLETE."
    break
  fi

  TICKET_ID="$(echo "$TICKET" | awk '{print $3}')"
  MODEL="sonnet"; EFFORT="medium"
  echo "$TICKET" | grep -q '\[opus\]' && { MODEL="opus"; EFFORT="high"; }

  update_status "Building $TICKET_ID ($MODEL / $EFFORT)"
  echo "=== $TICKET_ID ($MODEL / $EFFORT) ==="

  ATTEMPT=1; SUCCESS=0
  while [ "$ATTEMPT" -le "$MAX_RETRIES" ]; do
    PROMPT="Read CLAUDE.md and TASKS.md. Implement ONLY this ticket:
$TICKET
Follow every architecture, UI, and safety guardrail in CLAUDE.md. Run the Mandatory Verification Gate. Once green, change ONLY this ticket's '- [ ]' to '- [x]' in TASKS.md and git commit cleanly. Never weaken honeypot traps, never run rm, never publish externally."

    set +e
    claude -p "$PROMPT" \
      --model "$MODEL" --effort "$EFFORT" --fallback-model sonnet \
      --max-turns "$MAX_TURNS" --no-session-persistence \
      --permission-mode auto --disallowedTools "$DISALLOWED" \
      2>&1 | tee ".autopilot-logs/${TICKET_ID}-attempt-${ATTEMPT}.log"
    RC=$?
    set -e

    if [ "$RC" -eq 0 ] && grep -q "^- \[x\] ${TICKET_ID} " TASKS.md; then
      run_static_sec && { SUCCESS=1; break; }
    fi
    echo "!!! $TICKET_ID attempt $ATTEMPT failed (rc=$RC). Cooling down..."
    ATTEMPT=$((ATTEMPT + 1))
    sleep "$COOLDOWN_SEC"
  done

  if [ "$SUCCESS" -ne 1 ]; then
    update_status "PAUSED on $TICKET_ID after $MAX_RETRIES attempts"
    osascript -e "display notification \"Autopilot paused on $TICKET_ID.\" with title \"veil-mcp Autopilot\"" 2>/dev/null || true
    echo "!!! PAUSED on $TICKET_ID. Inspect .autopilot-logs/${TICKET_ID}-attempt-*.log"
    exit 1
  fi

  COMPLETED=$((COMPLETED + 1))
  [ "$COMPLETED" -ge 4 ] && [ $((COMPLETED % REDTEAM_EVERY)) -eq 0 ] && run_redteam
  sleep "$COOLDOWN_SEC"
done
