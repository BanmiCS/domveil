#!/usr/bin/env bash
set -euo pipefail

# Clear any lingering global effort override so Sonnet runs don't burn max quota
unset CLAUDE_CODE_EFFORT_LEVEL

AGY_MODEL="${AGY_MODEL:-gemini-4-carbon-high}"
MAX_TURNS="${MAX_TURNS:-22}"
MAX_RETRIES="${MAX_RETRIES:-2}"
COOLDOWN_SEC="${COOLDOWN_SEC:-12}"
REDTEAM_EVERY="${REDTEAM_EVERY:-3}"

mkdir -p .autopilot-logs artifacts dist

update_status() {
  local PHASE="$1"
  local DONE TOTAL
  DONE="$(grep -c '^- \[x\]' TASKS.md || true)"
  TOTAL="$(grep -c '^- \[' TASKS.md || true)"
  cat <<STATUS > .autopilot-logs/STATUS.md
# veil-mcp Autopilot Status
- Updated: $(date '+%Y-%m-%d %H:%M:%S')
- Progress: ${DONE}/${TOTAL} tickets complete
- Current state: ${PHASE}
- Latest commits:
$(git log -n 5 --oneline 2>/dev/null || echo "  (none)")
STATUS
}

command -v claude >/dev/null || { echo "Install Claude Code first."; exit 1; }
command -v agy >/dev/null || { echo "Install Antigravity CLI (agy) first."; exit 1; }
agy login --status >/dev/null || { echo "Run 'agy login' first."; exit 1; }

ALLOWED_TOOLS="Read,Edit,Write,Glob,Grep,Bash(pnpm *),Bash(npx *),Bash(node *),Bash(git status*),Bash(git diff*),Bash(git add*),Bash(git commit*),Bash(git log*),Bash(ls *),Bash(mkdir *),Bash(zip *),Bash(ffmpeg *),Bash(gitleaks *),Bash(semgrep *)"
DISALLOWED_TOOLS="Bash(rm *),Bash(npm publish*),Bash(git push*)"

COMPLETED_THIS_RUN=0

next_ticket() {
  node -e '
    const fs = require("fs");
    const lines = fs.readFileSync("TASKS.md", "utf8").split("\n");
    const hit = lines.find(l => /^- \[ \] T\d+/.test(l));
    if (hit) console.log(hit);
  '
}

run_static_sec() {
  if command -v gitleaks >/dev/null; then
    gitleaks detect --no-git --source . --redact || return 1
  fi
  if command -v semgrep >/dev/null && [ -d packages ]; then
    semgrep --config auto --severity ERROR --quiet packages || true
  fi
}

run_redteam() {
  update_status "Red-team audit via agy ($AGY_MODEL)"
  echo ">>> [AGY RED-TEAM | $AGY_MODEL] Checking for real bypasses..."
  local RT_PROMPT="You are an adversarial browser-agent security researcher auditing veil-mcp. Read packages/core, packages/mcp-proxy, and packages/honeypot WITHOUT editing packages/core or packages/mcp-proxy. Invent up to 2 realistic bypass traps (e.g., nested Shadow DOM, CSS clip-path/transform offscreen, SVG text, HTTP 307 redirect leak, or poisoned WebMCP schema). Add them to packages/honeypot/traps/ and run pnpm test:attacks. If any trap bypasses veil-mcp, append '- [ ] T1X [opus]: Fix red-team bypass ...' to TASKS.md and commit ONLY the new trap + TASKS.md. If all traps are blocked, append one line to .autopilot-logs/redteam.log and exit."
  set +e
  agy -p "$RT_PROMPT" --model "$AGY_MODEL" 2>&1 | tee -a .autopilot-logs/redteam.log
  local RC=$?
  set -e
  if [ "$RC" -eq 3 ]; then
    echo "!!! agy quota hit (exit 3). Continuing builder loop without red-team pass."
  fi
}

while true; do
  TICKET="$(next_ticket)"
  if [ -z "$TICKET" ]; then
    run_static_sec || true
    update_status "COMPLETE — Review artifacts/ and RELEASE_CHECKLIST.md"
    echo ">>> ALL TICKETS COMPLETE. Review artifacts/ and RELEASE_CHECKLIST.md before publishing."
    osascript -e 'display notification "All veil-mcp tickets done. Review artifacts/ before launch." with title "veil-mcp Autopilot"' 2>/dev/null || true
    break
  fi

  TICKET_ID="$(echo "$TICKET" | awk '{print $3}')"
  MODEL="sonnet"
  EFFORT="medium"
  if echo "$TICKET" | grep -q '\[opus\]'; then
    MODEL="opus"
    EFFORT="high"
  fi

  update_status "Building $TICKET_ID ($MODEL / $EFFORT)"
  echo "============================================================"
  echo ">>> $TICKET_ID | claude --model $MODEL --effort $EFFORT"
  echo "============================================================"

  ATTEMPT=1
  SUCCESS=0
  while [ "$ATTEMPT" -le "$MAX_RETRIES" ]; do
    PROMPT="Read CLAUDE.md and TASKS.md. Implement ONLY this single ticket:
$TICKET

Rules:
- Follow every architecture, UI, and safety guardrail in CLAUDE.md.
- Run the full Mandatory Verification Gate before finishing.
- Once green, change ONLY this ticket's '- [ ]' to '- [x]' in TASKS.md and commit cleanly.
- Never weaken existing honeypot traps, never run rm, and never publish externally."

    set +e
    claude -p "$PROMPT" \
      --model "$MODEL" \
      --effort "$EFFORT" \
      --fallback-model sonnet \
      --max-turns "$MAX_TURNS" \
      --no-session-persistence \
      --permission-mode dontAsk \
      --allowedTools "$ALLOWED_TOOLS" \
      --disallowedTools "$DISALLOWED_TOOLS" \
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
    echo "!!! PAUSED: Inspect .autopilot-logs/${TICKET_ID}-attempt-*.log"
    osascript -e "display notification \"Autopilot paused on $TICKET_ID.\" with title \"veil-mcp Autopilot\"" 2>/dev/null || true
    exit 1
  fi

  COMPLETED_THIS_RUN=$((COMPLETED_THIS_RUN + 1))
  if [ "$COMPLETED_THIS_RUN" -ge 4 ] && [ $((COMPLETED_THIS_RUN % REDTEAM_EVERY)) -eq 0 ]; then
    run_redteam
  fi

  echo ">>> Cooling down M4 Air (${COOLDOWN_SEC}s)..."
  sleep "$COOLDOWN_SEC"
done
