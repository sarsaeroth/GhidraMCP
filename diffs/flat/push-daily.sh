#!/usr/bin/env bash
# Apply diffs 03..07 to the `custom` branch on 24h intervals.
# Kick off AFTER you've pushed 02 manually.
#
# Each step: sleep 24h, git apply -C1, commit, push.
# Safety: aborts if the working tree is dirty or if HEAD isn't `custom`.
#
# Logs to ./.push-daily.log inside the repo. Tail it to watch progress.

set -euo pipefail

REPO="$HOME/GhidraMCP"
DIFFS="$HOME/GhidraMCP/diffs/flat"
BRANCH="custom"
REMOTE="origin"
LOG="$REPO/.push-daily.log"

STEPS=(
  "03-data-types.diff|feat: data type management — list/create struct/enum + apply"
  "04-call-graph.diff|feat: call graph traversal — callers, callees, combined"
  "05-script-execution.diff|feat: run_script — execute Ghidra scripts via headless"
  "06-patch-editing.diff|feat: patch_bytes / read_bytes / assemble — in-place binary edits"
  "07-reanalysis.diff|feat: reanalyze + analysis_status — trigger and inspect auto-analysis"
)

log() { printf '[%s] %s\n' "$(date -Iseconds)" "$*" | tee -a "$LOG"; }

cd "$REPO"

log "push-daily.sh starting (pid $$). Will push ${#STEPS[@]} diffs at 24h intervals."

for step in "${STEPS[@]}"; do
  diff_file="${step%%|*}"
  title="${step#*|}"

  log "Sleeping 24h before $diff_file ..."
  sleep 86400

  current=$(git symbolic-ref --short HEAD)
  if [ "$current" != "$BRANCH" ]; then
    log "ABORT: expected branch '$BRANCH', got '$current'"
    exit 1
  fi
  if ! git diff --quiet || ! git diff --cached --quiet; then
    log "ABORT: working tree is dirty, refusing to apply $diff_file"
    git status --porcelain | tee -a "$LOG"
    exit 1
  fi

  log "Applying $diff_file"
  if ! git apply -C1 "$DIFFS/$diff_file" 2>&1 | tee -a "$LOG"; then
    log "ABORT: git apply failed for $diff_file"
    exit 1
  fi

  git add -A
  git commit -m "$title" 2>&1 | tee -a "$LOG"
  log "Pushing $BRANCH to $REMOTE ..."
  if ! git push "$REMOTE" "$BRANCH" 2>&1 | tee -a "$LOG"; then
    log "ABORT: git push failed for $diff_file (commit is local)"
    exit 1
  fi
  log "Pushed $diff_file"
done

log "All diffs pushed. Done."
