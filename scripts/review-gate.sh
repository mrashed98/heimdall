#!/usr/bin/env bash
# A push needs a /review-pr PASS for the exact tree it pushes. Verdicts are
# kept per tree id in the repo's common git dir (shared by every worktree),
# so a fix committed after the review changes the tree and needs its own.
#
#   scripts/review-gate.sh record PASS|FAIL [tree]  record a verdict (default:
#                                                   HEAD's tree; refuses a
#                                                   checkout with uncommitted
#                                                   changes)
#   scripts/review-gate.sh check [rev...]           exit 1 unless each rev
#                                                   (default HEAD) has a PASS
#   scripts/review-gate.sh claude-hook              Claude Code PreToolUse hook
#                                                   for `git push` and
#                                                   `gh pr create` (.claude/settings.json)
#
# HEIMDALL_SKIP_AI_REVIEW=1 (in the environment, or prefixed to the command
# for the Claude hook) skips the gate, saying so.
set -euo pipefail

SKIP_HINT="run /review-pr on it (it records the verdict), or prefix HEIMDALL_SKIP_AI_REVIEW=1 to push anyway"

verdicts() { echo "$(git rev-parse --path-format=absolute --git-common-dir)/review-pr/verdicts"; }

record() {
  local verdict="${1:-}" tree="${2:-}"
  [[ "$verdict" == PASS || "$verdict" == FAIL ]] || { echo "review-gate: record PASS|FAIL [tree]" >&2; exit 2; }
  if [[ -z "$tree" ]]; then
    if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
      echo "review-gate: uncommitted changes; commit them first, a verdict is for a committed tree" >&2; exit 1
    fi
    tree="$(git rev-parse 'HEAD^{tree}')"
  fi
  git cat-file -e "$tree^{tree}" 2>/dev/null || { echo "review-gate: '$tree' is not a tree" >&2; exit 2; }
  mkdir -p "$(verdicts)"
  echo "$verdict" > "$(verdicts)/$tree"
  echo "review-gate: $verdict recorded for tree $tree"
}

check() {
  if [[ "${HEIMDALL_SKIP_AI_REVIEW:-}" == 1 ]]; then
    echo "review-gate: SKIPPED (HEIMDALL_SKIP_AI_REVIEW=1)" >&2; return 0
  fi
  local rev tree bad=0
  (($#)) || set -- HEAD
  for rev in "$@"; do
    tree="$(git rev-parse "$rev^{tree}")"
    if [[ "$(cat "$(verdicts)/$tree" 2>/dev/null || true)" != PASS ]]; then
      echo "review-gate: $(git rev-parse --short "$rev") (tree ${tree:0:12}) has no /review-pr PASS; $SKIP_HINT" >&2
      bad=1
    fi
  done
  return "$bad"
}

# Reads the tool call ({"tool_input":{"command":...},"cwd":...}) on stdin.
# Exit 2 blocks the call and shows stderr to the agent.
claude_hook() {
  local parsed cmd cwd top
  parsed="$(python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("cwd") or "."); print((d.get("tool_input") or {}).get("command") or "")')"
  cwd="${parsed%%$'\n'*}"
  cmd="${parsed#*$'\n'}"
  grep -Eq '(^|[;&|(]|&&)[[:space:]]*(git([[:space:]]+-C[[:space:]]+[^[:space:]]+)?[[:space:]]+push|gh[[:space:]]+pr[[:space:]]+create)\b' <<<"$cmd" || exit 0
  if grep -q 'HEIMDALL_SKIP_AI_REVIEW=1' <<<"$cmd"; then
    echo "review-gate: SKIPPED for this command (HEIMDALL_SKIP_AI_REVIEW=1)" >&2; exit 0
  fi
  # Deleting a remote branch pushes no tree.
  grep -Eq 'git[^;&|]*push[^;&|]*(--delete|[[:space:]]-d[[:space:]]|[[:space:]]:[^[:space:]]+)' <<<"$cmd" && exit 0
  # The repo the command runs in: `cd <dir>` or `git -C <dir>` first, else the session's cwd.
  local dir
  dir="$(sed -nE 's/^[[:space:]]*cd[[:space:]]+("([^"]+)"|([^[:space:];&]+)).*/\2\3/p' <<<"$cmd" | head -n 1)"
  [[ -n "$dir" ]] || dir="$(sed -nE 's/.*git[[:space:]]+-C[[:space:]]+("([^"]+)"|([^[:space:];&]+))[[:space:]]+push.*/\2\3/p' <<<"$cmd" | head -n 1)"
  [[ "$dir" == /* ]] || dir="$cwd/${dir:-.}"
  top="$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null)" || exit 0
  # Only this repository gates its pushes.
  [[ -x "$top/scripts/review-gate.sh" ]] || exit 0
  cd "$top"
  check HEAD || exit 2
}

cmd="${1:-}"; shift || true
case "$cmd" in
  record) record "$@" ;;
  check) check "$@" ;;
  claude-hook) claude_hook ;;
  *) echo "review-gate: usage: record PASS|FAIL [tree] | check [rev...] | claude-hook" >&2; exit 2 ;;
esac
