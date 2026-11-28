#!/usr/bin/env bash
# A push needs a /review-pr PASS for the exact tree of every commit it pushes.
# Verdicts are kept per tree id in the repo's common git dir (shared by every
# worktree), so a fix committed after the review needs its own.
#
# The gate is .githooks/pre-push: git hands it every pushed commit, however the
# push command was written. This script records and checks verdicts, installs
# that hook, and keeps agents from switching it off.
#
#   scripts/review-gate.sh record PASS|FAIL [tree]  record a verdict (default:
#                                                   HEAD's tree; refuses a
#                                                   checkout with uncommitted
#                                                   changes)
#   scripts/review-gate.sh check [rev...]           exit 1 unless each rev
#                                                   (default HEAD) has a PASS
#   scripts/review-gate.sh install                  make git run .githooks/pre-push
#                                                   (Claude Code SessionStart hook)
#   scripts/review-gate.sh claude-hook              Claude Code PreToolUse hook:
#                                                   blocks a command that would
#                                                   switch the gate off
#
# HEIMDALL_SKIP_AI_REVIEW=1 in the environment skips the check. An agent cannot
# set it (claude-hook), so pushing without a review is a person's call.
set -euo pipefail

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
      echo "review-gate: $(git rev-parse --short "$rev") (tree ${tree:0:12}) has no /review-pr PASS; run /review-pr on it, which records the verdict" >&2
      bad=1
    fi
  done
  return "$bad"
}

SHIM_MARK="review-gate shim"
install() {
  local hooks_path dir f
  hooks_path="$(git config core.hooksPath || true)"
  if [[ -n "$hooks_path" ]]; then
    [[ "$hooks_path" == .githooks ]] ||
      echo "review-gate: core.hooksPath is '$hooks_path', so .githooks/pre-push does not run; run make hooks" >&2
    return 0
  fi
  dir="$(git rev-parse --path-format=absolute --git-common-dir)/hooks"
  f="$dir/pre-push"
  if [[ -e "$f" ]] && ! grep -q "$SHIM_MARK" "$f"; then
    echo "review-gate: $f is not ours, so the push gate is not installed; merge .githooks/pre-push into it" >&2
    return 0
  fi
  mkdir -p "$dir"
  cat > "$f" <<EOF
#!/usr/bin/env bash
# $SHIM_MARK (scripts/review-gate.sh install): runs the checked-out
# branch's .githooks/pre-push, when it has one.
hook="\$(git rev-parse --show-toplevel)/.githooks/pre-push"
[[ -x "\$hook" ]] || exit 0
exec "\$hook" "\$@"
EOF
  chmod +x "$f"
}

# Reads the tool call as JSON on stdin and matches plain substrings of all of
# it, with no parsing that could fail and let the call through: it errs on
# blocking. Exit 2 blocks the call and shows stderr to the agent.
claude_hook() {
  local call why=""
  call="$(tr '[:upper:]' '[:lower:]')"
  case "$call" in
    *--no-verify*) why="--no-verify skips the push gate (.githooks/pre-push)" ;;
    *heimdall_skip_ai_review*) why="HEIMDALL_SKIP_AI_REVIEW skips the push gate" ;;
    *hookspath*) why="changing core.hooksPath can switch the push gate off" ;;
  esac
  [[ -z "$why" ]] && exit 0
  echo "review-gate: blocked: $why. Run /review-pr so the commit gets a PASS. To push without one, ask the user; it is theirs to run." >&2
  exit 2
}

cmd="${1:-}"; shift || true
case "$cmd" in
  record) record "$@" ;;
  check) check "$@" ;;
  install) install ;;
  claude-hook) claude_hook ;;
  *) echo "review-gate: usage: record PASS|FAIL [tree] | check [rev...] | install | claude-hook" >&2; exit 2 ;;
esac
