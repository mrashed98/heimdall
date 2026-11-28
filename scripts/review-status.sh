#!/usr/bin/env bash
# Post a /review-pr verdict as the `review-pr` commit status on GitHub, on the
# exact commit that was reviewed. A commit pushed after the review has no
# status, so a branch rule that requires `review-pr` keeps its pull request
# unmergeable until that commit is reviewed too.
#
#   scripts/review-status.sh PASS|FAIL     for HEAD (committed and pushed)
#   scripts/review-status.sh carry <sha>   HEAD has <sha>'s tree (a rebase that
#                                          changed no file) and <sha> passed:
#                                          post the pass for HEAD too
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

CONTEXT=review-pr
die() { echo "review-status: $*" >&2; exit 1; }
short() { git rev-parse --short "$1"; }
repo() { gh repo view --json nameWithOwner --jq .nameWithOwner; }
post() { # sha state description
  gh api -X POST "repos/$(repo)/statuses/$1" -f state="$2" -f context="$CONTEXT" -f description="$3" >/dev/null
  echo "review-status: $CONTEXT $2 posted on $(short "$1")"
}

[[ "${1:-}" == PASS || "${1:-}" == FAIL || ("${1:-}" == carry && -n "${2:-}") ]] ||
  { echo "review-status: usage: PASS | FAIL | carry <sha>" >&2; exit 2; }
[[ -z "$(git status --porcelain --untracked-files=no)" ]] ||
  die "uncommitted changes; a verdict is for a commit, so commit them and review it"
head="$(git rev-parse HEAD)"
git fetch -q
[[ -n "$(git branch -r --contains "$head")" ]] ||
  die "$(short "$head") is not on the remote; push it first (GitHub can only mark a commit it has)"

case "$1" in
  PASS) post "$head" success "/review-pr passed this commit" ;;
  FAIL) post "$head" failure "/review-pr found bugs or doc claims in this commit" ;;
  carry)
    old="$(git rev-parse --verify -q "$2^{commit}")" || die "no commit '$2'"
    [[ "$(git rev-parse "$old^{tree}")" == "$(git rev-parse "$head^{tree}")" ]] ||
      die "$(short "$head") changes files $(short "$old") does not have; review it"
    state="$(gh api "repos/$(repo)/commits/$old/status" --jq ".statuses[] | select(.context == \"$CONTEXT\") | .state" | head -n 1)"
    [[ "$state" == success ]] || die "$(short "$old") has no $CONTEXT success (it has '${state:-none}')"
    post "$head" success "same files as $(short "$old"), which /review-pr passed"
    ;;
esac
