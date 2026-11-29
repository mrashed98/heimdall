#!/usr/bin/env bash
# Post a /review-pr verdict as the `review-pr` commit status on GitHub, on the
# exact commit that was reviewed. A commit pushed after the review has no
# status, so a branch rule that requires `review-pr` keeps its pull request
# unmergeable until that commit is reviewed too.
#
#   scripts/review-status.sh PASS|FAIL     for HEAD (committed and pushed)
#   scripts/review-status.sh carry <sha>   <sha> passed, and HEAD makes the same
#                                          change to the default branch: the
#                                          same patch, whitespace included,
#                                          from where each branched off. A
#                                          rebase onto a main that changed
#                                          other lines keeps it; one that
#                                          edited lines within 3 of the
#                                          branch's changes, or a conflict
#                                          resolved by hand, does not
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
    default="$(gh repo view --json defaultBranchRef --jq .defaultBranchRef.name)"
    base="origin/$default"
    # An explicit destination: a single-branch or shallow clone's refspec
    # would only write FETCH_HEAD.
    git fetch -q origin "+refs/heads/$default:refs/remotes/$base"
    # Plumbing, so the user's diff config (color, external diff, textconv)
    # can't change the patch; --verbatim, so whitespace counts.
    for c in "$old" "$head"; do
      git merge-base "$c" "$base" >/dev/null ||
        die "$(short "$c") has no merge base with $base (a shallow clone? git fetch --unshallow)"
    done
    change() { env -u GIT_DIFF_OPTS git diff-tree -r -p --binary "$(git merge-base "$1" "$base")" "$1" | git patch-id --verbatim | cut -d ' ' -f 1; }
    [[ -n "$(change "$head")" ]] || die "$(short "$head") changes nothing on $base; there is no review to carry"
    [[ "$(change "$old")" == "$(change "$head")" ]] ||
      die "$(short "$head") changes $base differently from $(short "$old"); review it"
    state="$(gh api "repos/$(repo)/commits/$old/status" --jq ".statuses[] | select(.context == \"$CONTEXT\") | .state" | head -n 1)"
    [[ "$state" == success ]] || die "$(short "$old") has no $CONTEXT success (it has '${state:-none}')"
    post "$head" success "same change as $(short "$old"), which /review-pr passed"
    ;;
esac
