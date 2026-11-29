#!/usr/bin/env bash
# Post a /review-pr verdict as the `review-pr` commit status on GitHub, on the
# exact commit that was reviewed. A commit pushed after the review has no
# status, so a branch rule that requires `review-pr` keeps its pull request
# unmergeable until that commit is reviewed too.
#
# A success names the hash of the PR description it covers;
# .github/workflows/review-pr-body.yml sets the status back to pending when
# the description is edited to anything else.
#
#   scripts/review-status.sh PASS|FAIL     for HEAD (committed, pushed to its
#                                          branch on origin, with a PR open)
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
branch="$(git symbolic-ref --short -q HEAD)" || die "HEAD is detached; check out the PR's branch"
# Fetched by name into its tracking ref, so a single-branch clone sees it too.
git fetch -q origin "+refs/heads/$branch:refs/remotes/origin/$branch" 2>/dev/null &&
  git merge-base --is-ancestor "$head" "origin/$branch" ||
  die "$(short "$head") is not on origin/$branch; push it first (GitHub can only mark a commit it has)"
# The PR description's blob hash, as the workflow computes it.
body_hash() {
  local body
  body="$(gh pr view "$branch" --json body --jq '.body // ""')" || die "no pull request for $branch; open it first"
  printf '%s' "$body" | git hash-object --stdin | cut -c1-12
}

case "$1" in
  PASS) body="$(body_hash)"; post "$head" success "/review-pr passed this commit; PR body $body" ;;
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
    body="$(body_hash)"
    post "$head" success "same change as $(short "$old"), which /review-pr passed; PR body $body"
    ;;
esac
