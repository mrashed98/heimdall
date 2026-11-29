---
name: review-pr
description: "Review a Heimdall change with every pstack verification method (thermos, blast-radius, interrogate, no-comments, deslop, prove-it-works, test-behavior) plus the repo's own checks, before cubic or Amazon Q do. Use for /review-pr, `/review-pr <PR number>`, or `/review-pr --hook` (the pre-commit hook: staged changes, report only)."
---

# Review a PR

Find every real defect in a change before it is pushed, the kinds the bots
on #63 to #75 kept finding: a comment or doc that says more than the code,
a guard with one branch unchecked, a script that fails unclearly, copied
text not adapted, a step missing from a parallel path, a test that passes
when its behavior breaks.

## Scope and mode

Read `$ARGUMENTS`:

- empty: the current branch against `origin/main` (merge base), working tree included. **Fix mode.**
- a PR number: that PR's diff (`gh pr diff <n>`). **Fix mode.** Fixes must
  land on the PR's branch: unless `git rev-parse HEAD` equals the PR's
  `headRefOid` (`gh pr view <n> --json headRefName,headRefOid`), fetch, then
  work in a worktree of that branch (`git worktree add <scratchpad>/pr-<n>
  <headRefName>`), and remove it after pushing.
- `--hook <tree>`: the staged snapshot that `scripts/review-pr.sh` passes as
  a tree id. The change is `git diff HEAD <tree>`; the rest of that tree is
  context. **Report mode.** First check the snapshot out, and run steps 1 and
  7 in it, never in the checkout being committed:

  ```sh
  repo="$PWD" snap="$(mktemp -d)/snap"
  git worktree add --detach "$snap" "$(git commit-tree <tree> -p HEAD -m review-pr)"
  ln -s "$repo/web/node_modules" "$snap/web/node_modules"
  ln -s "$repo/docs/site/node_modules" "$snap/docs/site/node_modules"
  (cd "$snap" && CARGO_TARGET_DIR="$repo/target" make lint)   # reuses the build
  git worktree remove --force "$snap"   # when done
  ```

Steps 2 to 6 never edit: pass "report only, do not edit" to each, and skip
its "fix" or "apply" step, because they run at the same time on one
checkout. In **report mode** nothing edits a file in the checkout, and the
reply ends with the verdict line.

In **fix mode**, once they return, apply the accepted fixes one at a time and
rerun the checks after each. Then the fixes get the review the original
change got, because the bots read what is pushed, not what was reviewed (on
#75 and #98 they found what the fix commits and the PR description added):

Before the first fix, note the reviewed head: the sha steps 1 to 9 ran on
(`git rev-parse HEAD`). It starts every range below.

1. Commit the fixes. Write the PR description (new, or the current one with
   its claims updated) to `$(git rev-parse --git-dir)/review-pr/pr-body.md`
   (per worktree; `mkdir -p` that directory first).
2. Start one fresh reviewer on `git diff <reviewed head>..HEAD` plus that PR
   description: bugs, every claim against the code, and docs anywhere in the
   repo the branch made stale. It must not be an agent that wrote a fix.
   Then make HEAD the reviewed head for the next round.
3. Fix what it finds and go back to 1, until a reviewer finds no bug or
   doc-claim. Then run step 1 (repo checks) on HEAD.
4. Push, then `gh pr create --body-file` / `gh pr edit --body-file` that
   file, then post the verdict on HEAD: `scripts/review-status.sh PASS` (or
   `FAIL`). The `review-pr` status is on that commit only, so a commit made
   after this needs this list again. After a rebase or update from `main`
   that leaves the branch's own patch the same, `scripts/review-status.sh
   carry <reviewed sha>` moves the pass over. It refuses when `main` edited
   lines within 3 of the branch's changes, or a conflict was resolved by
   hand; then this list runs again. A success names the hash of the PR
   description (`scripts/pr-body-hash.sh`, which leaves out a bot's marked
   summary such as cubic's), and the script posts it only while GitHub
   shows the reviewed `pr-body.md`. Editing the description afterwards sets the
   status back to pending (`.github/workflows/review-pr-body.yml`), so post
   the verdict after the last `gh pr edit`.

Write the scope (base, files, intent from commits and PR description) once
and give the same scope to every step.

## Steps

Run them in this order. Steps 2 to 6 are independent and report-only: start
them in one message, in the background.

Start every reviewer agent from this session, never from inside another
agent: a subagent's own subagents cannot report back to it, so a panel
started one level down ends as one agent's read (it happened to steps 2 and
4 on #98). For a skill that runs a panel, start its leaf agents here
yourself, with the skill's prompts. A panel that ran with fewer agents than
the skill names did not run; say so in the verdict.

The first line of every reviewer's kickoff is `Read
.claude/skills/review-pr/reviewer-brief.md before anything else.` It lists
what bots found after a review passed. A brief written fresh each time
dropped those classes, and cubic found them again (#99).

1. **Repo checks.** `make lint` (format, version strings, links, CI sync,
   guard self-test, clippy, web); in report mode, in the snapshot. In fix
   mode on a full branch, `make check` when Postgres and Docker are up. A
   failing check is a finding; judge it by the exit status, never by
   filtered output.
2. **Bugs and code quality.** The `pstack:thermos` panel: start its two
   agents here, `pstack:thermo-nuclear-review-subagent` and
   `pstack:thermo-nuclear-code-quality-review-subagent`, each with the scope.
3. **What it breaks elsewhere.** Run the `pstack:blast-radius` skill. Prove
   the one fact the change is safe because of by running code.
4. **Adversarial.** The `pstack:interrogate` panel: read its SKILL.md and
   start its adversaries here, one `general-purpose` agent per model on its
   `interrogate reviewers` line, each with the scope and its brief. Only findings
   proven by a run survive.
5. **Comments.** Run the `pstack:no-comments` skill (comment-sicko). Every
   comment, doc line, CLAUDE.md row and error message in scope must say what
   the code does, no more. Also search the repo's docs (README,
   CONTRIBUTING, `docs/site`) for the names the change touches (features,
   routes, parameters, limits): text outside the diff that the change made
   false is in scope. (`check.sh links` catches one form: a promise of
   future work.)
6. **Slop.** Run the `pstack:deslop` skill on the scope.
7. **Tests.** Apply `pstack:principle-test-behavior-not-implementation`: for
   each test the change adds or edits, mutate the code it names once and
   confirm the test fails, then restore. Report a test that still passes.
   In report mode, mutate only in the snapshot.
8. **Rules.** Check the change against every row of the rule table in
   `CLAUDE.md`. A rule enforced by "review" is checked here by hand.
9. **Proof.** Apply `pstack:principle-prove-it-works`: for each behavior the
   change claims (commit messages, PR description, docs), name the run that
   shows it. A claim with no run is a finding. For a console change, fix
   mode also drives the page (the `run` skill); report mode does not start
   the app, so it names the web test that shows the behavior instead.

## Verdict

Merge findings that share a root cause, drop what no step could back with
evidence, and list each kept finding with `file:line`, the failure, the step
that found it, and severity (bug / doc-claim / nit). Say which steps could
not run and why (a usage limit, a missing tool): a step that did not run is
not a pass.

In both modes the last line of the reply is exactly one of these
(`scripts/review-pr.sh` reads only the last non-empty line):

```
REVIEW-PR VERDICT: PASS
REVIEW-PR VERDICT: FAIL
```

FAIL when any bug or doc-claim finding is kept, or any step could not run.
Nits alone pass.
