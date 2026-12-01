# Brief for every /review-pr reviewer

Every agent /review-pr starts (steps 2 to 6, and the fresh reviewer of fix
mode's list) reads this file first. The scope and the step's own skill come
in its kickoff. Report only: no edits, commits, pushes or GitHub writes;
probe in scratch copies and scratch repos.

Report each finding with `file:line` (or the quoted sentence of a PR
description), the failure, the run that shows it, and a severity: bug,
doc-claim or nit. Say so when there are none.

## What bots found after a review passed

Each class below is something cubic or Amazon Q found on a branch that
/review-pr had passed. Check every changed file for each one.

**Prose that says more or less than the code.** Read every changed
sentence, comment, error message, CLAUDE.md row and the PR description
against the code, and read each one as a sentence: is it grammatical?
- A placeholder (`<reviewed head>`) that nothing defines (#99).
- A rule with an exception the code has but the text omits (`carry`, #99).
- A malformed phrase ("together with any an SBOM names", #98).
- A list of what a check catches that is longer than its tests show (#99).
- A doc outside the diff that the change made false (what-is-heimdall.md still
  calling license tracking future work, #98).

**A script that breaks in an unusual checkout.** For each shell or Python
script the change adds or edits, run it in each of these and say what it
does:
- a single-branch clone, and a shallow clone (`--depth 2`);
- a detached HEAD, and a linked worktree;
- inside a git hook (`GIT_DIR`, `GIT_INDEX_FILE` set) and in the hook's
  `git checkout-index` copy, which is not a repository;
- a tracked file deleted but not staged; a new file not yet staged (a check
  that reads only tracked files passes it locally and fails in CI, #99); a
  non-UTF-8 file;
- git or `gh` failing (no network, no pull request, a permission error):
  it must fail with its own message, never carry on or fall back silently;
- user config that changes output (`color.ui=always`, `diff.external`,
  `GIT_DIFF_OPTS`).

**A check one spelling or format slips past.** For a pattern or a parser:
Markdown emphasis (`**planned**`), a phrase wrapped across lines, an
abbreviated flag, quoting. Break each alternative once and confirm a test
fails.

**A verdict that goes stale without anything noticing.** For anything that
records approval (a status, a file, a flag): what can change after it is
recorded (a commit, a rebase, the PR description), and what withdraws it
then? Also what can change before it is recorded: does it record what was
reviewed, or whatever is current when it is posted (#99)? Count bots as
editors: cubic rewrites every new PR's description seconds after it opens
(#99), and an edit can land between reading a value and posting the verdict.

**A test that passes when its behavior breaks.** Mutate each check the
change adds and confirm a test fails. A self-test case that cannot tell the
fixed code from the broken one (an empty commit, the same tree) proves
nothing.

**A cache that answers for more than it holds.** For anything that stores
answers between runs (#76): is a cached entry used only when it is exactly
what the source reports now (version and id), or can a newer-looking or
misfiled entry stand in forever? When the source is down, does the cache
answer only if it holds everything the result needs, or does a missing
piece turn into a pass? Does "offline" really make no request (a zero time
limit that still starts the requests)? Does a failed job still save it? Is
it keyed so two jobs or targets never share it? Does cleanup delete only its
own files, by last use rather than last write?

## Adding to this list

When a bot finds on a pushed branch something a review missed, add its
class here, with the PR number, in the same pull request that fixes it.
