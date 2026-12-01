#!/usr/bin/env python3
"""The repo's guards reject what they claim to reject.

Each case is a mistake a review has found before. scripts/check.sh must
refuse bad arguments with exit 2, and scripts/check_ci_sync.py must fail on
each broken copy of the CI workflows. Run as `scripts/check.sh scripts`.
"""

import copy
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
WF = ROOT / ".github/workflows"
failures = []


def run(args):
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True)


# check.sh: a bad argument is a usage error (exit 2) with a message, never a crash.
for args, says in [(["--skip"], "--skip needs a step"), (["nope"], "no step 'nope'"),
                   (["--skip", "nope"], "no step 'nope'"), (["--bogus"], "unknown option")]:
    r = run(["bash", "scripts/check.sh", *args])
    if r.returncode != 2 or says not in r.stderr:
        failures.append(f"check.sh {' '.join(args)}: exit {r.returncode}, stderr {r.stderr.strip()!r}; want exit 2 saying {says!r}")


def steps_of(doc, job):
    return doc["jobs"][job]["steps"]


def find(steps, pred):
    return next(s for s in steps if pred(s))


def docker_step(doc):
    return find(steps_of(doc, "docker"), lambda s: str(s.get("uses", "")).startswith("docker/build-push-action"))


def check_step(doc, job):
    return find(steps_of(doc, job), lambda s: str(s.get("run", "")).startswith("scripts/check.sh"))


# Each mutation of ci.yml must make check_ci_sync.py fail, saying `says`.
MUTATIONS = [
    ("docker build that cannot fail", lambda d: docker_step(d).update({"continue-on-error": True}), "continue-on-error"),
    ("check.sh step behind if", lambda d: check_step(d, "test").update({"if": "false"}), "must not have `if`"),
    ("job-level continue-on-error", lambda d: d["jobs"]["clippy"].update({"continue-on-error": True}), "continue-on-error"),
    ("check outside check.sh", lambda d: steps_of(d, "clippy").append({"run": "cargo test --doc"}), "outside scripts/check.sh"),
    ("checking action", lambda d: steps_of(d, "audit").append({"uses": "EmbarkStudios/cargo-deny-action@v2"}), "not a known setup action"),
    ("step CI never calls", lambda d: steps_of(d, "clippy").remove(check_step(d, "clippy")), "is not run by CI"),
    ("Dockerfile drift", lambda d: docker_step(d)["with"].update({"file": "deploy/Dockerfile.other"}), "docker builds"),
]

base = run([sys.executable, "scripts/check_ci_sync.py"])
if base.returncode != 0:
    failures.append(f"check_ci_sync.py fails on the real workflows: {base.stdout.strip()}")
ci = yaml.safe_load((WF / "ci.yml").read_text())
for name, mutate, says in MUTATIONS:
    # check_ci_sync.py reads only its own tree, so each case gets a copy of
    # the files it reads, with ci.yml broken.
    with tempfile.TemporaryDirectory() as tmp:
        tree = pathlib.Path(tmp)
        for f in ["scripts/check_ci_sync.py", "scripts/check.sh", ".github/workflows/docs.yml"]:
            (tree / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / f, tree / f)
        doc = copy.deepcopy(ci)
        mutate(doc)
        (tree / ".github/workflows/ci.yml").write_text(yaml.safe_dump(doc))
        r = run([sys.executable, str(tree / "scripts/check_ci_sync.py")])
        if r.returncode == 0 or says not in r.stdout:
            failures.append(f"check_ci_sync.py passes a {name} (exit {r.returncode}); want a failure saying {says!r}")


# check_actions.py: each mutation of action.yml is a cache mistake a review
# found; the first is #76's first action.yml, its cache step as committed.
def cache_step(doc, kind):
    return find(doc["runs"]["steps"], lambda s: str(s.get("uses", "")).startswith(f"actions/cache/{kind}@"))


FIRST_CACHE_STEP = {
    "name": "Restore the OSV cache",
    "if": "inputs.cache == 'true'",
    "uses": "actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
    "with": {
        "path": "${{ runner.temp }}/heimdall-osv-cache",
        "key": "heimdall-osv-${{ runner.os }}-${{ github.job }}-${{ github.run_id }}-${{ github.run_attempt }}",
        "restore-keys": "heimdall-osv-${{ runner.os }}-${{ github.job }}-\nheimdall-osv-${{ runner.os }}-\n",
    },
}


def first_cache_action(doc):
    steps = doc["runs"]["steps"]
    i = steps.index(find(steps, lambda s: s.get("id") == "osv-cache"))
    steps[i:i + 2] = [copy.deepcopy(FIRST_CACHE_STEP)]
    steps.remove(cache_step(doc, "save"))


def move_restore_last(doc):
    steps = doc["runs"]["steps"]
    steps.append(steps.pop(steps.index(cache_step(doc, "restore"))))


def both_keys(doc, key):
    for kind in ("restore", "save"):
        cache_step(doc, kind)["with"]["key"] = key


def literal_keys(doc, key, restore_key=None):
    both_keys(doc, key)
    w = cache_step(doc, "restore")["with"]
    w.pop("restore-keys")
    if restore_key is not None:
        w["restore-keys"] = restore_key


RUN = "${{ github.run_id }}-${{ github.run_attempt }}"
ACTION_MUTATIONS = [
    ("#76's first cache step", first_cache_action, "saves only when the job succeeds"),
    ("#76's first cache step", first_cache_action, "2 restore-keys"),
    ("save without always()", lambda d: cache_step(d, "save").update({"if": "inputs.cache == 'true'"}), "needs `if: always()`"),
    ("save under !always()", lambda d: cache_step(d, "save").update({"if": "!always()"}), "needs `if: always()`"),
    ("save under another key", lambda d: cache_step(d, "save")["with"].update({"key": "other"}), "has this save's `key` and `path`"),
    ("save of another path", lambda d: cache_step(d, "save")["with"].update({"path": "/elsewhere"}), "has this save's `key` and `path`"),
    ("restore after the save", move_restore_last, "no earlier actions/cache/restore"),
    ("catch-all restore key", lambda d: cache_step(d, "restore")["with"].update({"restore-keys": "heimdall-osv-"}),
     "comes from another step than the key"),
    ("restore key that is the key", lambda d: cache_step(d, "restore")["with"].update(
        {"restore-keys": "${{ steps.osv-cache.outputs.key }}"}), "is the key itself"),
    ("written restore key broader than the key",
     lambda d: literal_keys(d, "osv-${{ github.job }}-" + RUN, "osv-"), "more than the key's run part"),
    ("written restore key equal to the key",
     lambda d: literal_keys(d, "osv-${{ github.job }}-" + RUN, "osv-${{ github.job }}-" + RUN), "is not the start of the key"),
    ("written restore key not a start of the key",
     lambda d: literal_keys(d, "osv-${{ github.job }}-" + RUN, "other-"), "is not the start of the key"),
    ("written restore key keeping the run id",
     lambda d: literal_keys(d, "osv-${{ github.job }}-" + RUN, "osv-${{ github.job }}-${{ github.run_id }}-"),
     "keeps part of the key's run part"),
    ("constant key", lambda d: literal_keys(d, "heimdall-osv"), "does not name both run_id and run_attempt"),
    ("key without the run id", lambda d: literal_keys(d, "osv-${{ github.run_attempt }}"), "does not name both run_id and run_attempt"),
    ("restore key from another step", lambda d: cache_step(d, "restore")["with"].update(
        {"restore-keys": "${{ steps.scan.outputs.verdict }}"}), "comes from another step than the key"),
    ("key without the attempt", lambda d: literal_keys(d, "osv-${{ github.run_id }}"), "does not name both run_id and run_attempt"),
    ("save under !(always())", lambda d: cache_step(d, "save").update({"if": "!(always())"}), "needs `if: always()`"),
    ("written restore key keeping the attempt",
     lambda d: literal_keys(d, "osv-${{ github.run_attempt }}-${{ github.run_id }}", "osv-${{ github.run_attempt }}-"),
     "keeps part of the key's run part"),
    ("save under ! always()", lambda d: cache_step(d, "save").update({"if": "! always()"}), "needs `if: always()`"),
    ("written restore key not ending at a separator",
     lambda d: literal_keys(d, "osv-${{ github.job }}-" + RUN, "osv-${{ github.job }}"), "does not end at a separator"),
    ("restore without restore-keys", lambda d: cache_step(d, "restore")["with"].pop("restore-keys"), "no restore-keys"),
    ("restore without a save", lambda d: d["runs"]["steps"].remove(cache_step(d, "save")), "no later actions/cache/save"),
    ("restore-keys as a list", lambda d: cache_step(d, "restore")["with"].update({"restore-keys": ["a-"]}), "must be a string"),
]


def good_action(*steps):
    return {"runs": {"using": "composite", "steps": list(steps)}}


RESTORE = "actions/cache/restore@v5"
SAVE = "actions/cache/save@v5"
# Shapes the lint must pass: actions/cache's own documented pattern, and
# keys whose `${{ }}` spacing differs.
GOOD_ACTIONS = [
    ("save under the restore step's cache-primary-key", good_action(
        {"id": "Restore", "uses": RESTORE, "with": {"path": "p", "key": "c-${{ github.job }}-" + RUN,
                                               "restore-keys": "c-${{ github.job }}-"}},
        {"if": "always()", "uses": SAVE, "with": {"path": "p", "key": "${{ steps.Restore.outputs.cache-primary-key }}"}})),
    ("restore key spaced and cased differently", good_action(
        {"uses": RESTORE, "with": {"path": "p", "key": "c-${{ github.job }}-" + RUN, "restore-keys": "c-${{github.JOB}}-"}},
        {"if": "${{ always() }}", "uses": SAVE, "with": {"path": "p", "key": "c-${{github.job}}-" + RUN}})),
    ("key made by a step from its env", good_action(
        {"id": "k", "shell": "bash", "env": {"RUN": RUN},
         "run": 'echo "prefix=c-$GITHUB_JOB-" >> "$GITHUB_OUTPUT"\necho "key=c-$GITHUB_JOB-$RUN" >> "$GITHUB_OUTPUT"\n'},
        {"uses": RESTORE, "with": {"path": "p", "key": "${{ steps.k.outputs.key }}", "restore-keys": "${{ steps.k.outputs.prefix }}"}},
        {"if": "always()", "uses": SAVE, "with": {"path": "p", "key": "${{ steps.k.outputs.key }}"}})),
]

base = run([sys.executable, "scripts/check_actions.py"])
if base.returncode != 0:
    failures.append(f"check_actions.py fails on the real actions: {(base.stdout + base.stderr).strip()}")
action = yaml.safe_load((ROOT / "action.yml").read_text())
for name, mutate, says in ACTION_MUTATIONS:
    with tempfile.TemporaryDirectory() as tmp:
        doc = copy.deepcopy(action)
        mutate(doc)
        broken = pathlib.Path(tmp) / "action.yml"
        broken.write_text(yaml.safe_dump(doc))
        r = run([sys.executable, "scripts/check_actions.py", str(broken)])
        if r.returncode == 0 or says not in r.stdout:
            failures.append(f"check_actions.py on a {name}: exit {r.returncode}, output {r.stdout.strip()!r}; "
                            f"want a failure saying {says!r}")
for name, doc in GOOD_ACTIONS:
    with tempfile.TemporaryDirectory() as tmp:
        good = pathlib.Path(tmp) / "action.yml"
        good.write_text(yaml.safe_dump(doc))
        r = run([sys.executable, "scripts/check_actions.py", str(good)])
        if r.returncode != 0:
            failures.append(f"check_actions.py rejects a {name}: {r.stdout.strip()}")

# In the pre-commit hook's `git checkout-index` copy (no repository) it reads
# the action files on disk, and still fails on a broken one.
with tempfile.TemporaryDirectory() as tmp:
    tree = pathlib.Path(tmp)
    (tree / "scripts").mkdir()
    shutil.copy2(ROOT / "scripts/check_actions.py", tree / "scripts/check_actions.py")
    shutil.copy2(ROOT / "action.yml", tree / "action.yml")
    r = run([sys.executable, str(tree / "scripts/check_actions.py")])
    if r.returncode != 0:
        failures.append(f"check_actions.py fails outside a repository: {(r.stdout + r.stderr).strip()}")
    doc = copy.deepcopy(action)
    first_cache_action(doc)
    (tree / "sub").mkdir()
    (tree / "sub/action.yml").write_text(yaml.safe_dump(doc))
    r = run([sys.executable, str(tree / "scripts/check_actions.py")])
    if r.returncode == 0 or "sub/action.yml" not in r.stdout:
        failures.append(f"check_actions.py outside a repository passes a broken sub/action.yml (exit {r.returncode})")

# The scan action's cache key, by running the step that makes it: each
# workflow, job, runner OS and scan target has its own prefix; each run and
# attempt its own key; and the restore key is the key without its run part.
naming = find(action["runs"]["steps"], lambda s: s.get("id") == "osv-cache")
restore_with = cache_step(action, "restore")["with"]
output_of = lambda value: re.match(r"\$\{\{\s*steps\.osv-cache\.outputs\.([\w-]+)\s*\}\}$", str(value).strip())
KEY_ENV = {"RUNNER_OS": "Linux", "GITHUB_WORKFLOW": "ci", "GITHUB_JOB": "scan", "GITHUB_RUN_ID": "7",
           "GITHUB_RUN_ATTEMPT": "1", "IMAGE_REF": "", "SCAN_REF": ".", "SBOM": ""}


def cache_key(**changed):
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "out"
        env = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), **KEY_ENV, **changed}
        r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", naming["run"]],
                           env=env, capture_output=True, text=True)
        if r.returncode != 0:
            failures.append(f"action.yml {naming['name']}: exit {r.returncode}: {r.stderr.strip()}")
            return {}
        outputs = dict(line.split("=", 1) for line in out.read_text().splitlines())
        key, restore = output_of(restore_with["key"]), output_of(restore_with["restore-keys"])
        if not (key and restore):
            failures.append(f"action.yml restore step: key and restore-keys are not {naming['id']} outputs")
            return {}
        return {"key": outputs.get(key.group(1)), "restore": outputs.get(restore.group(1))}


here = cache_key()
for var, other in [] if not here else [("RUNNER_OS", "macOS"), ("GITHUB_WORKFLOW", "release"), ("GITHUB_JOB", "scan-web"),
                   ("IMAGE_REF", "app:1"), ("SCAN_REF", "web"), ("SBOM", "sbom.json")]:
    if cache_key(**{var: other}).get("restore") == here.get("restore"):
        failures.append(f"action.yml cache key: a different {var} restores the same cache")
for var, other in [] if not here else [("GITHUB_RUN_ID", "8"), ("GITHUB_RUN_ATTEMPT", "2")]:
    there = cache_key(**{var: other})
    if there.get("key") == here.get("key") or there.get("restore") != here.get("restore"):
        failures.append(f"action.yml cache key: a new {var} must give a new key and restore the same cache: {here}, {there}")
if here and here.get("key") != f"{here.get('restore')}7-1":
    failures.append(f"action.yml cache key: the restore key is not the key without its run part: {here}")


# review-status.sh posts the `review-pr` status on the exact commit reviewed.
# A stand-in `gh` logs each call. Git runs with an environment built from
# scratch: inherited GIT_DIR or GIT_INDEX_FILE (set inside git hooks) would
# point these commands at the real repository.
FAKE_GH = """#!/bin/sh
echo "$*" >> "$GH_LOG"
case "$*" in
  "repo view --json defaultBranchRef"*) echo main ;;
  "repo view"*) echo o/r ;;
  "pr view"*) [ -n "$FAKE_NO_PR" ] && exit 1
    # FAKE_EDIT_AFTER_POST: the description is edited once a status is posted.
    if [ -n "$FAKE_EDIT_AFTER_POST" ] && grep -q -- "-X POST" "$GH_LOG"; then echo edited; exit 0; fi
    if [ -n "$FAKE_FAIL_AFTER_POST" ] && grep -q -- "-X POST" "$GH_LOG"; then exit 1; fi
    printf '%b\n' "${FAKE_LIVE_BODY:-the PR body}" ;;
  "api repos/o/r/commits/"*)  # the real response shape, another context first
    if [ "$FAKE_STATE" = absent ]; then printf '{"statuses":[{"context":"ci","state":"success"}]}' | jq -r "$4"; exit 0; fi
    printf '{"statuses":[{"context":"ci","state":"success"},{"context":"review-pr","state":"%s","description":"passed; PR body %s"}]}' "$FAKE_STATE" "${FAKE_OLD_HASH:-$BODY_HASH}" | jq -r "$4" ;;
esac
"""
STATUS_CASES = [
    # (name, shell command in the repo, want exit 0?, text the gh log must then hold, or None for no POST)
    ("HEAD not pushed says so", "scripts/review-status.sh PASS 2>&1 | grep -q 'no branch main on origin'", True, None),
    ("PASS on the pushed HEAD", "git push -q origin HEAD:refs/heads/main && scripts/review-status.sh PASS", True, "statuses/{head} -f state=success -f context=review-pr"),
    ("PASS names the PR body it covers", "scripts/review-status.sh PASS", True, "PR body d6d3b25c73bf"),
    ("PASS with no pull request open says only that",
     "out=$(FAKE_NO_PR=1 scripts/review-status.sh PASS 2>&1); s=$?; echo \"$out\" | grep -qF 'could not read the pull request for main (none open, or gh failed)'"
     " && ! echo \"$out\" | grep -q 'not the reviewed one' && [ $s != 0 ]", True, None),
    ("PASS on a commit ahead of the pushed branch",
     "git commit -q --allow-empty -m ahead && scripts/review-status.sh PASS; s=$?; git reset -q --hard HEAD~1; [ $s != 0 ]", True, None),
    ("PASS on a detached HEAD says so", "git checkout -q --detach && scripts/review-status.sh PASS 2>&1 | grep -q detached; s=$?; git checkout -q -; exit $s", True, None),
    ("PASS when GitHub's description is not the reviewed one", "FAKE_LIVE_BODY=edited scripts/review-status.sh PASS", False, None),
    ("PASS with no reviewed description says so", "mv .git/review-pr/pr-body.md x; scripts/review-status.sh PASS 2>&1 | grep -q 'no reviewed PR description'; s=$?; mv x .git/review-pr/pr-body.md; exit $s", True, None),
    ("FAIL", "scripts/review-status.sh FAIL", True, "statuses/{head} -f state=failure -f context=review-pr"),
    ("uncommitted changes on a pushed HEAD", "echo x >> f; scripts/review-status.sh PASS; s=$?; git checkout -q f; exit $s", False, None),
    ("carry with no change against main", "echo y >> f && git commit -qam y && git push -q origin HEAD:refs/heads/main && FAKE_STATE=success scripts/review-status.sh carry HEAD~1", False, None),
    ("carry across a rebase onto a moved main",
     "git switch -qc feat && seq 1 30 > g && git add g && git commit -qm feat && git push -q origin feat"
     " && git switch -q main && echo moved >> f && git commit -qam moved && git push -q origin main"
     " && git switch -q feat && reviewed=$(git rev-parse HEAD) && git rebase -q main && git push -qf origin feat"
     " && FAKE_STATE=success scripts/review-status.sh carry $reviewed",
     True, "statuses/{head} -f state=success -f context=review-pr"),
    ("carry after the branch's own change was edited",
     "reviewed=$(git rev-parse HEAD) && sed -i.bak 's/^20$/twenty/' g && rm g.bak && git commit -qam edit && git push -q origin feat"
     " && FAKE_STATE=success scripts/review-status.sh carry $reviewed", False, None),
    ("carry after a whitespace-only edit",
     "reviewed=$(git rev-parse HEAD) && sed -i.bak 's/^1$/  1/' g && rm g.bak && git commit -qam ws && git push -q origin feat"
     " && FAKE_STATE=success scripts/review-status.sh carry $reviewed", False, None),
    ("carry with a user diff setting",
     "git commit -q --allow-empty -m same && git push -q origin feat"
     " && GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=diff.external GIT_CONFIG_VALUE_0=true"
     " FAKE_STATE=success scripts/review-status.sh carry HEAD~1",
     True, "statuses/{head} -f state=success -f context=review-pr"),
    ("carry in a single-branch clone",
     "git config remote.origin.fetch +refs/heads/feat:refs/remotes/origin/feat && git update-ref -d refs/remotes/origin/main"
     " && FAKE_STATE=success scripts/review-status.sh carry HEAD~1; s=$?; git config remote.origin.fetch '+refs/heads/*:refs/remotes/origin/*'; exit $s",
     True, "statuses/{head} -f state=success -f context=review-pr"),
    ("carry with GIT_DIFF_OPTS hiding a nearby main edit",
     "git switch -q main && seq 1 10 > c && git add c && git commit -qm c && git push -q origin main"
     " && git switch -qc ctx && sed -i.bak 's/^5$/five/' c && rm c.bak && git commit -qam five && git push -q origin ctx"
     " && reviewed=$(git rev-parse HEAD) && git switch -q main && sed -i.bak 's/^7$/seven/' c && rm c.bak"
     " && git commit -qam seven && git push -q origin main && git switch -q ctx && git rebase -q main && git push -qf origin ctx"
     " && GIT_DIFF_OPTS=--unified=0 FAKE_STATE=success scripts/review-status.sh carry $reviewed; s=$?; git switch -q feat; exit $s",
     False, None),
    ("PASS in a clone that does not track the branch",
     "git config remote.origin.fetch +refs/heads/main:refs/remotes/origin/main && git update-ref -d refs/remotes/origin/feat"
     " && scripts/review-status.sh PASS; s=$?; git config remote.origin.fetch '+refs/heads/*:refs/remotes/origin/*'; exit $s",
     True, "statuses/{head} -f state=success -f context=review-pr"),
    ("PASS ignores a bot's marked summary in the description",
     "FAKE_LIVE_BODY='the PR body\\n\\n<!-- This is an auto-generated description by cubic. -->\\nsummary\\n<!-- End of auto-generated description by cubic. -->'"
     " scripts/review-status.sh PASS", True, "PR body {body}"),
    ("PASS when the description is edited while posting",
     "FAKE_EDIT_AFTER_POST=1 scripts/review-status.sh PASS", False, "description=PR description changed while posting"),
    ("PASS when the description can't be re-read after posting",
     "FAKE_FAIL_AFTER_POST=1 scripts/review-status.sh PASS", False, "description=could not re-read the PR description"),
    ("carry from a commit with no review-pr status says none",
     "FAKE_STATE=absent scripts/review-status.sh carry HEAD~1 2>&1 | grep -q \"it has 'none'\"", True, None),
    ("carry from a commit that did not pass", "git commit -q --allow-empty -m same && git push -q origin feat && FAKE_STATE=pending scripts/review-status.sh carry HEAD~1", False, None),
    ("carry from a pass that covered another description", "FAKE_STATE=success FAKE_OLD_HASH=000000000000 scripts/review-status.sh carry HEAD~1", False, None),
    ("carry from a pass, same files, names the PR body", "FAKE_STATE=success scripts/review-status.sh carry HEAD~1", True, "PR body {body}"),
    ("no verdict given is a usage error", "scripts/review-status.sh; [ $? = 2 ]", True, None),
]

with tempfile.TemporaryDirectory() as tmp:
    tmp = pathlib.Path(tmp)
    remote, repo, bin_dir, log = tmp / "remote.git", tmp / "repo dir", tmp / "bin", tmp / "gh.log"
    bin_dir.mkdir()
    (bin_dir / "gh").write_text(FAKE_GH)
    (bin_dir / "gh").chmod(0o755)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "FAKE_STATE"}
    env.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t",
                "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
                "PATH": f"{bin_dir}{os.pathsep}{env['PATH']}", "GH_LOG": str(log)})
    git = lambda *a, cwd=repo: subprocess.run(["git", *a], cwd=cwd, env=env, check=True, capture_output=True)
    git("init", "-q", "--bare", str(remote), cwd=tmp)
    git("init", "-q", "-b", "main", str(repo), cwd=tmp)
    (repo / "scripts").mkdir()
    for script in ["review-status.sh", "pr-body-hash.sh"]:
        shutil.copy2(ROOT / "scripts" / script, repo / "scripts" / script)
    (repo / "f").write_text("a\n")
    git("add", "-A")
    git("commit", "-qm", "init")
    git("remote", "add", "origin", str(remote))
    (repo / ".git/review-pr").mkdir()
    (repo / ".git/review-pr/pr-body.md").write_text("the PR body\n")
    env["BODY_HASH"] = subprocess.run(["git", "hash-object", "--stdin"], input="the PR body", env=env,
                                      capture_output=True, text=True, check=True).stdout[:12]
    for name, cmd, want_ok, logged in STATUS_CASES:
        log.write_text("")
        r = subprocess.run(["bash", "-c", cmd], cwd=repo, env=env, capture_output=True, text=True)
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, env=env, capture_output=True, text=True).stdout.strip()
        posts = [line for line in log.read_text().splitlines() if "-X POST" in line]
        if (r.returncode == 0) != want_ok:
            failures.append(f"review-status {name}: exit {r.returncode}, want {'0' if want_ok else 'non-zero'}; stderr {r.stderr.strip()!r}")
        elif logged is None and posts:
            failures.append(f"review-status {name}: posted a status: {posts}")
        elif logged is not None and not any(logged.format(head=head, body=env["BODY_HASH"]) in line for line in posts):
            failures.append(f"review-status {name}: want a POST with {logged.format(head=head, body=env['BODY_HASH'])!r}, got {posts}")

# pr-body-hash.sh leaves out only cubic's complete marked block.
START = "<!-- This is an auto-generated description by cubic. -->"
END = "<!-- End of auto-generated description by cubic. -->"
HASH_CASES = [
    # (name, description, the description it must hash like)
    ("cubic's block", f"the PR body\n\n{START}\nsummary\n{END}\n", "the PR body"),
    ("cubic's block with CRLF", f"the PR body\r\n\r\n{START}\r\nsummary\r\n{END}\r\n", "the PR body"),
    ("text after cubic's block", f"the PR body\n{START}\nsummary\n{END}\nadded later\n", "the PR body\nadded later"),
    ("a start marker with no end", f"the PR body\n{START}\nhidden\n", f"the PR body\n{START}\nhidden"),
    ("another bot's markers", "the PR body\n<!-- This is an auto-generated description by mallory. -->\nx\n"
                              "<!-- End of auto-generated description by mallory. -->\n",
     "the PR body\n<!-- This is an auto-generated description by mallory. -->\nx\n"
     "<!-- End of auto-generated description by mallory. -->"),
    ("another bot's start marker before cubic's end marker",
     "A\n<!-- This is an auto-generated description by mallory. -->\nhidden\n" + END + "\n",
     "A\n<!-- This is an auto-generated description by mallory. -->\nhidden\n" + END),
    ("cubic's block holding another bot's end marker",
     f"A\n{START}\nx\n<!-- End of auto-generated description by mallory. -->\nvisible\n{END}\n", "A"),
    ("two start markers and no end", f"A\n{START}\nsecret\n{START}\ny\n", f"A\n{START}\nsecret\n{START}\ny"),
    ("a marker inside a line", f"the PR body\nsee {START}\nx\n{END}\n", f"the PR body\nsee {START}\nx\n{END}"),
]
hash_of = lambda s: subprocess.run([str(ROOT / "scripts/pr-body-hash.sh")], input=s, capture_output=True, text=True).stdout.strip()
# The expected side is plain git, so a broken script can't break both sides.
raw_hash = lambda s: subprocess.run(["git", "hash-object", "--stdin"], input=s, capture_output=True, text=True).stdout[:12]
for name, body, like in HASH_CASES:
    if hash_of(body) != raw_hash(like):
        failures.append(f"pr-body-hash.sh on {name}: the hash differs from that of {like!r}")

# check_docs_claims.py reads tracked docs and new ones git does not ignore.
with tempfile.TemporaryDirectory() as tmp:
    repo = pathlib.Path(tmp)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
    (repo / "scripts").mkdir()
    shutil.copy2(ROOT / "scripts/check_docs_claims.py", repo / "scripts/check_docs_claims.py")
    (repo / "ok.md").write_text("Heimdall tracks licenses.\n")
    (repo / ".gitignore").write_text("ignored/\n")
    subprocess.run(["git", "init", "-q"], cwd=repo, env=env, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, env=env, check=True)
    (repo / "ignored").mkdir()
    (repo / "ignored/old.md").write_text("Foo is planned.\n")
    for name, setup, want in [("an ignored doc", None, 0), ("a new unstaged doc", "new.md", 1)]:
        if setup:
            (repo / setup).write_text("Foo is planned.\n")
        r = subprocess.run([sys.executable, str(repo / "scripts/check_docs_claims.py")], cwd=repo, env=env,
                           capture_output=True, text=True)
        if r.returncode != want:
            failures.append(f"check_docs_claims.py on {name}: exit {r.returncode}, want {want}; {r.stdout.strip()!r}")

for f in failures:
    print(f)
sys.exit(1 if failures else 0)
