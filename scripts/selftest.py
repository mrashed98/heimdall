#!/usr/bin/env python3
"""The repo's guards reject what they claim to reject.

Each case is a mistake a review has found before. scripts/check.sh must
refuse bad arguments with exit 2, and scripts/check_ci_sync.py must fail on
each broken copy of the CI workflows. Run as `scripts/check.sh scripts`.
"""

import copy
import os
import pathlib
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


# review-gate.sh: a push needs a /review-pr PASS for the tree of every commit
# it pushes. Real pushes to a scratch remote, through the installed shim, from
# a repo whose path has a space.
SHELL_CASES = [
    # (name, shell command run in the repo, want exit 0?)
    ("install writes the shim", 'scripts/review-gate.sh install && grep -q "review-gate shim" "$(git rev-parse --git-common-dir)/hooks/pre-push"', True),
    ("push of an unreviewed HEAD", "git push -q origin HEAD:refs/heads/a", False),
    ("record with uncommitted changes", "echo edit >> f; scripts/review-gate.sh record PASS; s=$?; git checkout -q f; exit $s", False),
    ("record PASS", "scripts/review-gate.sh record PASS", True),
    ("push of the reviewed HEAD", "git push -q origin HEAD:refs/heads/a", True),
    ("push of another, unreviewed branch", "git checkout -q -b other && echo o >> f && git commit -qam o && git checkout -q - && git push -q origin other", False),
    ("push wrapped in sh -c", "sh -c 'git push -q origin other'", False),
    ("a person's skip variable", "HEIMDALL_SKIP_AI_REVIEW=1 git push -q origin other", True),
    ("delete push", "git push -q origin --delete other", True),
    ("commit and push in one command", "echo w >> f && git commit -qam w && git push -q origin HEAD:refs/heads/b", False),
    ("install leaves a foreign pre-push alone", 'h="$(git rev-parse --git-common-dir)/hooks/pre-push"; printf "#!/bin/sh\\nexit 0\\n" > "$h"; scripts/review-gate.sh install 2>/dev/null; ! grep -q "review-gate shim" "$h"', True),
    ("install with core.hooksPath set writes no shim", 'h="$(git rev-parse --git-common-dir)/hooks/pre-push"; rm -f "$h"; git config core.hooksPath other-hooks; scripts/review-gate.sh install 2>/dev/null; s=$?; git config --unset core.hooksPath; [ $s = 0 ] && [ ! -e "$h" ]', True),
]
# The Claude hook blocks (exit 2) only what would switch the gate off.
HOOK_CASES = [
    ('{"tool_input":{"command":"git push --no-verify origin x"}}', 2),
    ('{"tool_input":{"command":"HEIMDALL_SKIP_AI_REVIEW=1 git push"}}', 2),
    ('{"tool_input":{"command":"git -c core.hooksPath=/dev/null push"}}', 2),
    ('{"tool_input":{"command":"git config core.HOOKSPATH x"}}', 2),
    ('not json, still --no-verify', 2),
    ('{"tool_input":{"command":"git push -u origin feat/x"}}', 0),
    ('{"tool_input":{"command":"git status"}}', 0),
]

with tempfile.TemporaryDirectory() as tmp:
    remote, repo = pathlib.Path(tmp) / "remote.git", pathlib.Path(tmp) / "repo dir"
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    env.pop("HEIMDALL_SKIP_AI_REVIEW", None)
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    for f in ["scripts/review-gate.sh", ".githooks/pre-push"]:
        (repo / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / f, repo / f)
    (repo / "f").write_text("a\n")
    for cmd in [["git", "add", "-A"], ["git", "commit", "-qm", "init"], ["git", "remote", "add", "origin", str(remote)]]:
        subprocess.run(cmd, cwd=repo, env=env, check=True, capture_output=True)
    for name, cmd, want_ok in SHELL_CASES:
        r = subprocess.run(["bash", "-c", cmd], cwd=repo, env=env, capture_output=True, text=True)
        if (r.returncode == 0) != want_ok:
            failures.append(f"review-gate {name}: exit {r.returncode}, want {'0' if want_ok else 'non-zero'}; stderr {r.stderr.strip()!r}")
    for call, want in HOOK_CASES:
        r = subprocess.run([str(repo / "scripts/review-gate.sh"), "claude-hook"], cwd=repo, env=env, input=call, capture_output=True, text=True)
        if r.returncode != want:
            failures.append(f"review-gate claude-hook {call!r}: exit {r.returncode}, want {want}")

for f in failures:
    print(f)
sys.exit(1 if failures else 0)
