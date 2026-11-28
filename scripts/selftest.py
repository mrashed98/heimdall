#!/usr/bin/env python3
"""The repo's guards reject what they claim to reject.

Each case is a mistake a review has found before. scripts/check.sh must
refuse bad arguments with exit 2, and scripts/check_ci_sync.py must fail on
each broken copy of the CI workflows. Run as `scripts/check.sh scripts`.
"""

import copy
import json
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


# review-gate.sh: a push needs a /review-pr PASS for the exact tree it pushes.
def gate_cases(repo):
    """(name, command, stdin, env, want exit); run in order in `repo`."""
    gate = [str(repo / "scripts/review-gate.sh")]
    hook = gate + ["claude-hook"]
    def call(cmd):
        return json.dumps({"cwd": str(repo), "tool_input": {"command": cmd}})
    return [
        ("unreviewed HEAD", gate + ["check"], None, {}, 1),
        ("hook: push of unreviewed HEAD", hook, call("git push origin x"), {}, 2),
        ("hook: push after cd", hook, call(f"cd {repo} && git push -u origin x"), {}, 2),
        ("hook: git -C push", hook, call(f"git -C {repo} push"), {}, 2),
        ("hook: gh pr create", hook, call("gh pr create --fill"), {}, 2),
        ("hook: skip prefix", hook, call("HEIMDALL_SKIP_AI_REVIEW=1 git push"), {}, 0),
        ("hook: delete a remote branch", hook, call("git push origin --delete x"), {}, 0),
        ("hook: not a push", hook, call("git status && echo git push"), {}, 0),
        ("pre-push: unreviewed commit", [str(repo / ".githooks/pre-push")], "refs/heads/x HEAD_SHA refs/heads/x " + "0" * 40 + "\n", {}, 1),
        ("pre-push: deleted ref", [str(repo / ".githooks/pre-push")], "(delete) " + "0" * 40 + " refs/heads/x HEAD_SHA\n", {}, 0),
        ("skip variable", gate + ["check"], None, {"HEIMDALL_SKIP_AI_REVIEW": "1"}, 0),
        ("record PASS", gate + ["record", "PASS"], None, {}, 0),
        ("reviewed HEAD", gate + ["check"], None, {}, 0),
        ("hook: push of reviewed HEAD", hook, call("git push origin x"), {}, 0),
        ("record with uncommitted changes", ["sh", "-c", "echo edit >> f && scripts/review-gate.sh record PASS; s=$?; git checkout -q f; exit $s"], None, {}, 1),
        ("a fix committed after the review", ["sh", "-c", "echo fix >> f && git commit -qam fix && scripts/review-gate.sh check"], None, {}, 1),
    ]


with tempfile.TemporaryDirectory() as tmp:
    repo = pathlib.Path(tmp)
    for f in ["scripts/review-gate.sh", ".githooks/pre-push"]:
        (repo / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / f, repo / f)
    git = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    env = {**os.environ, **git}
    env.pop("HEIMDALL_SKIP_AI_REVIEW", None)
    sh = lambda *a: subprocess.run(a, cwd=repo, env=env, check=True, capture_output=True)
    sh("git", "init", "-q")
    (repo / "f").write_text("a\n")
    sh("git", "add", "-A")
    sh("git", "commit", "-qm", "init")
    for name, args, stdin, extra, want in gate_cases(repo):
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()
        r = subprocess.run(args, cwd=repo, env={**env, **extra}, capture_output=True, text=True,
                           input=stdin.replace("HEAD_SHA", head) if stdin else None)
        if r.returncode != want:
            failures.append(f"review-gate {name}: exit {r.returncode}, want {want}; stderr {r.stderr.strip()!r}")

for f in failures:
    print(f)
sys.exit(1 if failures else 0)
