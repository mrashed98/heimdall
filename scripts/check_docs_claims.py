#!/usr/bin/env python3
"""Fail when a doc promises future work in one of the phrases PROMISE lists.

A line such as "License tracking is planned" stays true until the feature
ships, then turns false in a file the shipping change never opens (#98).
Docs say what Heimdall does today; planned work lives in the GitHub backlog,
which a doc can link to without naming the feature.

Usage: check_docs_claims.py [file ...]   (default: every .md/.mdx in the repo)
"""

import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Changelogs record the past, including what was then planned; superpowers
# holds frozen plans.
SKIP = ("CHANGELOG.md", "docs/site/src/content/docs/project/changelog.md", "docs/superpowers/")
# A space matches whitespace with Markdown emphasis (`*`, `_`) around it, so a
# phrase wrapped across lines or split by emphasis counts. Backticks mark
# code, such as a type named `Planned`, so they break a phrase.
PROMISE = re.compile(
    (r"\b(?:is|are|was|were) planned\b|\bplanned for\b|\bcoming soon\b|\bwill be (?:added|supported)\b"
     r"|\bin a (?:future|later) (?:release|version)\b|\bon the roadmap\b").replace(" ", r"[*_]*\s+[*_]*"),
    re.I,
)
FIX = "say what Heimdall does today, and link planned work to the backlog (https://github.com/mrashed98/heimdall/issues) without naming it"

# Each form the check claims to catch, and text it must let through.
BAD = [
    "License tracking and policies are planned.",
    "License tracking and policies are\n  planned.",
    "The exporter is **planned**.",
    "VEX is coming **soon**.",
    "SPDX export is planned.",
    "VEX was planned.",
    "Both were planned.",
    "Planned for 0.7: SPDX export.",
    "LDAP sign-in is coming soon.",
    "Jira will be added.",
    "OpenVEX will be supported.",
    "Arrives in a future release.",
    "Arrives in a later version.",
    "VEX is on the roadmap.",
]
GOOD = [
    "Planned work is in the [backlog](https://github.com/mrashed98/heimdall/issues).",
    "It shows each component's licenses but does not judge them.",
    "The planner runs once a day.",
    "Push a `Planned` for each target.",
    "## What Heimdall does not do (yet)",
]


def selftest() -> list[str]:
    bad = [f"check_docs_claims.py misses its own example: {s!r}" for s in BAD if not PROMISE.search(s)]
    bad += [f"check_docs_claims.py flags its own allowed example: {s!r}" for s in GOOD if PROMISE.search(s)]
    return bad


def docs(args: list[str]):
    if args:
        yield from (pathlib.Path(a) for a in args)
        return
    # Tracked files, and new ones git does not ignore (a doc written but not
    # yet staged), so not other worktrees under .claude/worktrees (ignored) or
    # node_modules. No inherited GIT_* variables: inside a git hook they name
    # the real repository, not ROOT.
    # LC_ALL=C keeps git's "not a git repository" message untranslated.
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, "LC_ALL": "C"}
    r = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.md", "*.mdx"], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    if r.returncode == 0:
        found = filter(None, r.stdout.split("\0"))
    elif "not a git repository" in r.stderr:
        # The pre-commit hook's copy of the index, which holds only tracked
        # files.
        found = (q.relative_to(ROOT).as_posix() for q in ROOT.rglob("*")
                 if q.suffix in {".md", ".mdx"} and "node_modules" not in q.parts)
    else:
        sys.exit(f"check_docs_claims.py: git ls-files failed in {ROOT}: {r.stderr.strip()}")
    for rel in sorted(found):
        # A tracked doc deleted but not yet staged is still listed.
        if not rel.startswith(SKIP) and (ROOT / rel).exists():
            yield ROOT / rel


def main() -> None:
    bad = selftest()
    for path in docs(sys.argv[1:]):
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            bad.append(f"{path}: is not UTF-8")
            continue
        for m in PROMISE.finditer(text):
            n = text.count("\n", 0, m.start()) + 1
            bad.append(f"{path}:{n}: promises future work ({' '.join(m.group(0).split())!r}); {FIX}")
    for b in bad:
        print(b)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
