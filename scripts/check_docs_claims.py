#!/usr/bin/env python3
"""Fail when a doc promises future work instead of describing the code.

A line such as "License tracking is planned" stays true until the feature
ships, then turns false in a file the shipping change never opens (#98).
Docs say what Heimdall does today; planned work lives in the GitHub backlog,
which a doc can link to without naming the feature.

Usage: check_docs_claims.py [file ...]   (default: every .md/.mdx in the repo)
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIP = {"node_modules", "dist", "target", ".git", ".astro", "superpowers"}
# Changelogs record the past, including what was then planned.
SKIP_FILES = {"CHANGELOG.md", "docs/site/src/content/docs/project/changelog.md"}
PROMISE = re.compile(
    r"\b(?:is|are|was|were) planned\b|\bplanned for\b|\bcoming soon\b|\bwill be (?:added|supported)\b"
    r"|\bin a (?:future|later) (?:release|version)\b|\bon the roadmap\b",
    re.I,
)
FIX = "say what Heimdall does today, and link planned work to the backlog (https://github.com/mrashed98/heimdall/issues) without naming it"

# Each form the check claims to catch, and text it must let through.
BAD = [
    "License tracking and policies are planned.",
    "SPDX export is planned for 0.7.",
    "LDAP sign-in is coming soon.",
    "Jira will be added later.",
    "Arrives in a future release.",
    "VEX is on the roadmap.",
]
GOOD = [
    "Planned work is in the [backlog](https://github.com/mrashed98/heimdall/issues).",
    "It shows each component's licenses but does not judge them.",
    "The planner runs once a day.",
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
    for path in sorted(ROOT.rglob("*")):
        rel = path.relative_to(ROOT)
        if path.suffix in {".md", ".mdx"} and not SKIP & set(rel.parts) and rel.as_posix() not in SKIP_FILES:
            yield path


def main() -> None:
    bad = selftest()
    for path in docs(sys.argv[1:]):
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if m := PROMISE.search(line):
                bad.append(f"{path}:{n}: promises future work ({m.group(0)!r}); {FIX}")
    for b in bad:
        print(b)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
