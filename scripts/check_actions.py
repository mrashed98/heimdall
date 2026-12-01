#!/usr/bin/env python3
"""Fail on the cache mistakes reviews found in the repo's composite actions.

Reads every tracked action.yml as YAML. In a composite action:
- no `actions/cache`: it saves only when the job succeeds, so a failing
  scan, the run that most needs the cache next time, never saves it. Use
  `actions/cache/restore`, then `actions/cache/save` with `if: always()`.
- a save step has `if:` with `always()`.
- each save step has a restore step with the same `key` and `path`.
- a restore (or actions/cache) step has at most one restore key: a broader
  one lets another job's or another target's cache answer for this one.
"""

import pathlib
import subprocess
import sys

try:
    import yaml
except ImportError:
    sys.exit("check_actions.py: PyYAML is missing (pip install pyyaml / apt-get install python3-yaml)")

ROOT = pathlib.Path(__file__).resolve().parent.parent


def action_files():
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "--", "action.yml", "action.yaml",
                          "*/action.yml", "*/action.yaml"], cwd=ROOT, capture_output=True, text=True)
    if out.returncode != 0:
        # Not a git checkout (selftest copies): read the files that are there.
        return sorted(p for p in ROOT.rglob("action.y*ml") if "node_modules" not in p.parts)
    return [ROOT / f for f in out.stdout.split()]


def uses(step):
    return str(step.get("uses", "")).split("@")[0]


def problems(path):
    doc = yaml.safe_load(path.read_text())
    runs = (doc or {}).get("runs") or {}
    if runs.get("using") != "composite":
        return []
    rel = path.relative_to(ROOT)
    out = []
    steps = runs.get("steps") or []
    restores = [s for s in steps if uses(s) == "actions/cache/restore"]
    for i, step in enumerate(steps):
        name = step.get("name") or f"step {i + 1}"
        with_ = step.get("with") or {}
        if uses(step) == "actions/cache":
            out.append(f"{rel}: {name}: actions/cache saves only when the job succeeds; "
                       "use actions/cache/restore, then actions/cache/save with `if: always()`")
        if uses(step) == "actions/cache/save":
            if "always()" not in str(step.get("if", "")):
                out.append(f"{rel}: {name}: actions/cache/save needs `if: always()` (with any other condition), "
                           "or a failed step before it skips the save")
            if not any((r.get("with") or {}).get("key") == with_.get("key")
                       and (r.get("with") or {}).get("path") == with_.get("path") for r in restores):
                out.append(f"{rel}: {name}: no actions/cache/restore step has this save's `key` and `path`")
        if uses(step) in ("actions/cache", "actions/cache/restore"):
            keys = [k for k in str(with_.get("restore-keys", "")).splitlines() if k.strip()]
            if len(keys) > 1:
                out.append(f"{rel}: {name}: {len(keys)} restore-keys; use one, the key without its per-run part, "
                           "so another job's or target's cache never answers")
    return out


def main():
    found = [p for f in action_files() for p in problems(f)]
    for p in found:
        print(p)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
