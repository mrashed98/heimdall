#!/usr/bin/env python3
"""Fail on the cache mistakes reviews found in the repo's composite actions.

  scripts/check_actions.py [ACTION.yml ...]   (default: every action.yml git lists)

In a composite action:
- no `actions/cache`: it saves only when the job succeeds, so a failing
  scan, the run that most needs the cache next time, never saves it. Use
  `actions/cache/restore`, then `actions/cache/save` with `if: always()`.
- a save step has `if:` with `always()`, and an earlier restore step with
  the same `key` and `path`.
- the key changes every run (it names `run_id`), or a second run cannot
  save at all.
- at most one restore key, and it is the key without its per-run end: the
  start of the key as written, or the `steps.<id>.outputs` of the step that
  makes the key. A broader one lets another job's or target's cache answer.
"""

import pathlib
import re
import subprocess
import sys

try:
    import yaml
except ImportError:
    sys.exit("check_actions.py: PyYAML is missing (pip install pyyaml / apt-get install python3-yaml)")

ROOT = pathlib.Path(__file__).resolve().parent.parent
STEP_OUTPUT = re.compile(r"^\$\{\{\s*steps\.([\w-]+)\.outputs\.[\w-]+\s*\}\}$")
RUN_PART = re.compile(r"\$\{\{\s*github\.run_(id|attempt|number)\s*\}\}|[-_.]")


def action_files():
    try:
        out = subprocess.run(["git", "ls-files", "-z", "-co", "--exclude-standard", "--", "action.yml", "action.yaml",
                              "*/action.yml", "*/action.yaml"], cwd=ROOT, capture_output=True, text=True)
    except FileNotFoundError:
        sys.exit("check_actions.py: git is not installed; pass the action files as arguments")
    if out.returncode != 0:
        sys.exit(f"check_actions.py: git ls-files failed: {out.stderr.strip()}")
    # A tracked file deleted in the working tree has nothing left to check.
    return [p for p in (ROOT / f for f in out.stdout.split("\0") if f) if p.exists()]


def uses(step):
    return str(step.get("uses", "")).split("@")[0]


def made_by(value, steps):
    """The step whose output `value` is, if it is exactly one step output."""
    m = STEP_OUTPUT.match(str(value).strip())
    return next((s for s in steps if m and s.get("id") == m.group(1)), None)


def per_run(key, steps):
    maker = made_by(key, steps)
    text = str(maker.get("run", "")) if maker else str(key)
    return "run_id" in text or "GITHUB_RUN_ID" in text


def restore_key_problem(key, restore_key, steps):
    if made_by(key, steps) is not None:
        if made_by(restore_key, steps) is not made_by(key, steps):
            return "comes from another step than the key"
        return None
    if not str(key).startswith(restore_key) or str(key) == restore_key:
        return "is not the start of the key"
    rest = str(key)[len(restore_key):]
    if RUN_PART.sub("", rest):
        return f"leaves out {rest!r}, more than the key's run part"
    if not per_run(rest, steps):
        return "leaves in the key's per-run end"
    return None


def problems(path, rel):
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        return [f"{rel}: cannot read: {e}"]
    runs = (doc or {}).get("runs") or {}
    if runs.get("using") != "composite":
        return []
    out = []
    steps = runs.get("steps") or []
    for i, step in enumerate(steps):
        name = step.get("name") or f"step {i + 1}"
        with_ = step.get("with") or {}
        kind = uses(step)
        if kind == "actions/cache":
            out.append(f"{rel}: {name}: actions/cache saves only when the job succeeds; "
                       "use actions/cache/restore, then actions/cache/save with `if: always()`")
        if kind == "actions/cache/save":
            if "always()" not in str(step.get("if", "")):
                out.append(f"{rel}: {name}: actions/cache/save needs `if: always()` (with any other condition), "
                           "or a failed step before it skips the save")
            if not any(uses(r) == "actions/cache/restore" and (r.get("with") or {}).get("key") == with_.get("key")
                       and (r.get("with") or {}).get("path") == with_.get("path") for r in steps[:i]):
                out.append(f"{rel}: {name}: no earlier actions/cache/restore step has this save's `key` and `path`")
        if kind in ("actions/cache", "actions/cache/restore", "actions/cache/save"):
            if not per_run(with_.get("key", ""), steps):
                out.append(f"{rel}: {name}: the key does not change per run (no run_id), so only the first run saves")
        if kind in ("actions/cache", "actions/cache/restore"):
            keys = [k.strip() for k in str(with_.get("restore-keys", "")).splitlines() if k.strip()]
            if len(keys) > 1:
                out.append(f"{rel}: {name}: {len(keys)} restore-keys; use one, the key without its per-run end, "
                           "so another job's or target's cache never answers")
            for k in keys[:1]:
                why = restore_key_problem(with_.get("key", ""), k, steps)
                if why:
                    out.append(f"{rel}: {name}: the restore key {k!r} {why}; use the key without its per-run end")
    return out


def main(args):
    files = [pathlib.Path(a).resolve() for a in args] or action_files()
    found = []
    for f in files:
        rel = f.relative_to(ROOT) if f.is_relative_to(ROOT) else f
        found += problems(f, rel)
    for p in found:
        print(p)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
