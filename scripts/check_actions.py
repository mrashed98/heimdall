#!/usr/bin/env python3
"""Fail on the cache mistakes reviews found in the repo's composite actions.

  scripts/check_actions.py [ACTION.yml ...]

Default: every action.yml git lists (tracked, or new and not ignored); in a
tree that is not a repository (the pre-commit hook's index copy), every one
on disk.

In a composite action:
- no `actions/cache`: it saves only when the job succeeds, so a failing
  scan, the run that most needs the cache next time, never saves it. Use
  `actions/cache/restore`, then `actions/cache/save` with `if: always()`.
- a save step has `if:` with `always()`, and an earlier restore step with
  the same `key` and `path`; each restore has a later save like it, and a
  restore key.
- at most one restore key.
- a key written out names `run_id` and `run_attempt` (else a later run or a
  re-run cannot save), and its restore key is that key without them, ending
  at a separator (so `c-build-` is not cut to `c-build`, which also matches
  `c-buildx-...`; job `build-arm`'s keys still start with `c-build-`).
- a key a step makes (`steps.<id>.outputs`) is shell, which this does not
  read: its restore key must be another output of the same step, and the
  values are checked by running the step (selftest.py does for the scan
  action).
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
EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
STEP_OUTPUT = re.compile(r"^\$\{\{steps\.([\w-]+)\.outputs\.([\w-]+)\}\}$")
RUN_PART = re.compile(r"\$\{\{github\.run_(id|attempt)\}\}|[-_.]")
ALWAYS = re.compile(r"(?<![\w])always\(\)")
NEGATED = re.compile(r"!\s*\(*\s*always\(\)")


def action_files():
    if not (ROOT / ".git").exists():
        # The pre-commit hook's `git checkout-index` copy: no repository,
        # and the files on disk are exactly the staged ones.
        return sorted(p for p in ROOT.rglob("action.y*ml") if "node_modules" not in p.relative_to(ROOT).parts)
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


def norm(value):
    """`value` with the spacing inside `${{ }}` trimmed and the expression
    lowercased (GitHub reads expressions without regard to case)."""
    return EXPR.sub(lambda m: "${{" + m.group(1).lower() + "}}", str(value or "").strip())


def made_by(value, steps):
    """(step, output) when `value` is exactly one step's output."""
    m = STEP_OUTPUT.match(norm(value))
    step = next((s for s in steps if m and str(s.get("id", "")).lower() == m.group(1)), None)
    return (step, m.group(2)) if step else None


def key_of(step, steps):
    """The step's `key`, with a restore step's `cache-primary-key` output
    followed back to that step's own key."""
    key = norm((step.get("with") or {}).get("key"))
    made = made_by(key, steps)
    if made and uses(made[0]) == "actions/cache/restore" and made[1] == "cache-primary-key":
        return norm(made[0]["with"].get("key"))
    return key


def per_run(key):
    """A written-out key names the run and the attempt."""
    return "${{github.run_id}}" in key and "${{github.run_attempt}}" in key


def restore_key_problem(key, restore_key, steps):
    made = made_by(key, steps)
    if made:
        other = made_by(restore_key, steps)
        if other is None or other[0] is not made[0]:
            return "comes from another step than the key"
        if other[1] == made[1]:
            return "is the key itself, so nothing older is ever restored"
        return None
    if not key.startswith(restore_key) or key == restore_key:
        return "is not the start of the key"
    if not restore_key.endswith(("-", "_", ".", "/")):
        return "does not end at a separator, so it also matches longer keys"
    rest = key[len(restore_key):]
    if RUN_PART.sub("", rest):
        return f"leaves out {rest!r}, more than the key's run part"
    if any(part in restore_key for part in ("${{github.run_id}}", "${{github.run_attempt}}")):
        return "keeps part of the key's run part"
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
        if kind not in ("actions/cache", "actions/cache/restore", "actions/cache/save"):
            continue
        key = key_of(step, steps)
        if kind == "actions/cache":
            out.append(f"{rel}: {name}: actions/cache saves only when the job succeeds; "
                       "use actions/cache/restore, then actions/cache/save with `if: always()`")
        if kind == "actions/cache/save":
            cond = str(step.get("if", ""))
            if not ALWAYS.search(cond) or NEGATED.search(cond):
                out.append(f"{rel}: {name}: actions/cache/save needs `if: always()` (with any other condition), "
                           "or a failed step before it skips the save")
            if not any(uses(r) == "actions/cache/restore" and key_of(r, steps) == key
                       and norm((r.get("with") or {}).get("path")) == norm(with_.get("path")) for r in steps[:i]):
                out.append(f"{rel}: {name}: no earlier actions/cache/restore step has this save's `key` and `path`")
        if made_by(key, steps) is None and not per_run(key):
            out.append(f"{rel}: {name}: the key does not name both run_id and run_attempt, "
                       "so a later run or a re-run cannot save")
        if kind == "actions/cache/save":
            continue
        restore_keys = with_.get("restore-keys", "")
        if not isinstance(restore_keys, str):
            out.append(f"{rel}: {name}: restore-keys must be a string, one key per line")
            continue
        keys = [k.strip() for k in restore_keys.splitlines() if k.strip()]
        if kind == "actions/cache/restore":
            if not keys:
                out.append(f"{rel}: {name}: no restore-keys, so a per-run key never restores an earlier run")
            if not any(uses(s) == "actions/cache/save" and key_of(s, steps) == key
                       and norm((s.get("with") or {}).get("path")) == norm(with_.get("path")) for s in steps[i + 1:]):
                out.append(f"{rel}: {name}: no later actions/cache/save step has this restore's `key` and `path`")
        if len(keys) > 1:
            out.append(f"{rel}: {name}: {len(keys)} restore-keys; use one, the key without its run part, "
                       "so another job's or target's cache never answers")
        for k in keys[:1]:
            why = restore_key_problem(key, norm(k), steps)
            if why:
                out.append(f"{rel}: {name}: the restore key {k!r} {why}; use the key without its run part")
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
