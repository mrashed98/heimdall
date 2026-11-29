#!/usr/bin/env bash
# The hash a `review-pr` status names for a PR description, read on stdin.
# scripts/review-status.sh and .github/workflows/review-pr-body.yml both run
# this, so they always agree.
#
# cubic rewrites every new PR's description seconds after it opens, adding a
# block between the two marker lines below. That block is left out, and so
# are carriage returns and trailing newlines. Only cubic's exact markers, each
# on its own line, count; a start marker with no end marker after it hides
# nothing.
set -euo pipefail
body="$(tr -d '\r' | awk '
  $0 == "<!-- This is an auto-generated description by cubic. -->" && !skip { skip = 1; held = $0; next }
  skip && $0 == "<!-- End of auto-generated description by cubic. -->" { skip = 0; held = ""; next }
  skip { held = held "\n" $0; next }
  { print }
  END { if (skip) print held }
')"
printf '%s' "$body" | git hash-object --stdin | cut -c1-12
