#!/usr/bin/env bash
# The hash a `review-pr` status names for a PR description, read on stdin.
# scripts/review-status.sh and .github/workflows/review-pr-body.yml both run
# this, so they always agree.
#
# A block a bot adds between its own markers (cubic writes
# "<!-- This is an auto-generated description by cubic. -->" ...
# "<!-- End of auto-generated description by cubic. -->" seconds after a PR
# opens) is left out, and so are carriage returns and trailing newlines.
set -euo pipefail
body="$(awk '
  /^<!-- This is an auto-generated description by [^ ]+\. -->$/ { skip = 1 }
  !skip { print }
  /^<!-- End of auto-generated description by [^ ]+\. -->$/ { skip = 0 }
' | tr -d '\r')"
printf '%s' "$body" | git hash-object --stdin | cut -c1-12
