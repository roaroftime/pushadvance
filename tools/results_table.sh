#!/usr/bin/env bash
# Print a markdown table comparing the reference output of every sample this fork has re-run with the
# upstream one: lines of pseudocode and lines that still contain a VEX flag-helper call.
#
#   tools/results_table.sh [upstream-commit]      (default: the commit the fork started from)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
BASE="${1:-78c58f0}"
echo "| sample | lines upstream | lines now | flag-helper lines upstream | flag-helper lines now |"
echo "| --- | ---: | ---: | ---: | ---: |"
for f in samples/*/last_decomp_result.c; do
  s="$(basename "$(dirname "$f")")"
  git cat-file -e "$BASE:$f" 2>/dev/null || continue
  git diff --quiet "$BASE" -- "$f" && continue
  ul=$(git show "$BASE:$f" | wc -l); uh=$(git show "$BASE:$f" | grep -c "calculate_" || true)
  nl=$(wc -l < "$f"); nh=$(grep -c "calculate_" "$f" || true)
  echo "| $s | $ul | $nl | $uh | $nh |"
done
