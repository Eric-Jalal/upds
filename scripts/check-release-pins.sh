#!/usr/bin/env bash
# Checks that everything a reader copies from this repository names the version being released:
# the `go install ...@vX.Y.Z` lines, the action reference and the UPDS_VERSION of the examples.
#
#   scripts/check-release-pins.sh v1.0.0
#
# To release: update the pins, run this, merge, then tag the merge commit. The release workflow
# runs it again and stops before it publishes anything if a pin names another version.
set -euo pipefail

version=${1:?usage: check-release-pins.sh vX.Y.Z}
if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "$version is not a release version (vX.Y.Z)"
  exit 2
fi
cd "$(dirname "$0")/.."

pattern='(github-action|cmd/upds(-broker|-grantor)?)@v[0-9]+\.[0-9]+\.[0-9]+|UPDS_VERSION: v[0-9]+\.[0-9]+\.[0-9]+'
# Tests are not something a reader copies, and their made-up versions are no pins.
pins=$(grep -rnoE --exclude='*_test.sh' --exclude='*_test.go' "$pattern" README.md docs examples integrations || true)
if [ -z "$pins" ]; then
  echo "no version pin found: this script's pattern no longer matches the documentation"
  exit 1
fi
# Each line ends with the version it names. Anchored, so v1.0.1 does not pass for v1.0.10.
stale=$(printf '%s\n' "$pins" | grep -vE "(@|: )${version//./\\.}\$" || true)
if [ -n "$stale" ]; then
  echo "these name another version than $version:"
  printf '%s\n' "$stale"
  exit 1
fi
echo "$(printf '%s\n' "$pins" | wc -l | tr -d ' ') pins, all $version"
