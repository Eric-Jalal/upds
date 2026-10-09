#!/usr/bin/env bash
# Build an anonymised artifact archive of the UPDS repository for double-anonymous review.
# Excludes git history, caches, state files and anything that could identify the authors.
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$SRC/../upds-artifact-anon.zip}"
TMP="$(mktemp -d)"
rsync -a --exclude '.git' --exclude '__pycache__' --exclude '*.egg-info' --exclude '.pytest_cache' \
      --exclude 'examples/**/.terraform' --exclude 'examples/**/terraform.tfstate*' --exclude 'examples/**/*.zip' \
      --exclude 'examples/**/moto.log' --exclude 'examples/**/preview.err' --exclude 'scripts-make-anon-artifact.sh' \
      "$SRC/" "$TMP/upds/"
# Fail if any identifying string remains
if grep -rniE 'eric|jalal|elisa|wartsila|wärtsilä|@gmail|@elisa|github.com/eric' "$TMP/upds" >/dev/null; then
  echo "identifying strings found:"; grep -rniE 'eric|jalal|elisa|wartsila|wärtsilä|@gmail|@elisa|github.com/eric' "$TMP/upds" | head; exit 1
fi
(cd "$TMP" && zip -qr "$OUT" upds)
echo "wrote $OUT"; rm -rf "$TMP"
