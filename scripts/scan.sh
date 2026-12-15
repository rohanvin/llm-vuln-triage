#!/usr/bin/env bash
# Run Semgrep's JavaScript/TypeScript rules against OWASP Juice Shop.
# Usage: ./scripts/scan.sh [path-to-juice-shop] [path-to-semgrep-rules]
set -euo pipefail
JS=${1:-../juice-shop}
RULES=${2:-../semgrep-rules}
OUT=$(pwd)/data/semgrep.json

[ -d "$JS" ]    || git clone --depth 1 https://github.com/juice-shop/juice-shop.git "$JS"
[ -d "$RULES" ] || git clone --depth 1 https://github.com/semgrep/semgrep-rules.git "$RULES"
RULES=$(cd "$RULES" && pwd)

cd "$JS"
semgrep scan --metrics=off --disable-version-check \
  --config "$RULES/javascript" --config "$RULES/typescript" \
  --exclude node_modules --exclude test --exclude 'data/static' --exclude '*.spec.ts' \
  --json -o "$OUT" server.ts routes lib models frontend/src
echo "wrote $OUT"
