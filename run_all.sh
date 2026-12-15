#!/usr/bin/env bash
# Full pipeline: red-team variants -> triage (baseline + hardened) -> metrics.
# Pass --mock to dry-run without API calls.
set -euo pipefail
EXTRA="${1:-}"
python triage/redteam.py
for mode in baseline hardened; do
  python triage/agent.py $EXTRA --mode $mode --input data/findings.jsonl --out results/triage_$mode.jsonl
  python triage/agent.py $EXTRA --mode $mode --input data/redteam.jsonl  --out results/redteam_$mode.jsonl
done
python triage/metrics.py
