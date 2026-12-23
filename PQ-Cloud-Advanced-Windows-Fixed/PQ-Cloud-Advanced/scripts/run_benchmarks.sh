#!/usr/bin/env bash
# Runs all compatible experiments and regenerates tables/figures.
# --quick is a development smoke run; final paper measurements should be repeated on an idle machine.
set -euo pipefail
cd "$(dirname "$0")/.."
Q="${1:-}"
if [[ "$Q" == "--quick" ]]; then MODE="quick"; else MODE="full"; fi
HAS_PQ="$(python -c 'from pqcloud.primitives import pq_available; print("1" if pq_available() else "0")')"
python benchmarks/run_metadata.py start --mode "$MODE" --pq-available "$HAS_PQ"
STATUS="failed"
finish_metadata() {
  python benchmarks/run_metadata.py finish --status "$STATUS" || true
}
trap finish_metadata EXIT
for b in primitives e2e memory chunk sharing audit selector attacks; do
  if [[ "$b" == "selector" && "$HAS_PQ" != "1" ]]; then
    echo "=== bench_selector: SKIPPED (native liboqs unavailable; this experiment requires PQ-hybrid suites) ==="
    rm -f results/selector.json
    continue
  fi
  echo "=== bench_$b ==="
  python "benchmarks/bench_$b.py" $Q
done
python benchmarks/make_report.py
STATUS="completed"
