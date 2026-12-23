# Benchmark results

The active JSON files and `tables.md` in this directory are a **development quick/smoke run** from the upgraded code. They confirm that the benchmark paths execute in the current classical-only environment; they are not publication-quality measurements and must not be used to make statistically strong performance claims. The `selector` benchmark is skipped because native `liboqs` was unavailable.

Fresh benchmark output is written directly into this directory by `scripts/run_benchmarks.sh` and includes JSON results, `tables.md`, generated figures, and run metadata. Run `./scripts/run_benchmarks.sh` on an idle machine for the full experiment suite. For a paper, repeat on documented hardware, keep raw JSON outputs, report uncertainty, and do not compare small timing differences below measurement noise.

The contents of `archive-v1/` are historical measurements from the implementation before the streaming Merkle accumulator and indexed-audit changes. They are kept for provenance and comparison only; they do **not** measure the current code and must not be cited as current performance results. `bench_selector.py` requires native `liboqs` and is skipped when it is unavailable.
