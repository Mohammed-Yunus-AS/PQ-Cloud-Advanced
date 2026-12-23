# Release Validation Record

This file records the checks actually run while preparing the upgraded project. It is intentionally explicit about optional dependencies and unrun configurations.

## Environment

- OS: Linux x86_64
- Python: 3.13.5
- `cryptography`: 46.0.4
- Native `liboqs` / `liboqs-python`: unavailable
- Flask: unavailable in the validation runtime
- `moto`: unavailable in the validation runtime

## Results

| Check | Result | Scope / limitation |
|---|---|---|
| `python -m compileall -q pqcloud benchmarks tests` | Passed | Syntax compilation; not a security audit |
| `pytest -q tests/test_core.py tests/test_attacks.py tests/test_misc.py tests/test_vault.py` | 61 passed, 9 skipped | Classical/local paths passed. One PQ-only test and the S3-mock cases were skipped because native `liboqs` and `moto` were unavailable. |
| `pytest -q` | Blocked during collection | `tests/test_web.py` could not import Flask in this runtime. Install `requirements-dev.txt` and rerun the full suite. This is **not** a full-suite pass. |
| `PQCLOUD_PASSPHRASE='...' ./scripts/demo_cli.sh` | Passed | End-to-end classical fallback: identity generation, file encrypt/decrypt, local vault upload, indexed Merkle audit, download, and byte-for-byte comparison. Does not validate PQ algorithms. |
| `./scripts/run_benchmarks.sh --quick` | Completed | Smoke measurements only. The selector benchmark was skipped because native `liboqs` was unavailable. Raw JSON, tables, figures, and run metadata are stored under `results/`. |

## Before submission

1. Install `requirements-dev.txt`, then run `pytest -q` so Flask and mocked S3 tests execute.
2. Build and install native `liboqs`, install `requirements-pq.txt`, and rerun all PQ-specific tests and the selector benchmark.
3. Run the full benchmark suite on a documented, otherwise idle machine; repeat the measurement set and retain the environment metadata.
4. Replace or supplement the current benchmark smoke results before using any timing or memory claim in a research manuscript.
5. Request independent cryptographic review before any production deployment.
