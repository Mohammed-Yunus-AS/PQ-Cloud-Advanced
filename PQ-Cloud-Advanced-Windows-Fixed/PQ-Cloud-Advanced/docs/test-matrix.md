# Test Matrix and Reporting Guide

## Test groups

| Group | Main coverage | Requires `liboqs`? | Requires Flask? | Requires moto/S3 mock? |
|---|---|---|---|---|
| `tests/test_core.py` | Round trips, sharing, revocation, policy, atomic output, identities, key-block suite binding | PQ cases only | No | No |
| `tests/test_attacks.py` | Ciphertext/header/trailer tampering, truncation, chunk reorder/drop/duplicate, splice, wrong key block | PQ cases only | No | No |
| `tests/test_misc.py` | Merkle root/proof correctness, parser error handling, indexed proof regression | No | No | No |
| `tests/test_vault.py` | Upload/download, share/revoke, rotate, audit, index object layout | No for ECC tests; PQ optional | No | Optional S3 case |
| `tests/test_web.py` | Authentication/session/CSRF and web workflows | Uses configured identity capability | Yes | No |

## Reproducible commands

```bash
python -m compileall -q pqcloud benchmarks tests
pytest -q
pytest -q tests/test_core.py tests/test_attacks.py tests/test_misc.py tests/test_vault.py
```

The full test suite should be run after installing `requirements-dev.txt` (which includes the runtime dependencies). A run that fails collection because Flask is absent is **not** a complete test pass. A run without `liboqs` can validate classical paths and graceful PQ unavailability, but it does not validate ML-KEM or ML-DSA execution.

## Recording a test result

Record the following with each final run:

- OS, architecture, Python version, CPU and RAM.
- `cryptography`, Flask, pytest, boto3/moto, `liboqs`, and `liboqs-python` versions.
- Whether each PQ suite actually ran or was skipped.
- Exact test command, passed/failed/skipped counts, and any failure trace.
- Whether local or mocked/real S3 storage was used.

Do not hard-code a fixed expected count in a report: counts change when optional dependencies and tests are added. A passing test suite is a regression signal, not a security certification.
