# PQ-Cloud: Start Here

This is the upgraded project package. Start with `README.md` for the full installation and usage guide.

## If you are on Windows

1. Install Python 3.12 or newer (Python 3.12 is the recommended course/demo environment).
2. Open PowerShell in this project directory.
3. Create and activate a virtual environment:

   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install --upgrade pip
   python -m pip install -r requirements-dev.txt
   python -m pip install -e .
   ```

4. Run the complete test suite:

   ```powershell
   pytest -q
   ```

5. Run the end-to-end demonstration:

   ```powershell
   .\scripts\demo_cli.ps1
   ```

   The demo intentionally uses `ECC-AESGCM` so it works before native `liboqs` is installed. It checks encrypt/decrypt, vault upload, an indexed Merkle audit, vault download, and a whole-file SHA-256 comparison. It is not a post-quantum runtime test.

## If you are on Linux, macOS, or WSL

Install the project with the Linux/WSL steps in `README.md`, then run:

```bash
./scripts/demo_cli.sh
pytest -q
```

## Enable post-quantum suites

The `PQH-AESGCM` and `PQH-CHACHA` suites require a working native Open Quantum Safe `liboqs` installation and the Python binding. Follow `scripts/install_liboqs.sh` and `requirements-pq.txt` where supported. Confirm the PQ-only tests run before claiming PQ validation. A classical-only passing run must not be described as testing ML-KEM or ML-DSA.

## Project documentation

- `docs/architecture.md` — components and data flow.
- `docs/threat-model.md` — assets, assumptions, and security limitations.
- `docs/data-format.md` — encrypted container and key-block format.
- `docs/deployment.md` — deployment guidance.
- `docs/research-plan.md` — research questions, baselines, and experiment design.
- `docs/test-matrix.md` — test coverage and configurations.
- `docs/viva-questions.md` — 25 viva questions with answers.
- `docs/release-validation.md` — checks actually executed for this packaged version.
- `results/tables.md` — current quick benchmark smoke results; not final publication-grade evidence.

**Important:** This is an advanced academic prototype, not a production-certified cryptographic product. The Flask demonstration is managed-server mode and is not zero-knowledge. Read `docs/threat-model.md` before describing the security guarantees in a presentation or paper.
