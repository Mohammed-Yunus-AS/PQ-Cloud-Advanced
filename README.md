# PQ-Cloud

**Post-Quantum Hybrid Encryption and Scalable Integrity Auditing for Cloud Storage**  
An advanced MCA cybersecurity / cloud-security research prototype extending a basic file-encryption project into a client-side encrypted object vault.

> **Status:** advanced academic prototype. It is not production-certified and has not undergone an independent cryptographic audit. The project is designed to support a reproducible research study; do not use it as the only protection for sensitive production data.

## Why this project is advanced

PQ-Cloud combines protocol engineering, post-quantum cryptography, streaming file formats, key management, cloud object storage, integrity auditing, a security-policy-driven suite selector, a web demonstration, active-attack tests, and reproducible benchmark scripts.

| Capability | Implementation |
|---|---|
| Hybrid key establishment | X25519 + ML-KEM-768 in PQ-hybrid suites |
| Hybrid signatures | Ed25519 + ML-DSA-65; both must verify in a PQ-hybrid suite |
| File encryption | AES-256-GCM or ChaCha20-Poly1305, applied per chunk |
| Container integrity | Signed Merkle root over authenticated ciphertext chunks |
| Bounded-RAM processing | Streaming AEAD plus an O(log n) incremental Merkle accumulator |
| Multi-recipient sharing | Independent wrapped file-key entry per recipient |
| Soft / hard revocation | Remove a wrapped key / re-encrypt under a fresh file key |
| Storage | Local filesystem and S3-compatible object storage (including MinIO) |
| Cloud integrity audit | Random chunk challenges and indexed Merkle inclusion proofs without a decryption key |
| Suite selection | Local cost calibration subject to a configurable security policy |
| Identity storage | Scrypt + AES-256-GCM encrypted private identity bundle |
| Interfaces | CLI, Python library, and a Flask managed-server demonstration |
| Validation | Round-trip, tampering, truncation, reordering, splicing, key-block, format, vault, and audit tests |

## Important security model

The **CLI/library** encrypts locally before ciphertext is sent to a storage provider. The provider receives the encrypted object, wrapped recipient keys, a Merkle index, and visible metadata. This is the recommended deployment model when the storage provider is not trusted.

The **Flask application is managed-server mode**, not zero-knowledge. The web server handles plaintext during upload and download and temporarily unlocks private keys while processing requests. Werkzeug may spool multipart request bodies, and download plaintext is held in a private temporary file-like object until verification succeeds. Use this only for a local demo, controlled lab, or trusted gateway behind TLS.

The project has explicit limits: soft revocation cannot erase file keys already obtained by a recipient; a signed root plus sampling is not a proof of retrievability; the directory is trust-on-first-use rather than a PKI; metadata and file sizes remain visible; and cryptographic implementation details still need independent review. See [`docs/threat-model.md`](docs/threat-model.md).

## Architecture at a glance

```text
                    CLIENT / TRUSTED ENDPOINT
  +-------------------------------------------------------------+
  | Identity + policy                                            |
  |     |                                                        |
  |     v                                                        |
  | Stream file -> AEAD chunk encryption -> ciphertext hashes    |
  |                                         |                   |
  |                         +---------------+---------------+   |
  |                         v                               v   |
  |              incremental Merkle root              leaf spool |
  |                         |                               |   |
  |             hybrid sender signature             indexed tree |
  |                         |                               |   |
  |              wrapped file key per recipient             |   |
  +-------------------------+-------------------------------+---+
                            |
                            v
                     UNTRUSTED CLOUD STORE
         data.pqc | keys.json | tree.bin | meta.json
                            |
             +--------------+---------------+
             |                              |
             v                              v
     authorized download            keyless integrity audit
   verify + unwrap + decrypt        sample + Merkle paths + verify
```

For full details and the wire format, see [`docs/architecture.md`](docs/architecture.md) and [`docs/data-format.md`](docs/data-format.md).

## Requirements

- Python 3.10 or newer (Python 3.12 is used in the Docker image).
- `cryptography` for X25519, Ed25519, AEAD, HKDF, and Scrypt.
- `liboqs` plus `liboqs-python` for ML-KEM-768 and ML-DSA-65.
- Flask for the web demo; boto3 for S3/MinIO; pytest and moto for tests.

Without native `liboqs`, **classical-only `ECC-*` suites remain available**. PQ-hybrid suites and the selector research benchmark that specifically evaluates PQ policies require the native library. `requirements-dev.txt` installs the web/test/benchmark dependencies; `requirements-pq.txt` installs the Python binding after native `liboqs` is available.

## Install

### Windows PowerShell

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m pip install -e .
pytest -q
```

To build native `liboqs` on Windows, follow Open Quantum Safe's current upstream build instructions for your compiler toolchain. The included shell script targets Linux/WSL/macOS-style environments rather than native PowerShell.

### Linux / WSL

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m pip install -e .
# Optional: install native liboqs for post-quantum suites.
./scripts/install_liboqs.sh "$HOME/oqs-install"
export OQS_INSTALL_PATH="$HOME/oqs-install"
export LD_LIBRARY_PATH="$HOME/oqs-install/lib:${LD_LIBRARY_PATH:-}"
python -m pip install -r requirements-pq.txt
pytest -q
```

If the native library cannot be installed, run the classical-only test configuration; the PQ-specific tests will be skipped or report that the suite is unavailable. Don't represent classical-only test results as post-quantum validation.

## Quick start

### One-command end-to-end demonstration

On Linux, macOS, or WSL, run the demo from the repository root. It generates temporary identities and a sample payload, exercises encryption/decryption and the local vault, verifies an indexed Merkle audit, compares the complete recovered file, then removes its temporary data:

```bash
./scripts/demo_cli.sh
```

The script uses the PQ-hybrid suites when native `liboqs` is available and explicitly labels the classical fallback otherwise. It never treats a classical fallback run as PQ validation.

### 1. Generate identities

```bash
python -m pqcloud keygen alice
python -m pqcloud keygen bob
```

The private identity files (`alice.id`, `bob.id`) are passphrase encrypted. Public identity files (`alice.pub`, `bob.pub`) can be shared with other users. Keep private identity files and passphrases private.

### 2. Encrypt a file

For a machine with native `liboqs` installed and PQ-enabled identities, use the adaptive selector with a long confidentiality horizon:

```bash
python -m pqcloud encrypt report.pdf -o report.pqc --from alice.id --to bob.pub --lifetime-years 20
```

For a classical-only smoke test (no native `liboqs` required), explicitly choose a classical suite and a short scenario horizon:

```bash
python -m pqcloud encrypt report.pdf -o report.pqc --from alice.id --to bob.pub --suite ECC-AESGCM --lifetime-years 1
```

The CLI selects a suite automatically if `--suite auto` is used. Selection depends on the local calibrated cost model and the configured policy assumptions; it is not a prediction of when a cryptographically relevant quantum computer will exist.

### 3. Decrypt and verify

For the PQ-hybrid file above:

```bash
python -m pqcloud decrypt report.pqc -o recovered-report.pdf --as bob.id --sender alice.pub --require-pq
```

For the classical-only smoke test, omit `--require-pq`:

```bash
python -m pqcloud decrypt report.pqc -o recovered-report.pdf --as bob.id --sender alice.pub
```

`--require-pq` makes the recipient reject a classical-only suite. Decryption writes to a private temporary file and publishes the output only when verification completes successfully.

### 4. Use the local vault

```bash
python -m pqcloud vault --store ./vault-data upload report.pdf --from alice.id --to bob.pub --suite ECC-AESGCM
python -m pqcloud vault --store ./vault-data list
python -m pqcloud vault --store ./vault-data audit OBJECT_ID -k 32
python -m pqcloud vault --store ./vault-data download OBJECT_ID -o recovered.pdf --as bob.id
```

Replace `OBJECT_ID` with the object ID printed by upload. Select a PQ-hybrid suite (`PQH-AESGCM` or `PQH-CHACHA`) only when the sender and every recipient have PQ keys and `liboqs` works in the environment.

### 5. Launch the web demo

```bash
# Set a data directory and start the local development server.
# The web app is managed-server mode and is not zero-knowledge.
PQCLOUD_DATA=./data python -m pqcloud.webapp
```

Open `http://127.0.0.1:5000`. For a deployment, use a production WSGI server behind TLS, use a shared rate limiter, protect the data directory, and follow [`docs/deployment.md`](docs/deployment.md). Don't expose Flask's development server directly to the public internet.

## Cloud storage (S3 / MinIO)

The CLI accepts `--s3-bucket` and `--s3-endpoint`. For local MinIO, create the bucket first and then run, for example:

```bash
python -m pqcloud vault --s3-bucket pqcloud --s3-endpoint http://127.0.0.1:9000 list
```

Configure AWS credentials through the normal boto3 environment or profile mechanism. Avoid embedding cloud credentials in source code or the repository. MinIO requires a bucket that already exists; PQ-Cloud does not create buckets automatically.

## Tests

```bash
pytest -q
```

The suite includes active modification tests for the file format and key blocks, Merkle root and indexed proof tests, stream round trips, atomic file-output behavior, sharing/revocation, and local / mocked S3 vault behavior. Native-PQ, Flask, and S3-mock test execution depends on the corresponding dependencies being installed. `docs/test-matrix.md` explains the test configuration, and [`docs/release-validation.md`](docs/release-validation.md) records what was actually run while packaging this version.

## Benchmarks and research reproducibility

```bash
# Quick smoke run for development; writes results/*.json, tables and figures.
./scripts/run_benchmarks.sh --quick

# Full experiments; use a dedicated, otherwise idle machine.
./scripts/run_benchmarks.sh
```

The memory benchmark uses Unix `resource` accounting and is intended for Linux/WSL/macOS. The adaptive PQ selector benchmark requires native `liboqs`; it is skipped if unavailable. After changing cryptographic code, regenerate benchmark results before citing performance. Archived results from the earlier implementation are under `results/archive-v1/` and are **not measurements of this improved code**.

See [`docs/research-plan.md`](docs/research-plan.md) for research questions, baselines, experiment design, and reporting expectations. The paper's novelty and numerical claims must be supported by a literature review and fresh runs on your hardware.

## Repository layout

```text
pqcloud/             cryptographic primitives, format, streaming, vault, CLI, Flask demo
  core.py            PQC1 container, key wrapping, signatures, strict parsing
  stream.py          chunked AEAD with incremental Merkle calculation
  merkle.py          reference Merkle operations and disk-backed proof index
  vault.py           local/S3 storage, object management, indexed integrity audit
  storage.py         atomic local writes and S3-compatible backend
  selector.py        calibrated suite selector and policy checks
tests/               active-attack, format, identity, vault, audit tests
benchmarks/          primitive, end-to-end, memory, chunk, sharing, audit, selector, attack studies
docs/                architecture, threat model, data format, deployment, research, test and release validation guidance
results/             new experiment output; earlier results archived separately
```

## Current implementation improvements

- Strict header, trailer, chunk-count, plaintext-length, and recipient key-block validation.
- Corrected the truncated-header length parser error path.
- Atomic encrypted and decrypted file publication using private, same-directory temporary files.
- Identity save is atomic; Scrypt parameters and public-key dimensions are validated before expensive cryptographic operations.
- Local storage writes are atomic and the storage-root path check includes symlink escapes.
- Streaming encryption/decryption computes Merkle roots with O(log n) retained hashes rather than accumulating every leaf in memory.
- Cloud auditing uses a disk-built preorder Merkle index and coalesced range fetches for sampled proofs, rather than downloading `leaves.bin` in full for every audit.
- Flask documentation now accurately states its plaintext trust model; uploads avoid an extra application-created plaintext copy, and downloads remain private until verification completes.
- End-to-end benchmark correctness checks compare the entire output file, not only its first 4 KiB.

These changes improve correctness and scalability but do not substitute for an independent cryptographic/security audit.
## Windows note

If you are using Windows and Python 3.12, see [`docs/windows-fixes.md`](docs/windows-fixes.md) for Windows-specific test and PowerShell demo compatibility notes.

