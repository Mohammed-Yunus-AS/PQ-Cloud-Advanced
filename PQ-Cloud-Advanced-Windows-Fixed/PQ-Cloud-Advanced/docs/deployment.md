# Deployment and Operations

## Recommended evaluation deployment

For an MCA project demo, run the CLI, vault, and tests on the same trusted laptop or a private VM. Use the local storage backend first. Then repeat the cloud-storage experiment against a private MinIO instance or an S3 test bucket.

The CLI/library model encrypts before the object reaches storage. In contrast, the Flask demo performs cryptographic operations inside the server. Do not claim zero-knowledge for the web application.

## Environment variables

| Variable | Purpose | Guidance |
|---|---|---|
| `PQCLOUD_DATA` | Web application's local data directory | Keep outside the source tree and restrict filesystem access |
| `PQCLOUD_MAX_UPLOAD` | Maximum HTTP upload bytes | Set to a value appropriate for lab resources |
| `PQCLOUD_HTTPS=1` | Sets secure session cookies and HSTS header | Only when HTTPS is actually terminated in front of the app |
| `PQCLOUD_S3_BUCKET` | Enables S3 storage in the web application | Bucket must exist before startup/use |
| `PQCLOUD_S3_ENDPOINT` | Optional endpoint for MinIO or S3-compatible service | Use TLS for remote endpoints |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` | boto3 credentials | Use a secret manager or environment injection; never commit values |
| `OQS_INSTALL_PATH` | Path used by the `liboqs` installation | Must match the native install path |
| `LD_LIBRARY_PATH` | Dynamic linker path on Linux | Include the matching `liboqs` library directory |

The web app's `secret.key` is generated with restrictive permissions where supported. Back it up securely if session continuity matters. If it is exposed, rotate it and invalidate existing sessions.

## Local web demo

```bash
python -m pip install -r requirements.txt
python -m pip install -e .
PQCLOUD_DATA=./data python -m pqcloud.webapp
```

The built-in server binds to `127.0.0.1` by default. Do not use it as a public production server. For network access, run a production WSGI server such as Gunicorn behind a TLS-terminating reverse proxy. Only set `PQCLOUD_HTTPS=1` when browsers connect using HTTPS.

## Docker

```bash
docker build -t pqcloud:dev .
docker run --rm -p 127.0.0.1:8000:8000 -v pqcloud-data:/data pqcloud:dev
```

The included image compiles `liboqs`; this needs a working build environment and internet access during image creation. For reproducible builds, pin the base image, Python dependencies, native-library commit/version, and build artifacts before using the container outside an academic lab.

## S3 / MinIO

Create the bucket out of band. Provide AWS-compatible credentials using environment variables or a profile. Validate bucket policy, TLS, access logging, versioning, lifecycle rules, and encryption-at-rest settings according to your threat model. The application's client-side encryption is independent of server-side storage encryption, but server-side encryption can still provide defence in depth.

Storage versioning may retain old ciphertext/key-block versions after a delete or hard rotation. A hard rotation only removes the old object from the namespace visible through the configured backend; it cannot guarantee physical erasure from backups or replicas.

## Operational checklist

- Restrict write access to the vault root and identity files.
- Keep all private identity files outside web-served directories.
- Require strong, unique login passwords and separate key passphrases.
- Use TLS for the web app and remote object storage.
- Keep the web interface reachable only from the intended users/network.
- Use a shared rate limiter in multi-worker deployments; the demo limiter is process-local.
- Keep dependency versions and the native `liboqs` build recorded.
- Test restore, object deletion, rotation, and backup/versioning behavior.
- Never state that a code-level prototype has passed a security audit unless an independent audit actually occurred.
