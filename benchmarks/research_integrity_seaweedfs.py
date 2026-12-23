import os
import io
import json
import random
import hashlib
import tempfile
import platform
from pathlib import Path
from datetime import datetime, timezone

from pqcloud import core, keys, storage, vault
from pqcloud.primitives import pq_available
from pqcloud.errors import PQCloudError


# Research experiment configuration
FILE_SIZE = 10 * 1024 * 1024
CHUNK_SIZE = 64 * 1024
SUITE = "PQH-AESGCM"


def sha256_file(path):
    digest = hashlib.sha256()

    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)

    return digest.hexdigest()


def make_report(audit):
    return {
        "ok": audit.ok,
        "signature_ok": audit.signature_ok,
        "total_chunks": audit.n_chunks,
        "sampled_chunks": len(audit.sampled),
        "failed_chunks": list(audit.failed),
        "bytes_fetched": audit.bytes_fetched,
        "requests": audit.requests,
        "detail": audit.detail,
    }


def main():

    # Check required environment configuration
    required = [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "PQCLOUD_S3_BUCKET",
        "PQCLOUD_S3_ENDPOINT",
    ]

    missing = [x for x in required if not os.environ.get(x)]

    if missing:
        raise SystemExit("Missing configuration: " + ", ".join(missing))

    if not pq_available():
        raise SystemExit("liboqs is unavailable. Cannot run PQ experiment.")

    # Unique storage prefix prevents interference with existing objects.
    run_id = datetime.now().strftime("%Y%m%d_%H%M%S")

    prefix = f"research-integrity/{run_id}/"

    bucket = os.environ["PQCLOUD_S3_BUCKET"]
    endpoint = os.environ["PQCLOUD_S3_ENDPOINT"]

    s3 = storage.S3Storage(
        bucket,
        prefix=prefix,
        endpoint_url=endpoint,
        region_name="us-east-1",
    )

    V = vault.Vault(s3)

    print("=" * 65)
    print("LIVE SEAWEEDFS POST-QUANTUM INTEGRITY EXPERIMENT")
    print("=" * 65)

    print("Endpoint:", endpoint)
    print("Bucket:", bucket)
    print("Storage prefix:", prefix)
    print("Encryption suite:", SUITE)
    print("Plaintext size:", FILE_SIZE)
    print("Chunk size:", CHUNK_SIZE)

    # Generate hybrid post-quantum identity.
    owner = keys.generate_identity(
        "research-owner-" + run_id,
        pq=True
    )

    V.register(owner.public)

    results = {
        "experiment": "Live SeaweedFS PQH-AESGCM integrity test",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "configuration": {
            "endpoint": endpoint,
            "bucket": bucket,
            "storage_prefix": prefix,
            "suite": SUITE,
            "plaintext_bytes": FILE_SIZE,
            "chunk_size_bytes": CHUNK_SIZE,
        },
    }

    with tempfile.TemporaryDirectory(prefix="pqcloud-research-") as td:

        td = Path(td)

        source = td / "source.bin"
        recovered = td / "recovered.bin"
        corrupted_output = td / "corrupted-recovery.bin"

        # Generate random test data.
        print("\n[1] Generating 10 MB test file...")

        with source.open("wb") as f:
            remaining = FILE_SIZE

            while remaining:
                block = os.urandom(min(CHUNK_SIZE, remaining))
                f.write(block)
                remaining -= len(block)

        original_hash = sha256_file(source)

        print("Original SHA-256:", original_hash)

        # Encrypt and upload to real SeaweedFS.
        print("\n[2] Encrypting and uploading to SeaweedFS...")

        oid = V.upload(
            str(source),
            owner,
            [owner.public],
            suite=SUITE,
            chunk_size=CHUNK_SIZE,
            label="research-integrity-test.bin",
        )

        data_key = f"objects/{oid}/data.pqc"

        print("Upload successful.")
        print("Object ID:", oid)

        # Read the stored encrypted object.
        encrypted_blob = V.s.get(data_key)

        parsed = core.parse(io.BytesIO(encrypted_blob))
        total_chunks = parsed.n_chunks

        print("Encrypted object size:", len(encrypted_blob))
        print("Encrypted chunks:", total_chunks)

        # Full clean integrity audit.
        print("\n[3] Performing full integrity audit...")

        clean_audit = V.audit(
            oid,
            k=total_chunks,
            rng=random.Random(0),
        )

        results["clean_audit"] = make_report(clean_audit)

        print("Audit result:", clean_audit.ok)
        print("Signature valid:", clean_audit.signature_ok)
        print("Sampled chunks:", len(clean_audit.sampled))
        print("Failed chunks:", clean_audit.failed)

        if not clean_audit.ok:
            raise RuntimeError("Clean integrity audit unexpectedly failed.")

        # Verify clean download and decryption.
        print("\n[4] Verifying clean download and decryption...")

        V.download(oid, owner, str(recovered))

        recovered_hash = sha256_file(recovered)

        clean_download_ok = recovered_hash == original_hash

        results["clean_download"] = {
            "success": clean_download_ok,
            "sha256_match": clean_download_ok,
            "recovered_sha256": recovered_hash,
        }

        if not clean_download_ok:
            raise RuntimeError("Clean download SHA-256 mismatch.")

        print("Clean download SHA-256 verified.")

        # Deliberately modify one encrypted data chunk.
        print("\n[5] Introducing ciphertext corruption...")

        tamper_index = total_chunks // 2

        chunk_record_size = parsed.header.chunk_size + 16

        tamper_offset = (
            parsed.data_start
            + tamper_index * chunk_record_size
            + 8
        )

        if not (
            parsed.data_start <= tamper_offset
            < parsed.data_start + parsed.data_len
        ):
            raise RuntimeError("Calculated tampering offset is invalid.")

        corrupted_blob = bytearray(encrypted_blob)
        corrupted_blob[tamper_offset] ^= 0x01

        V.s.put(data_key, bytes(corrupted_blob))

        print("Corrupted chunk index:", tamper_index)
        print("Modified byte offset:", tamper_offset)

        # Audit after corruption.
        print("\n[6] Running integrity audit after corruption...")

        corrupted_audit = V.audit(
            oid,
            k=total_chunks,
            rng=random.Random(0),
        )

        results["corrupted_audit"] = make_report(corrupted_audit)

        tamper_detected = (
            not corrupted_audit.ok
            and corrupted_audit.signature_ok
            and tamper_index in corrupted_audit.failed
        )

        results["tampering"] = {
            "chunk_modified": tamper_index,
            "byte_offset": tamper_offset,
            "detected": tamper_detected,
        }

        print("Audit result:", corrupted_audit.ok)
        print("Signature valid:", corrupted_audit.signature_ok)
        print("Failed chunks:", corrupted_audit.failed)
        print("Tampering detected:", tamper_detected)

        # Attempt to decrypt corrupted object.
        print("\n[7] Attempting corrupted-object download...")

        download_rejected = False
        rejection_message = ""

        try:
            V.download(
                oid,
                owner,
                str(corrupted_output),
            )

        except PQCloudError as exc:
            download_rejected = True
            rejection_message = str(exc)

        results["corrupted_download"] = {
            "rejected": download_rejected,
            "reason": rejection_message,
        }

        print("Corrupted download rejected:", download_rejected)

        results["object_id"] = oid

        results["overall_status"] = (
            "PASS"
            if clean_audit.ok
            and clean_download_ok
            and tamper_detected
            and download_rejected
            else "FAIL"
        )

    # Save research results locally.
    output_dir = Path("results")
    output_dir.mkdir(exist_ok=True)

    report_path = output_dir / (
        f"seaweedfs_integrity_{run_id}.json"
    )

    report_path.write_text(
        json.dumps(results, indent=2),
        encoding="utf-8",
    )

    print("\n" + "=" * 65)
    print("EXPERIMENT SUMMARY")
    print("=" * 65)

    print("Clean audit:", clean_audit.ok)
    print("Clean download:", clean_download_ok)
    print("Tampering detected:", tamper_detected)
    print("Corrupted download rejected:", download_rejected)
    print("Overall:", results["overall_status"])
    print("Research report:", report_path)

    return 0 if results["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())