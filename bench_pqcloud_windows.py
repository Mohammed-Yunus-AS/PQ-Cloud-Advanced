#!/usr/bin/env python3
"""
Repeatable disk-to-disk PQ-Cloud encryption/decryption benchmark.

Place this file at: <project-root>/benchmarks/bench_pqcloud_windows.py
Run from the project root:
    python benchmarks\\bench_pqcloud_windows.py --quick
    python benchmarks\\bench_pqcloud_windows.py --repeats 5
    python benchmarks\\bench_pqcloud_windows.py --sizes 1024,1048576,10485760 --repeats 7

Measures the project's Python library API (not CLI passphrase prompts or key generation).
Writes timestamped CSV and JSON results. Every completed round trip is SHA-256 checked.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    import cryptography
    from pqcloud import core, keys
    from pqcloud.primitives import pq_available
except Exception as exc:
    raise SystemExit(
        "Could not import PQ-Cloud. Place this script in the project's "
        "'benchmarks' directory and run it with the project's .venv activated.\n"
        f"Import error: {exc}"
    ) from exc

DEFAULT_SIZES = [1_000, 1_000_000, 10_000_000, 50_000_000]
QUICK_SIZES = [10_000, 1_000_000, 10_000_000]
CHUNK_SIZE = 64 * 1024
MIB = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def create_test_file(path: Path, size: int) -> None:
    """Create non-repeating random input without measuring file-generation time."""
    remaining = size
    with path.open("wb") as stream:
        while remaining:
            block = os.urandom(min(MIB, remaining))
            stream.write(block)
            remaining -= len(block)


def measure(fn, repeats: int, warmups: int) -> list[float]:
    for _ in range(warmups):
        fn()
    values = []
    for _ in range(repeats):
        start = time.perf_counter()
        fn()
        values.append(time.perf_counter() - start)
    return values


def timing_summary(values: list[float]) -> dict[str, float | int]:
    ordered = sorted(values)
    n = len(ordered)
    p95_index = min(n - 1, max(0, int(0.95 * (n - 1) + 0.5)))
    return {
        "n": n,
        "median_s": statistics.median(ordered),
        "mean_s": statistics.fmean(ordered),
        "stdev_s": statistics.stdev(ordered) if n > 1 else 0.0,
        "min_s": ordered[0],
        "max_s": ordered[-1],
        "p95_s": ordered[p95_index],
    }


def environment_info(pq_enabled: bool) -> dict[str, Any]:
    info: dict[str, Any] = {
        "timestamp_local": datetime.now().astimezone().isoformat(timespec="seconds"),
        "python": platform.python_version(),
        "os": platform.platform(),
        "cpu": platform.processor() or "unknown",
        "logical_cpus": os.cpu_count(),
        "cryptography": getattr(cryptography, "__version__", "unknown"),
        "liboqs_available": pq_enabled,
    }
    if pq_enabled:
        try:
            import oqs
            info["liboqs_version"] = oqs.oqs_version()
            info["liboqs_python_version"] = oqs.oqs_python_version()
        except Exception as exc:
            info["liboqs_version_error"] = str(exc)
    else:
        info["liboqs_version"] = None
    return info


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Use 10 KB, 1 MB, and 10 MB files; default to 3 repetitions.",
    )
    parser.add_argument(
        "--sizes",
        help="Comma-separated input sizes in bytes, e.g. 1024,1048576,10485760.",
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=None,
        help="Measured repetitions per suite/size (default: 3 with --quick, otherwise 5).",
    )
    parser.add_argument("--warmups", type=int, default=1, help="Warm-up runs per suite/size (default: 1).")
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Results directory (default: <project-root>\\results).",
    )
    parser.add_argument(
        "--suites",
        default="ECC-AESGCM,ECC-CHACHA,PQH-AESGCM,PQH-CHACHA",
        help="Comma-separated suites to test. PQ suites require liboqs.",
    )
    args = parser.parse_args()
    if args.repeats is None:
        args.repeats = 3 if args.quick else 5
    if args.repeats < 1:
        parser.error("--repeats must be at least 1")
    if args.warmups < 0:
        parser.error("--warmups cannot be negative")
    if args.sizes:
        try:
            args.sizes_bytes = [int(part.strip()) for part in args.sizes.split(",")]
        except ValueError:
            parser.error("--sizes must be comma-separated positive integers in bytes")
        if not args.sizes_bytes or any(size <= 0 for size in args.sizes_bytes):
            parser.error("--sizes must contain positive integers")
    else:
        args.sizes_bytes = QUICK_SIZES if args.quick else DEFAULT_SIZES
    args.suites_list = [item.strip() for item in args.suites.split(",") if item.strip()]
    allowed = {"ECC-AESGCM", "ECC-CHACHA", "PQH-AESGCM", "PQH-CHACHA"}
    invalid = sorted(set(args.suites_list) - allowed)
    if invalid:
        parser.error(f"unsupported suite(s): {', '.join(invalid)}")
    if not args.suites_list:
        parser.error("at least one suite is required")
    return args


def main() -> int:
    args = parse_args()
    pq_enabled = bool(pq_available())
    pq_suites = {"PQH-AESGCM", "PQH-CHACHA"}
    requested_pq = sorted(set(args.suites_list) & pq_suites)
    if requested_pq and not pq_enabled:
        print(
            "WARNING: liboqs is unavailable. Post-quantum suites will be recorded as SKIPPED; "
            "no classical result will be labelled post-quantum.",
            file=sys.stderr,
        )

    suites_to_run = [s for s in args.suites_list if s not in pq_suites or pq_enabled]
    skipped_suites = [s for s in args.suites_list if s in pq_suites and not pq_enabled]

    print("PQ-Cloud end-to-end benchmark")
    print(f"Project root : {ROOT}")
    print(f"Python       : {platform.python_version()}")
    print(f"liboqs       : {'available' if pq_enabled else 'not available'}")
    print(f"Sizes (bytes): {args.sizes_bytes}")
    print(f"Repetitions  : {args.repeats}; warm-ups: {args.warmups}")
    print(f"Suites       : {suites_to_run}")
    if skipped_suites:
        print(f"Skipped      : {skipped_suites}")

    # Identity generation is deliberately outside the timed region.
    sender = keys.generate_identity("benchmark-sender", pq=pq_enabled)
    recipient = keys.generate_identity("benchmark-recipient", pq=pq_enabled)
    rows: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="pqcloud-bench-") as temp_name:
        temp = Path(temp_name)
        for size in args.sizes_bytes:
            src = temp / f"input-{size}.bin"
            create_test_file(src, size)
            source_hash = sha256_file(src)

            for suite in suites_to_run:
                ct = temp / f"cipher-{size}-{suite}.pqc"
                recovered = temp / f"recovered-{size}-{suite}.bin"
                latest_keyblock: dict[str, Any] | None = None

                def encrypt_once() -> None:
                    nonlocal latest_keyblock
                    result = core.encrypt_file(
                        str(src),
                        str(ct),
                        sender,
                        [recipient.public],
                        suite=suite,
                        chunk_size=CHUNK_SIZE,
                    )
                    latest_keyblock = result.keyblock

                try:
                    enc_times = measure(encrypt_once, args.repeats, args.warmups)
                    if latest_keyblock is None:
                        raise RuntimeError("encryption returned no key block")
                    ciphertext_bytes = ct.stat().st_size
                    keyblock_bytes = len(
                        json.dumps(latest_keyblock, separators=(",", ":")).encode("utf-8")
                    )

                    def decrypt_once() -> None:
                        core.decrypt_file(
                            str(ct),
                            str(recovered),
                            recipient,
                            sender.public,
                            latest_keyblock,
                        )

                    dec_times = measure(decrypt_once, args.repeats, args.warmups)
                    recovered_hash = sha256_file(recovered)
                    if recovered_hash != source_hash:
                        raise RuntimeError("full-file SHA-256 mismatch after decryption")

                    enc = timing_summary(enc_times)
                    dec = timing_summary(dec_times)
                    combined_bytes = ciphertext_bytes + keyblock_bytes
                    overhead_bytes = combined_bytes - size
                    row = {
                        "status": "PASS",
                        "suite": suite,
                        "plaintext_bytes": size,
                        "ciphertext_bytes": ciphertext_bytes,
                        "keyblock_json_bytes": keyblock_bytes,
                        "combined_storage_bytes": combined_bytes,
                        "overhead_bytes": overhead_bytes,
                        "overhead_percent": 100.0 * overhead_bytes / size,
                        "encrypt_repetitions": args.repeats,
                        "decrypt_repetitions": args.repeats,
                        "encrypt_median_ms": enc["median_s"] * 1000,
                        "encrypt_mean_ms": enc["mean_s"] * 1000,
                        "encrypt_stdev_ms": enc["stdev_s"] * 1000,
                        "encrypt_p95_ms": enc["p95_s"] * 1000,
                        "encrypt_median_mib_s": (size / MIB) / enc["median_s"],
                        "decrypt_median_ms": dec["median_s"] * 1000,
                        "decrypt_mean_ms": dec["mean_s"] * 1000,
                        "decrypt_stdev_ms": dec["stdev_s"] * 1000,
                        "decrypt_p95_ms": dec["p95_s"] * 1000,
                        "decrypt_median_mib_s": (size / MIB) / dec["median_s"],
                        "sha256_match": True,
                        "error": "",
                    }
                    rows.append(row)
                    print(
                        f"[PASS] {size:>10,} B | {suite:12s} | "
                        f"enc {row['encrypt_median_ms']:9.3f} ms "
                        f"({row['encrypt_median_mib_s']:8.2f} MiB/s) | "
                        f"dec {row['decrypt_median_ms']:9.3f} ms "
                        f"({row['decrypt_median_mib_s']:8.2f} MiB/s) | "
                        f"overhead {overhead_bytes:>8,} B | SHA-256 OK"
                    )
                except Exception as exc:
                    row = {
                        "status": "FAILED",
                        "suite": suite,
                        "plaintext_bytes": size,
                        "ciphertext_bytes": "",
                        "keyblock_json_bytes": "",
                        "combined_storage_bytes": "",
                        "overhead_bytes": "",
                        "overhead_percent": "",
                        "encrypt_repetitions": args.repeats,
                        "decrypt_repetitions": args.repeats,
                        "encrypt_median_ms": "",
                        "encrypt_mean_ms": "",
                        "encrypt_stdev_ms": "",
                        "encrypt_p95_ms": "",
                        "encrypt_median_mib_s": "",
                        "decrypt_median_ms": "",
                        "decrypt_mean_ms": "",
                        "decrypt_stdev_ms": "",
                        "decrypt_p95_ms": "",
                        "decrypt_median_mib_s": "",
                        "sha256_match": False,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                    rows.append(row)
                    print(f"[FAIL] {size:,} B | {suite}: {row['error']}", file=sys.stderr)

    for suite in skipped_suites:
        rows.append({
            "status": "SKIPPED",
            "suite": suite,
            "plaintext_bytes": "",
            "ciphertext_bytes": "",
            "keyblock_json_bytes": "",
            "combined_storage_bytes": "",
            "overhead_bytes": "",
            "overhead_percent": "",
            "encrypt_repetitions": 0,
            "decrypt_repetitions": 0,
            "encrypt_median_ms": "",
            "encrypt_mean_ms": "",
            "encrypt_stdev_ms": "",
            "encrypt_p95_ms": "",
            "encrypt_median_mib_s": "",
            "decrypt_median_ms": "",
            "decrypt_mean_ms": "",
            "decrypt_stdev_ms": "",
            "decrypt_p95_ms": "",
            "decrypt_median_mib_s": "",
            "sha256_match": "",
            "error": "liboqs unavailable; PQ result not measured",
        })

    output_dir = Path(args.output_dir) if args.output_dir else ROOT / "results"
    if not output_dir.is_absolute():
        output_dir = (Path.cwd() / output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = output_dir / f"pqcloud_benchmark_{stamp}.csv"
    json_path = output_dir / f"pqcloud_benchmark_{stamp}.json"

    fieldnames = list(rows[0].keys()) if rows else ["status", "suite", "error"]
    with csv_path.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    payload = {
        "benchmark": "PQ-Cloud disk-to-disk encryption/decryption",
        "environment": environment_info(pq_enabled),
        "configuration": {
            "sizes_bytes": args.sizes_bytes,
            "suites_requested": args.suites_list,
            "suites_run": suites_to_run,
            "suites_skipped": skipped_suites,
            "repeats": args.repeats,
            "warmups": args.warmups,
            "chunk_size_bytes": CHUNK_SIZE,
            "timed_scope": "core.encrypt_file/core.decrypt_file; identity generation and test-file generation excluded",
            "integrity_check": "full-file SHA-256 equality after each suite/size benchmark",
        },
        "results": rows,
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    passed = sum(row["status"] == "PASS" for row in rows)
    failed = sum(row["status"] == "FAILED" for row in rows)
    skipped = sum(row["status"] == "SKIPPED" for row in rows)
    print("\nSummary")
    print(f"  PASS: {passed} | FAIL: {failed} | SKIPPED: {skipped}")
    print(f"  CSV : {csv_path}")
    print(f"  JSON: {json_path}")
    print("\nResearch note: rerun on the same machine with the same settings; report medians and variability.")
    print("Do not compare results from different machines as if they were a controlled experiment.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
