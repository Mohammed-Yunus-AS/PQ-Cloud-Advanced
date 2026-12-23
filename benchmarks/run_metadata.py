"""Record provenance for a benchmark run without changing measured result files."""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.metadata
import json
import os
import platform
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "results")
PATH = os.path.join(RESULTS, "run_meta.json")


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def git_revision() -> str | None:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, stderr=subprocess.DEVNULL, text=True
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def pq_available() -> bool:
    try:
        from pqcloud.primitives import pq_available as check
        return bool(check())
    except Exception:
        return False


def load_existing() -> dict:
    if os.path.exists(PATH):
        try:
            with open(PATH, encoding="utf-8") as f:
                value = json.load(f)
            if isinstance(value, dict):
                return value
        except (OSError, json.JSONDecodeError):
            pass
    return {}


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    start = sub.add_parser("start")
    start.add_argument("--mode", choices=("quick", "full"), default="full")
    start.add_argument("--pq-available", choices=("0", "1"), default="0")
    finish = sub.add_parser("finish")
    finish.add_argument("--status", choices=("completed", "failed"), required=True)
    args = parser.parse_args()
    os.makedirs(RESULTS, exist_ok=True)

    if args.action == "start":
        data = {
            "schema_version": 1,
            "status": "in_progress",
            "mode": args.mode,
            "started_utc": utc_now(),
            "completed_utc": None,
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "pq_available": args.pq_available == "1",
            "selector_benchmark": "enabled" if args.pq_available == "1" else "skipped_native_liboqs_unavailable",
            "packages": {name: package_version(name) for name in ("cryptography", "liboqs-python", "pytest", "matplotlib", "boto3")},
            "git_revision": git_revision(),
            "limitations": [
                "Quick mode is a smoke test, not a publication-quality measurement run." if args.mode == "quick" else "Full mode still requires repeated runs and reported uncertainty for research claims.",
                "Suite availability and cryptographic mode depend on native liboqs and the configured environment.",
            ],
        }
    else:
        data = load_existing()
        if not data:
            print("No run metadata exists; start a run before finishing it.", file=sys.stderr)
            return 2
        data["status"] = args.status
        data["completed_utc"] = utc_now()
        if data.get("started_utc"):
            start_time = dt.datetime.fromisoformat(data["started_utc"])
            end_time = dt.datetime.fromisoformat(data["completed_utc"])
            data["elapsed_seconds"] = max(0.0, (end_time - start_time).total_seconds())
        if args.status == "failed":
            data["note"] = "The benchmark runner exited before all experiments and report generation completed. Inspect the console output."

    tmp = PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, PATH)
    print(f"updated {os.path.relpath(PATH, ROOT)} ({data.get('status')})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
