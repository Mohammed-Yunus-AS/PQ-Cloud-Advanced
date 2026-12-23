"""Shared helpers for all benchmark scripts."""
import json
import os
import platform
import statistics
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
RESULTS = os.path.join(ROOT, "results")
os.makedirs(RESULTS, exist_ok=True)

MB = 1024 * 1024


def env_info():
    cpu = "unknown"
    flags = ""
    try:
        with open("/proc/cpuinfo") as f:
            txt = f.read()
        cpu = next((l.split(":", 1)[1].strip() for l in txt.splitlines() if l.startswith("model name")), cpu)
        flags = next((l for l in txt.splitlines() if l.startswith("flags")), "")
    except OSError:
        pass
    import cryptography
    info = {"cpu": cpu, "logical_cpus": os.cpu_count(), "aes_ni": " aes " in flags + " ",
            "sha_ni": " sha_ni " in flags + " ", "python": platform.python_version(), "os": platform.platform(),
            "cryptography": cryptography.__version__, "date": time.strftime("%Y-%m-%d")}
    try:
        with open("/proc/meminfo") as f:
            info["ram_mb"] = int(f.readline().split()[1]) // 1024
    except OSError:
        pass
    try:
        import oqs
        info["liboqs"] = oqs.oqs_version()
        info["liboqs_python"] = oqs.oqs_python_version()
    except Exception:
        info["liboqs"] = None
    return info


def stats(xs):
    xs = sorted(xs)
    n = len(xs)
    return {"n": n, "median": statistics.median(xs), "mean": statistics.fmean(xs),
            "stdev": statistics.stdev(xs) if n > 1 else 0.0, "min": xs[0], "max": xs[-1],
            "p95": xs[min(n - 1, int(round(0.95 * (n - 1))))]}


def timeit(fn, reps, warmup=1):
    for _ in range(warmup):
        fn()
    out = []
    for _ in range(reps):
        t0 = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t0)
    return out


def save(name, obj):
    with open(os.path.join(RESULTS, name + ".json"), "w") as f:
        json.dump(obj, f, indent=1)
    print(f"saved results/{name}.json")


def load(name):
    with open(os.path.join(RESULTS, name + ".json")) as f:
        return json.load(f)


def make_file(path, size):
    block = os.urandom(MB)
    with open(path, "wb") as f:
        left = size
        while left > 0:
            f.write(block[: min(left, MB)])
            left -= MB
    return path


def reps_for(size, quick=False):
    r = 200 if size <= 10_000 else 60 if size <= 1_000_000 else 12 if size <= 10 * MB else 5
    return max(3, r // 5) if quick else r
