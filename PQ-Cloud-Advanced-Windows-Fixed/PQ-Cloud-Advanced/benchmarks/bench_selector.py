"""E7: (A) accuracy of the calibrated cost model on held-out sizes; (B) workload simulation of the adaptive selector
vs fixed policies; (C) measured check of the simulation on real encryptions."""
import io, os, random, sys
from common import *
from pqcloud import core, keys, selector
from pqcloud.primitives import pq_available
from pqcloud.suites import SUITES

quick = "--quick" in sys.argv
assert pq_available(), "selector evaluation needs liboqs"
prof = selector.calibrate()
a = keys.generate_identity("a")
pool = [keys.generate_identity(f"r{i}").public for i in range(5)]
res = {"env": env_info(), "calibration": {k: vars(v) for k, v in prof.models.items()}, "model_validation": [], "workload": {}, "measured": {}}


def measure(suite, size, R, chunk=64 * 1024, reps=7):
    data = os.urandom(size)
    return min(timeit(lambda: core.encrypt_stream(io.BytesIO(data), io.BytesIO(), a, pool[:R], suite, chunk), reps, warmup=3))


# ---- (A) model validation on sizes NOT used for calibration (calibration used 1 KiB and 2 MiB)
errs = []
for suite in SUITES:
    for size in [10_000, 100_000, 500_000, 5 * MB, 20 * MB]:
        for R in (1, 3, 5):
            m = measure(suite, size, R, reps=21 if size <= MB else 9)
            p = selector.estimate(prof, suite, selector.Context(size, recipients=R))
            err = abs(p - m) / m
            errs.append(err)
            res["model_validation"].append({"suite": suite, "size": size, "recipients": R, "measured_s": m, "predicted_s": p, "abs_pct_err": 100 * err})
res["model_mape_pct"] = 100 * sum(errs) / len(errs)
res["model_p90_err_pct"] = 100 * sorted(errs)[int(0.9 * len(errs))]
print(f"(A) cost-model MAPE {res['model_mape_pct']:.1f}%  (p90 {res['model_p90_err_pct']:.1f}%, n={len(errs)})")

# ---- (B) workload simulation
rnd = random.Random(2026)
N = 6000 if not quick else 1500


def draw():
    u = rnd.random()
    size = int(10 ** rnd.uniform(3, 6)) if u < 0.6 else int(10 ** rnd.uniform(6, 8)) if u < 0.9 else int(10 ** rnd.uniform(8, 9.3))
    life = rnd.choices([0.1, 1, 5, 10, 20, 50], [15, 35, 25, 10, 10, 5])[0]
    return selector.Context(size, life, min(5, 1 + int(rnd.expovariate(0.8))),
                            rnd.choices([10, 100, 1000], [30, 40, 30])[0], rnd.choices(["standard", "high", "low"], [90, 5, 5])[0])


reqs = [draw() for _ in range(N)]
pol = {"Always ECC-AESGCM": lambda c: "ECC-AESGCM", "Always PQH-AESGCM": lambda c: "PQH-AESGCM",
       "Adaptive (selector)": lambda c: selector.select(c, prof).suite}
for name, f in pol.items():
    viol = tot = byts = 0
    per = []
    for c in reqs:
        s = f(c)
        t = selector.estimate(prof, s, c)
        m = prof.models[s]
        viol += selector.requires_pq(c) and not SUITES[s].pq
        tot += t
        byts += m.overhead_bytes + m.per_recipient_bytes * (c.recipients - 1)
        per.append(t)
    res["workload"][name] = {"requests": N, "violations": viol, "violation_pct": 100 * viol / N, "total_hours": tot / 3600,
                             "overhead_MB": byts / MB, "per_request": per}
    print(f"(B) {name:20s} violations {viol:5d} ({100*viol/N:5.2f}%)  total {tot/3600:9.3f} h  suite overhead {byts/MB:8.1f} MB")
base = res["workload"]["Always PQH-AESGCM"]["per_request"]
ad = res["workload"]["Adaptive (selector)"]["per_request"]
buckets = [("<100 KB", 0, 100_000), ("100 KB-10 MB", 100_000, 10_000_000), (">10 MB", 10_000_000, 1e12)]
res["buckets"] = []
for lab, lo, hi in buckets:
    idx = [i for i, c in enumerate(reqs) if lo <= c.file_size < hi]
    tb, ta = sum(base[i] for i in idx), sum(ad[i] for i in idx)
    ovb = sum(prof.models["PQH-AESGCM"].overhead_bytes for _ in idx)
    ova = sum(prof.models[selector.select(reqs[i], prof).suite].overhead_bytes for i in idx)
    res["buckets"].append({"bucket": lab, "n": len(idx), "time_saving_pct": 100 * (tb - ta) / tb, "overhead_saving_pct": 100 * (ovb - ova) / ovb,
                           "pq_share_pct": 100 * sum(selector.select(reqs[i], prof).suite.startswith("PQH") for i in idx) / len(idx)})
    print(f"    {lab:14s} n={len(idx):5d} predicted time saving vs always-PQ {res['buckets'][-1]['time_saving_pct']:5.1f}%  "
          f"overhead-bytes saving {res['buckets'][-1]['overhead_saving_pct']:5.1f}%  PQ chosen {res['buckets'][-1]['pq_share_pct']:.0f}%")
for v in res["workload"].values():
    del v["per_request"]

# ---- (C) measured: real encryptions for a sample of small/medium requests (crypto time only)
sample = [c for c in reqs if c.file_size <= 5 * MB][: (120 if not quick else 40)]
meas = {k: 0.0 for k in pol}
for c in sample:
    for name, f in pol.items():
        meas[name] += measure(f(c), c.file_size, min(c.recipients, 5), reps=5)
res["measured"] = {"requests": len(sample), "total_s": meas}
print("(C) measured crypto-only totals over", len(sample), "requests:", {k: f"{v:.3f}s" for k, v in meas.items()})
save("selector", res)
