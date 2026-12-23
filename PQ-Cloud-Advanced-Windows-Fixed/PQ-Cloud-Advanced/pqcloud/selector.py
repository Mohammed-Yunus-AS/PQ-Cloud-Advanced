"""Adaptive cipher-suite selection: minimise predicted cost subject to a security constraint.

Security constraint (Mosca's inequality): if  lifetime + migration > time_to_CRQC  the data is exposed to
"harvest now, decrypt later", so only post-quantum hybrid suites are admissible. Otherwise every suite
is admissible. Among admissible suites the selector picks the one with the lowest predicted end-to-end time.

The cost model is EMPIRICAL: calibrate() runs the real encrypt path on this device with a tiny and a
medium payload for each suite and fits  T(size) = a + b*size  (+ a per-recipient term).
"""
from __future__ import annotations

import io
import math
import json
import os
import statistics
import time
from dataclasses import dataclass, field

from . import core
from .keys import generate_identity
from .errors import PolicyError, PQCloudError
from .primitives import pq_available
from .suites import SUITES

CRQC_YEARS_DEFAULT = 15.0       # assumption - configurable, NOT a prediction
MIGRATION_YEARS_DEFAULT = 3.0
TIE_BAND = 0.05


@dataclass
class SuiteModel:
    fixed_s: float           # intercept for 1 recipient
    per_byte_s: float        # slope
    per_recipient_s: float
    overhead_bytes: int      # container + key block + trailer, 1 recipient
    per_recipient_bytes: int


@dataclass
class DeviceProfile:
    models: dict = field(default_factory=dict)     # suite name -> SuiteModel
    pq_available: bool = True
    note: str = ""

    def to_json(self) -> str:
        return json.dumps({"pq_available": self.pq_available, "note": self.note,
                           "models": {k: vars(v) for k, v in self.models.items()}})

    @classmethod
    def from_json(cls, s: str) -> "DeviceProfile":
        d = json.loads(s)
        return cls({k: SuiteModel(**v) for k, v in d["models"].items()}, d["pq_available"], d.get("note", ""))


def _time_encrypt(sender, rcpts, suite, payload, chunk, reps, warmup=3):
    ts, res = [], None
    for _ in range(warmup):                      # warm caches / allocator / CPU clocks before timing
        core.encrypt_stream(io.BytesIO(payload), io.BytesIO(), sender, rcpts, suite, chunk)
    for _ in range(reps):
        out = io.BytesIO()
        t0 = time.perf_counter()
        res = core.encrypt_stream(io.BytesIO(payload), out, sender, rcpts, suite, chunk)
        ts.append(time.perf_counter() - t0)
    # Use the median rather than the minimum: the minimum is downward-biased and
    # can make the selector overestimate the performance of a suite.
    return statistics.median(ts), res, len(out.getvalue())


def calibrate(medium: int = 2 * 1024 * 1024, chunk: int = 64 * 1024, reps: int = 5) -> DeviceProfile:
    pq = pq_available()
    a = generate_identity("cal-a", pq=pq)
    others = [generate_identity(f"cal-{i}", pq=pq).public for i in range(3)]
    small, big = os.urandom(1024), os.urandom(medium)
    prof = DeviceProfile(pq_available=pq)
    for name, st in SUITES.items():
        if st.pq and not pq:
            continue
        small_reps = max(reps * 5, 25)           # cheap payloads: many repetitions -> stable intercept
        t_small, r1, len1 = _time_encrypt(a, others[:1], name, small, chunk, small_reps)
        t_small3, r3, len3 = _time_encrypt(a, others[:3], name, small, chunk, small_reps)
        t_big, _, _ = _time_encrypt(a, others[:1], name, big, chunk, max(reps, 7))
        slope = max((t_big - t_small) / (medium - 1024), 1e-12)
        kb1, kb3 = len(json.dumps(r1.keyblock)), len(json.dumps(r3.keyblock))
        prof.models[name] = SuiteModel(
            fixed_s=max(t_small - slope * 1024, 0.0),
            per_byte_s=slope,
            per_recipient_s=max((t_small3 - t_small) / 2, 0.0),
            overhead_bytes=len1 - 1024 + kb1,
            per_recipient_bytes=max((kb3 - kb1) // 2, 0),
        )
    return prof


@dataclass
class Context:
    file_size: int
    lifetime_years: float = 1.0       # how long confidentiality/authenticity must hold
    recipients: int = 1
    bandwidth_mbps: float | None = None
    threat: str = "standard"          # "low" | "standard" | "high"  (high forces PQ)
    crqc_years: float = CRQC_YEARS_DEFAULT
    migration_years: float = MIGRATION_YEARS_DEFAULT


@dataclass
class Decision:
    suite: str
    chunk_size: int
    est_seconds: float
    requires_pq: bool
    rationale: list
    estimates: dict


def requires_pq(ctx: Context) -> bool:
    """Apply the configured threat policy and horizon assumption; this is not a forecast."""
    for name, value in (("lifetime_years", ctx.lifetime_years),
                        ("migration_years", ctx.migration_years),
                        ("crqc_years", ctx.crqc_years)):
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"{name} must be finite and non-negative")
    if ctx.threat not in {"low", "standard", "high"}:
        raise ValueError("threat must be low, standard, or high")
    return ctx.threat == "high" or ctx.lifetime_years + ctx.migration_years > ctx.crqc_years


def pick_chunk_size(file_size: int) -> int:
    """Heuristic based on the chunk-size sweep, not a proven optimum.

    Smaller chunks provide finer audit granularity; larger chunks reduce per-
    chunk AEAD overhead. The streaming Merkle accumulator no longer requires a
    complete in-memory leaf list, so this choice is a performance/security trade-off.
    """
    if file_size < 0:
        raise ValueError("file_size must be non-negative")
    if file_size <= 1 << 20:
        return 64 * 1024
    if file_size <= 1 << 30:
        return 256 * 1024
    return 1024 * 1024


def estimate(prof: DeviceProfile, suite: str, ctx: Context) -> float:
    m = prof.models[suite]
    t = m.fixed_s + m.per_byte_s * ctx.file_size + m.per_recipient_s * max(ctx.recipients - 1, 0)
    if ctx.bandwidth_mbps:
        nbytes = ctx.file_size + m.overhead_bytes + m.per_recipient_bytes * max(ctx.recipients - 1, 0)
        t += nbytes * 8 / (ctx.bandwidth_mbps * 1e6)
    return t


def select(ctx: Context, prof: DeviceProfile) -> Decision:
    if ctx.file_size < 0:
        raise ValueError("file_size must be non-negative")
    if not math.isfinite(ctx.lifetime_years) or ctx.lifetime_years < 0:
        raise ValueError("lifetime_years must be finite and non-negative")
    if ctx.recipients < 1:
        raise ValueError("recipients must be at least 1")
    if ctx.bandwidth_mbps is not None and (not math.isfinite(ctx.bandwidth_mbps) or ctx.bandwidth_mbps <= 0):
        raise ValueError("bandwidth_mbps must be positive when specified")
    if not prof.models:
        raise PQCloudError("device profile has no calibrated cipher-suite models")
    need_pq = requires_pq(ctx)
    why = []
    if need_pq and (not prof.pq_available or not any(SUITES[n].pq for n in prof.models if n in SUITES)):
        raise PolicyError("policy requires post-quantum protection but no PQ-hybrid model is available")
    cands = [n for n in prof.models if n in SUITES and (SUITES[n].pq or not need_pq)]
    if not cands:
        raise PQCloudError("device profile has no cipher-suite models admissible under this security policy")
    if ctx.threat == "high":
        why.append("threat=high -> only PQ-hybrid suites admissible, independent of the configurable horizon")
    else:
        comparison = ">" if ctx.lifetime_years + ctx.migration_years > ctx.crqc_years else "<="
        why.append(f"lifetime {ctx.lifetime_years:g}y + migration {ctx.migration_years:g}y {comparison} "
                   f"CRQC horizon {ctx.crqc_years:g}y; threat={ctx.threat} -> "
                   f"{'only PQ-hybrid suites admissible' if need_pq else 'all suites admissible'}")
    est = {n: estimate(prof, n, ctx) for n in cands}
    t_min = min(est.values())
    # Cost ties (within TIE_BAND of the minimum, i.e. inside measurement noise) go to the STRONGER suite,
    # then to AES-GCM (hardware-accelerated and the more widely deployed AEAD).
    near = [n for n in est if est[n] <= t_min * (1 + TIE_BAND) + 1e-9]
    best = min(near, key=lambda n: (not SUITES[n].pq, SUITES[n].aead != "AES-256-GCM", n))
    why.append(f"{len(near)} suite(s) within {TIE_BAND:.0%} of the cheapest; chosen: {best} "
               f"(predicted {est[best] * 1000:.2f} ms)")
    return Decision(best, pick_chunk_size(ctx.file_size), est[best], need_pq, why, est)
