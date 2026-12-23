"""E1: micro-benchmarks and artefact sizes of every primitive (classical vs post-quantum)."""
import sys, time
from common import *
from pqcloud import primitives as P
from baselines import rsa_keygen, OAEP, PSS
from cryptography.hazmat.primitives import hashes

quick = "--quick" in sys.argv
N = 30 if quick else 300


def bench(fn, n=N):
    for _ in range(3):
        fn()
    xs = []
    for _ in range(n):
        t = time.perf_counter_ns(); fn(); xs.append((time.perf_counter_ns() - t) / 1e3)   # microseconds
    return stats(xs)


res = {"env": env_info(), "unit": "microseconds", "ops": {}, "sizes": {}}
o, S = res["ops"], res["sizes"]
msg = b"m" * 64

xpk, xsk = P.x25519_keygen(); xpk2, xsk2 = P.x25519_keygen()
o["X25519 keygen"] = bench(P.x25519_keygen)
o["X25519 DH"] = bench(lambda: P.x25519_dh(xsk, xpk2))
S["X25519"] = {"pk": 32, "sk": 32, "ct/share": 32}
epk, esk = P.ed25519_keygen(); esig = P.ed25519_sign(esk, msg)
o["Ed25519 keygen"] = bench(P.ed25519_keygen)
o["Ed25519 sign"] = bench(lambda: P.ed25519_sign(esk, msg))
o["Ed25519 verify"] = bench(lambda: P.ed25519_verify(epk, msg, esig))
S["Ed25519"] = {"pk": 32, "sk": 32, "sig": len(esig)}

if P.pq_available():
    kpk, ksk = P.mlkem_keygen(); ct, ss = P.mlkem_encap(kpk)
    o["ML-KEM-768 keygen"] = bench(P.mlkem_keygen)
    o["ML-KEM-768 encaps"] = bench(lambda: P.mlkem_encap(kpk))
    o["ML-KEM-768 decaps"] = bench(lambda: P.mlkem_decap(ksk, ct))
    S["ML-KEM-768"] = {"pk": len(kpk), "sk": len(ksk), "ct/share": len(ct)}
    dpk, dsk = P.mldsa_keygen(); dsig = P.mldsa_sign(dsk, msg)
    o["ML-DSA-65 keygen"] = bench(P.mldsa_keygen)
    o["ML-DSA-65 sign"] = bench(lambda: P.mldsa_sign(dsk, msg))
    o["ML-DSA-65 verify"] = bench(lambda: P.mldsa_verify(dpk, msg, dsig))
    S["ML-DSA-65"] = {"pk": len(dpk), "sk": len(dsk), "sig": len(dsig)}

for bits in (2048, 3072):
    k = rsa_keygen(bits); pub = k.public_key(); key = b"k" * 32
    c = pub.encrypt(key, OAEP); sg = k.sign(msg, PSS, hashes.SHA256())
    n = max(5, N // 10) if bits == 3072 else N
    o[f"RSA-{bits} keygen"] = bench(lambda: rsa_keygen(bits), 10 if quick else 20)
    o[f"RSA-{bits}-OAEP encrypt"] = bench(lambda: pub.encrypt(key, OAEP), n)
    o[f"RSA-{bits}-OAEP decrypt"] = bench(lambda: k.decrypt(c, OAEP), n)
    o[f"RSA-{bits}-PSS sign"] = bench(lambda: k.sign(msg, PSS, hashes.SHA256()), n)
    o[f"RSA-{bits}-PSS verify"] = bench(lambda: pub.verify(sg, msg, PSS, hashes.SHA256()), n)
    S[f"RSA-{bits}"] = {"pk": bits // 8 + 4, "sk": None, "ct/share": bits // 8, "sig": bits // 8}

save("primitives", res)
for k, v in o.items():
    print(f"{k:26s} median {v['median']:10.1f} us   p95 {v['p95']:10.1f} us")
