"""E6: Merkle sampling audit - bytes fetched vs full download, and empirical vs theoretical detection probability."""
import hashlib, math, os, random, sys, tempfile
from common import *
from pqcloud import keys, storage, vault
from pqcloud.primitives import pq_available

quick = "--quick" in sys.argv
pq = pq_available()
o = keys.generate_identity("o", pq=pq)
suite = "PQH-AESGCM" if pq else "ECC-AESGCM"
SIZE, CHUNK = (16 * MB, 16 * 1024) if not quick else (4 * MB, 16 * 1024)


def theory(n, m, k):          # hypergeometric: P(at least one corrupted chunk in k samples without replacement)
    k = min(k, n)
    return 1 - math.comb(n - m, k) / math.comb(n, k) if n - m >= k else 1.0


res = {"env": env_info(), "size": SIZE, "chunk": CHUNK, "audit_cost": [], "detection": []}
with tempfile.TemporaryDirectory() as td:
    src = make_file(os.path.join(td, "s"), SIZE)
    v = vault.Vault(storage.LocalStorage(os.path.join(td, "st")))
    oid = v.upload(src, o, [], suite=suite, chunk_size=CHUNK)
    meta = v.meta(oid); n = meta["chunks"]; key = f"objects/{oid}/data.pqc"
    pristine = v.s.get(key)
    for k in (4, 16, 64, 256):
        t = stats(timeit(lambda: v.audit(oid, k=k), 5 if not quick else 3))["median"]
        r = v.audit(oid, k=k)
        res["audit_cost"].append({"k": k, "seconds": t, "bytes": r.bytes_fetched, "requests": r.requests, "object_bytes": meta["ciphertext_bytes"]})
        print(f"audit k={k:4d}: {t*1000:8.1f} ms, fetched {r.bytes_fetched:>9,} B of {meta['ciphertext_bytes']:,} ({100*r.bytes_fetched/meta['ciphertext_bytes']:.1f}%)")
    TR = 100 if not quick else 12
    for frac in (0.005, 0.01, 0.05):
        m = max(1, round(n * frac))
        for k in (16, 64, 128):
            hits = 0
            for t in range(TR):
                seed = lambda tag: int.from_bytes(hashlib.sha256(f'{tag}|{frac}|{k}|{t}'.encode()).digest()[:8], 'big')
                rnd, rnd_audit = random.Random(seed('corrupt')), random.Random(seed('audit'))
                bad = bytearray(pristine)
                full = CHUNK + 16
                from pqcloud import core
                p = core.parse(__import__("io").BytesIO(pristine))
                for i in rnd.sample(range(n), m):
                    bad[p.data_start + i * full + 5] ^= 0xFF
                v.s.put(key, bytes(bad))
                hits += (not v.audit(oid, k=k, rng=rnd_audit).ok)
            res["detection"].append({"corrupt_frac": frac, "corrupt_chunks": m, "n_chunks": n, "k": k, "trials": TR,
                                     "empirical": hits / TR, "theory": theory(n, m, k)})
            print(f"corrupt {m:3d}/{n} chunks ({frac:.1%}), k={k:3d}: detected {hits}/{TR} = {hits/TR:.2f}   theory {theory(n, m, k):.3f}")
    v.s.put(key, pristine)
save("audit", res)
