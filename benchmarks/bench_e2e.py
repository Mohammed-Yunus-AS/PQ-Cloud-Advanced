"""E2: end-to-end file encrypt / decrypt (disk to disk) across file sizes and schemes."""
import os, sys, tempfile
from common import *
from pqcloud import core, keys
from pqcloud.primitives import pq_available
from baselines import UGBaseline, rsa_keygen
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

quick = "--quick" in sys.argv
SIZES = [1_000, 10_000, 100_000, MB, 10 * MB, 100 * MB] if not quick else [10_000, MB, 10 * MB]
a, b = keys.generate_identity("a", pq=pq_available()), keys.generate_identity("b", pq=pq_available())
ug = UGBaseline(rsa_keygen(2048), rsa_keygen(2048))
key = AESGCM.generate_key(256)


def aes_only_enc(src, dst):
    d = open(src, "rb").read(); n = os.urandom(12)
    open(dst, "wb").write(n + AESGCM(key).encrypt(n, d, b""))


def aes_only_dec(src, dst):
    d = open(src, "rb").read(); open(dst, "wb").write(AESGCM(key).decrypt(d[:12], d[12:], b""))


schemes = {"AES-GCM only (floor)": (aes_only_enc, aes_only_dec), "UG baseline (RSA-2048+AES-GCM)": (ug.encrypt_file, ug.decrypt_file)}
kbs = {}


def mk(suite):
    def enc(src, dst):
        r = core.encrypt_file(src, dst, a, [b.public], suite=suite, chunk_size=64 * 1024)
        kbs[(suite, dst)] = r.keyblock

    def dec(src, dst):
        core.decrypt_file(src, dst, b, a.public, kbs[(suite, src)])
    return enc, dec


suites = ["ECC-AESGCM", "ECC-CHACHA"] + (["PQH-AESGCM", "PQH-CHACHA"] if pq_available() else [])
for s in suites:
    schemes[s] = mk(s)

res = {"env": env_info(), "chunk_size": 65536, "results": []}
with tempfile.TemporaryDirectory() as td:
    for size in SIZES:
        src = make_file(os.path.join(td, "src"), size)
        for name, (enc, dec) in schemes.items():
            ct, out = os.path.join(td, "ct"), os.path.join(td, "out")
            reps = reps_for(size, quick)
            te = timeit(lambda: enc(src, ct), reps)
            ctsize = os.path.getsize(ct)
            td_ = timeit(lambda: dec(ct, out), reps)
            # Validate every output byte, not just a 4 KiB prefix. Streaming hashes
            # keep validation memory-bounded for the 100 MiB case.
            import hashlib
            def file_sha256(path):
                h = hashlib.sha256()
                with open(path, "rb") as f:
                    for block in iter(lambda: f.read(1024 * 1024), b""):
                        h.update(block)
                return h.digest()
            assert file_sha256(out) == file_sha256(src), f"full-file round-trip mismatch for {name}, {size} bytes"
            extra = len(__import__("json").dumps(kbs[(name, ct)])) if (name, ct) in kbs else 0
            res["results"].append({"scheme": name, "size": size, "enc": stats(te), "dec": stats(td_),
                                   "ct_bytes": ctsize, "overhead_bytes": ctsize - size + extra})
            e, d = stats(te)["median"], stats(td_)["median"]
            print(f"{size:>10,} B  {name:34s} enc {e*1000:9.3f} ms ({size/MB/e:8.1f} MB/s)  dec {d*1000:9.3f} ms  overhead {ctsize-size+extra:>6,} B")
save("e2e", res)
