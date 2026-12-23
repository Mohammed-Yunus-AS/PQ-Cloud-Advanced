"""E4: chunk-size sweep -> throughput, ciphertext overhead, and where the selector's thresholds come from."""
import os, sys, tempfile
from common import *
from pqcloud import core, keys
from pqcloud.primitives import pq_available

quick = "--quick" in sys.argv
a, b = keys.generate_identity("a", pq=pq_available()), keys.generate_identity("b", pq=pq_available())
suite = "PQH-AESGCM" if pq_available() else "ECC-AESGCM"
chunks = [4 << 10, 16 << 10, 64 << 10, 256 << 10, MB, 4 * MB]
sizes = [MB, 64 * MB] if not quick else [MB, 16 * MB]
res = {"env": env_info(), "suite": suite, "results": []}
with tempfile.TemporaryDirectory() as td:
    for size in sizes:
        src = make_file(os.path.join(td, "src"), size)
        for cs in chunks:
            ct, out = os.path.join(td, "ct"), os.path.join(td, "out")
            kb = {}
            def enc(): kb["k"] = core.encrypt_file(src, ct, a, [b.public], suite=suite, chunk_size=cs).keyblock
            reps = 25 if size <= MB else 5
            te = timeit(enc, reps)
            td_ = timeit(lambda: core.decrypt_file(ct, out, b, a.public, kb["k"]), reps)
            e, d = stats(te)["median"], stats(td_)["median"]
            ov = os.path.getsize(ct) - size
            res["results"].append({"size": size, "chunk": cs, "enc_s": e, "dec_s": d, "overhead_bytes": ov, "enc_mbps": size / MB / e, "dec_mbps": size / MB / d})
            print(f"file {size/MB:6.0f} MB chunk {cs>>10:5d} KiB  enc {size/MB/e:8.1f} MB/s  dec {size/MB/d:8.1f} MB/s  overhead {ov:,} B ({100*ov/size:.3f}%)")
save("chunk", res)
